use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::json;
use sqlx::{PgExecutor, PgPool, Postgres, Row, Transaction};
use std::sync::Arc;

use crate::{
    error::{AppError, AppResult},
    models::{
        Attendance, CheckInRequest, CheckOutRequest, CreateShiftRequest, RequestReplacementRequest,
        SetAvailabilityRequest, SetShiftReadinessRequest, Shift,
    },
    services::{
        attendance_policy::{self, database_error as attendance_database_error, server_time},
        shift_alert_service::check_in_grace_minutes,
        shift_relief::{self, guard_has_shift_conflict},
    },
    utils,
};

fn is_approved_guard(role: &str, verified: bool, approval_status: &str) -> bool {
    utils::normalize_role(role) == "guard"
        && verified
        && approval_status.trim().eq_ignore_ascii_case("approved")
}

const READINESS_ITEMS: [&str; 3] = ["uniform", "firearm", "endorsement_form"];

fn normalize_readiness_items(items: &[String]) -> AppResult<Vec<String>> {
    let mut normalized = Vec::with_capacity(items.len());

    for item in items {
        let key = item.trim().to_ascii_lowercase();
        if !READINESS_ITEMS.contains(&key.as_str()) {
            return Err(AppError::BadRequest(format!(
                "Unknown readiness item '{}'.",
                item
            )));
        }
        if normalized.iter().any(|existing| existing == &key) {
            return Err(AppError::BadRequest(format!(
                "Readiness item '{}' was submitted more than once.",
                item
            )));
        }
        normalized.push(key);
    }

    Ok(normalized)
}

async fn lock_approved_guard(tx: &mut Transaction<'_, Postgres>, guard_id: &str) -> AppResult<()> {
    let guard = sqlx::query(
        "SELECT role, COALESCE(verified, false) AS verified, \
                COALESCE(approval_status, 'approved') AS approval_status \
         FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(guard_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?
    .ok_or_else(|| AppError::NotFound("Guard not found".to_string()))?;

    let role: String = guard
        .try_get("role")
        .map_err(|e| AppError::DatabaseError(format!("Failed to parse guard role: {}", e)))?;
    let verified: bool = guard.try_get("verified").map_err(|e| {
        AppError::DatabaseError(format!("Failed to parse guard verification status: {}", e))
    })?;
    let approval_status: String = guard.try_get("approval_status").map_err(|e| {
        AppError::DatabaseError(format!("Failed to parse guard approval status: {}", e))
    })?;

    if !is_approved_guard(&role, verified, &approval_status) {
        return Err(AppError::BadRequest(
            "Selected account must be an approved, verified guard".to_string(),
        ));
    }

    Ok(())
}

pub async fn create_shift(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<CreateShiftRequest>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    if payload.guard_id.is_empty()
        || payload.start_time.is_empty()
        || payload.end_time.is_empty()
        || payload.client_site.is_empty()
    {
        return Err(AppError::BadRequest("All fields are required".to_string()));
    }

    let shift_id = utils::generate_id();

    // Parse datetime strings
    let start_time = chrono::DateTime::parse_from_rfc3339(&payload.start_time)
        .ok()
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .ok_or_else(|| AppError::BadRequest("Invalid start_time format".to_string()))?;

    let end_time = chrono::DateTime::parse_from_rfc3339(&payload.end_time)
        .ok()
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .ok_or_else(|| AppError::BadRequest("Invalid end_time format".to_string()))?;

    if end_time <= start_time {
        return Err(AppError::BadRequest(
            "end_time must be later than start_time".to_string(),
        ));
    }

    let mut tx = db.begin().await.map_err(attendance_database_error)?;
    // A normal schedule edit and a relief assignment must agree on the guard's availability.
    lock_approved_guard(&mut tx, &payload.guard_id).await?;
    if guard_has_shift_conflict(&mut tx, &payload.guard_id, start_time, end_time, None).await? {
        return Err(AppError::Conflict(
            "Guard already has an overlapping scheduled or in-progress shift".to_string(),
        ));
    }

    sqlx::query(
        "INSERT INTO shifts (id, guard_id, start_time, end_time, client_site, status) VALUES ($1, $2, $3, $4, $5, 'scheduled')"
    )
    .bind(&shift_id)
    .bind(&payload.guard_id)
    .bind(start_time)
    .bind(end_time)
    .bind(&payload.client_site)
    .execute(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create shift: {}", e)))?;

    tx.commit().await.map_err(attendance_database_error)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "message": "Shift created successfully",
            "shiftId": shift_id,
            "shift": {
                "guardId": payload.guard_id,
                "startTime": payload.start_time,
                "endTime": payload.end_time,
                "clientSite": payload.client_site
            }
        })),
    ))
}

pub(crate) struct CheckInResult {
    pub attendance_id: String,
    pub already_recorded: bool,
}

#[derive(sqlx::FromRow)]
struct AttendanceShift {
    guard_id: String,
    client_site: String,
    start_time: DateTime<Utc>,
    end_time: DateTime<Utc>,
    status: String,
}

async fn lock_shift(
    tx: &mut Transaction<'_, Postgres>,
    shift_id: &str,
) -> AppResult<AttendanceShift> {
    sqlx::query_as(
        "SELECT guard_id, client_site, start_time, end_time, status FROM shifts WHERE id = $1 FOR UPDATE",
    )
    .bind(shift_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(attendance_database_error)?
    .ok_or_else(|| AppError::NotFound("Shift not found".to_string()))
}

async fn shift_has_attendance(
    tx: &mut Transaction<'_, Postgres>,
    shift_id: &str,
) -> AppResult<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM attendance WHERE shift_id = $1)")
        .bind(shift_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(attendance_database_error)
}

pub(crate) async fn record_check_in(
    db: &PgPool,
    guard_id: &str,
    shift_id: &str,
    source: &str,
) -> AppResult<CheckInResult> {
    let mut tx = db
        .begin()
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to start check-in: {}", e)))?;

    let shift = lock_shift(&mut tx, shift_id).await?;
    if shift.guard_id != guard_id {
        return Err(AppError::Forbidden(
            "Guard can only check in for their assigned shift".to_string(),
        ));
    }

    let existing_attendance = sqlx::query(
        "SELECT id, guard_id FROM attendance \
         WHERE shift_id = $1 \
         ORDER BY check_in_time ASC, created_at ASC \
         LIMIT 1",
    )
    .bind(shift_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to check attendance: {}", e)))?;

    if let Some(existing_attendance) = existing_attendance {
        let attendance_id: String = existing_attendance.try_get("id").map_err(|e| {
            AppError::DatabaseError(format!("Failed to parse attendance ID: {}", e))
        })?;
        let attendance_guard_id: String = existing_attendance.try_get("guard_id").map_err(|e| {
            AppError::DatabaseError(format!("Failed to parse attendance guard: {}", e))
        })?;

        if attendance_guard_id != guard_id {
            return Err(AppError::Conflict(
                "Shift already has attendance recorded for a different guard".to_string(),
            ));
        }

        tx.commit()
            .await
            .map_err(|e| AppError::DatabaseError(format!("Failed to complete check-in: {}", e)))?;

        return Ok(CheckInResult {
            attendance_id,
            already_recorded: true,
        });
    }

    let now = server_time(&mut tx).await?;
    if !matches!(
        shift.status.as_str(),
        "scheduled" | "in_progress" | "active"
    ) || now < shift.start_time - Duration::hours(1)
        || now >= shift.end_time
    {
        return Err(AppError::Conflict(
            "This shift is not open for check-in.".into(),
        ));
    }
    attendance_policy::require_onsite_heartbeat(&mut tx, guard_id, &shift.client_site, now).await?;
    let attendance_id = utils::generate_id();

    sqlx::query(
        "INSERT INTO attendance (id, guard_id, shift_id, check_in_time, status, check_in_source) VALUES ($1, $2, $3, $5, 'checked_in', $4)"
    )
    .bind(&attendance_id)
    .bind(guard_id)
    .bind(shift_id)
    .bind(source)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to record check-in: {}", e)))?;

    let punctuality_id = utils::generate_id();
    sqlx::query(
        "INSERT INTO punctuality_records (id, guard_id, shift_id, scheduled_start_time, actual_check_in_time, minutes_late, is_on_time, status)
         SELECT $1, $2, s.id, s.start_time, CURRENT_TIMESTAMP,
                CAST(EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP - s.start_time)) / 60 AS INT),
                CASE WHEN CURRENT_TIMESTAMP <= s.start_time + INTERVAL '5 minutes' THEN true ELSE false END,
                CASE
                    WHEN $4 <= s.start_time THEN 'early'
                    WHEN $4 <= s.start_time + INTERVAL '5 minutes' THEN 'on_time'
                    ELSE 'late'
                END
         FROM shifts s
         WHERE s.id = $3"
    )
    .bind(&punctuality_id)
    .bind(guard_id)
    .bind(shift_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to record punctuality: {}", e)))?;

    shift_relief::complete_handoff(&mut tx, shift_id, guard_id, now).await?;
    tx.commit().await.map_err(attendance_database_error)?;

    Ok(CheckInResult {
        attendance_id,
        already_recorded: false,
    })
}

pub async fn check_in(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<CheckInRequest>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    if payload.guard_id.is_empty() || payload.shift_id.is_empty() {
        return Err(AppError::BadRequest(
            "Guard ID and Shift ID are required".to_string(),
        ));
    }

    let _claims = utils::require_self_or_min_role(&headers, &payload.guard_id, "supervisor")?;
    let result =
        record_check_in(db.as_ref(), &payload.guard_id, &payload.shift_id, "manual").await?;

    Ok((
        if result.already_recorded {
            StatusCode::OK
        } else {
            StatusCode::CREATED
        },
        Json(json!({
            "message": if result.already_recorded { "Check-in already recorded" } else { "Check-in recorded successfully" },
            "attendanceId": result.attendance_id
        })),
    ))
}

#[derive(sqlx::FromRow)]
struct CheckoutAttendance {
    guard_id: String,
    check_out_time: Option<DateTime<Utc>>,
    checkout_intent_id: Option<String>,
    checkout_intent_expires_at: Option<DateTime<Utc>>,
    status: String,
}

async fn lock_checkout_attendance(
    tx: &mut Transaction<'_, Postgres>,
    headers: &HeaderMap,
    attendance_id: &str,
) -> AppResult<(CheckoutAttendance, DateTime<Utc>)> {
    if attendance_id.is_empty() {
        return Err(AppError::BadRequest("Attendance ID is required".into()));
    }

    // Attendance and relief both lock the parent shift before changing attendance.
    let shift_end: DateTime<Utc> = sqlx::query_scalar(
        r#"SELECT s.end_time FROM shifts s JOIN attendance a ON a.shift_id = s.id
           WHERE a.id = $1 FOR UPDATE OF s"#,
    )
    .bind(attendance_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(attendance_database_error)?
    .ok_or_else(|| AppError::NotFound("Attendance not found".into()))?;

    let attendance = sqlx::query_as::<_, CheckoutAttendance>(
        r#"SELECT guard_id, check_out_time, checkout_intent_id, checkout_intent_expires_at, status
           FROM attendance WHERE id = $1 FOR UPDATE"#,
    )
    .bind(attendance_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(attendance_database_error)?
    .ok_or_else(|| AppError::NotFound("Attendance not found".into()))?;
    utils::require_self_or_min_role(headers, &attendance.guard_id, "supervisor")?;

    let now = server_time(tx).await?;
    if attendance.check_out_time.is_none() {
        attendance_policy::require_checkout_due(now, shift_end)?;
        if attendance.status != "checked_in" {
            return Err(AppError::Conflict(
                "This attendance record needs supervisor review before checkout.".into(),
            ));
        }
    }

    Ok((attendance, now))
}

pub async fn create_checkout_intent(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<CheckOutRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let mut tx = db.begin().await.map_err(attendance_database_error)?;
    let (attendance, now) =
        lock_checkout_attendance(&mut tx, &headers, &payload.attendance_id).await?;
    if attendance.check_out_time.is_some() {
        tx.commit().await.map_err(attendance_database_error)?;
        return Ok(Json(json!({ "checkoutIntent": null })));
    }
    if let Some(active_intent) = attendance.checkout_intent_id.filter(|_| {
        attendance
            .checkout_intent_expires_at
            .is_some_and(|expires| expires > now)
    }) {
        tx.commit().await.map_err(attendance_database_error)?;
        return Ok(Json(json!({ "checkoutIntent": active_intent })));
    }

    // A valid checkout starts online after the shift end. An old queued request cannot
    // retroactively become an intentional checkout when it syncs after that end.
    let checkout_intent = utils::generate_id();
    sqlx::query(
        "UPDATE attendance SET checkout_intent_id = $2, checkout_intent_expires_at = $3 WHERE id = $1",
    )
    .bind(&payload.attendance_id)
    .bind(&checkout_intent)
    .bind(now + Duration::seconds(60))
    .execute(&mut *tx)
    .await
    .map_err(attendance_database_error)?;

    tx.commit().await.map_err(attendance_database_error)?;
    Ok(Json(json!({ "checkoutIntent": checkout_intent })))
}

pub async fn check_out(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<CheckOutRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let mut tx = db.begin().await.map_err(attendance_database_error)?;
    let (attendance, now) =
        lock_checkout_attendance(&mut tx, &headers, &payload.attendance_id).await?;
    if attendance.check_out_time.is_some() {
        tx.commit().await.map_err(attendance_database_error)?;
        return Ok(Json(json!({ "message": "Check-out already recorded" })));
    }

    let intent_valid = payload.checkout_intent.as_ref().is_some_and(|provided| {
        attendance.checkout_intent_id.as_ref() == Some(provided)
            && attendance
                .checkout_intent_expires_at
                .is_some_and(|expiry| expiry > now)
    });
    if !intent_valid {
        return Err(AppError::Conflict(
            "Checkout needs a fresh online confirmation. Open the latest guard app and tap Check out again.".into(),
        ));
    }

    sqlx::query(
        r#"UPDATE attendance
           SET check_out_time = $2, status = 'checked_out', updated_at = $2,
               checkout_intent_id = NULL, checkout_intent_expires_at = NULL
           WHERE id = $1"#,
    )
    .bind(&payload.attendance_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(attendance_database_error)?;
    tx.commit().await.map_err(attendance_database_error)?;

    Ok(Json(
        json!({ "message": "Check-out recorded successfully" }),
    ))
}

pub async fn detect_no_shows(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    #[derive(sqlx::FromRow)]
    struct NoShowShift {
        id: String,
        guard_id: String,
        start_time: chrono::DateTime<chrono::Utc>,
        end_time: chrono::DateTime<chrono::Utc>,
        client_site: String,
    }

    let mut tx = db.begin().await.map_err(|e| {
        AppError::DatabaseError(format!("Failed to start no-show detection: {}", e))
    })?;

    let no_show_shifts = sqlx::query_as::<_, NoShowShift>(
        "WITH candidates AS (
             SELECT s.id
             FROM shifts s
             WHERE s.status = 'scheduled'
               AND (s.start_time + INTERVAL '1 minute' * COALESCE(s.grace_period_minutes, 15)) <= CURRENT_TIMESTAMP
               AND COALESCE(s.replacement_status, 'not_needed') = 'not_needed'
               AND NOT EXISTS (
                   SELECT 1 FROM attendance a WHERE a.shift_id = s.id
               )
             FOR UPDATE OF s SKIP LOCKED
         )
         UPDATE shifts s
         SET replacement_status = 'searching', updated_at = CURRENT_TIMESTAMP
         FROM candidates c
         WHERE s.id = c.id
         RETURNING s.id, s.guard_id, s.start_time, s.end_time, s.client_site"
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to detect no-shows: {}", e)))?;

    let mut notified_guards = Vec::new();

    for shift in &no_show_shifts {
        let punctuality_id = utils::generate_id();
        sqlx::query(
            "INSERT INTO punctuality_records (
                 id, guard_id, shift_id, scheduled_start_time, actual_check_in_time,
                 minutes_late, is_on_time, status
             )
             SELECT $1, $2, $3, $4, NULL, NULL, false, 'no_show'
             WHERE NOT EXISTS (
                 SELECT 1
                 FROM punctuality_records
                 WHERE shift_id = $3 AND guard_id = $2 AND status = 'no_show'
             )",
        )
        .bind(&punctuality_id)
        .bind(&shift.guard_id)
        .bind(&shift.id)
        .bind(shift.start_time)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            AppError::DatabaseError(format!("Failed to record no-show punctuality: {}", e))
        })?;

        #[derive(sqlx::FromRow)]
        struct AvailableGuard {
            id: String,
            username: String,
            full_name: Option<String>,
        }

        let available_guards = sqlx::query_as::<_, AvailableGuard>(
            "SELECT DISTINCT u.id, u.username, u.full_name 
             FROM users u
             LEFT JOIN LATERAL (
                 SELECT available FROM guard_availability
                 WHERE guard_id = u.id
                 ORDER BY updated_at DESC NULLS LAST, created_at DESC NULLS LAST, id DESC
                 LIMIT 1
             ) ga ON TRUE
             WHERE u.id != $1 
             AND u.role IN ('guard') 
             AND u.verified = true
             AND (ga.available IS NULL OR ga.available = true)
             AND NOT EXISTS (
                 SELECT 1 FROM shifts s2 
                 WHERE s2.guard_id = u.id 
                 AND s2.status IN ('scheduled', 'in_progress')
                 AND s2.start_time <= $2 
                 AND s2.end_time >= $3
             )
             LIMIT 20",
        )
        .bind(&shift.guard_id)
        .bind(&shift.end_time)
        .bind(&shift.start_time)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to find available guards: {}", e)))?;

        for guard in &available_guards {
            let notification_id = utils::generate_id();
            let guard_name = guard.full_name.as_ref().unwrap_or(&guard.username);

            sqlx::query(
                "INSERT INTO notifications (id, user_id, title, message, type, related_shift_id, read) 
                 VALUES ($1, $2, $3, $4, 'replacement_request', $5, false)"
            )
            .bind(&notification_id)
            .bind(&guard.id)
            .bind("Replacement Needed - Urgent")
            .bind(format!(
                "Guard no-show detected at {}. Can you cover this shift from {} to {}? Click to accept.",
                shift.client_site,
                shift.start_time.format("%I:%M %p"),
                shift.end_time.format("%I:%M %p")
            ))
            .bind(&shift.id)
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::DatabaseError(format!("Failed to create notification: {}", e)))?;

            notified_guards.push(json!({
                "guardId": guard.id,
                "guardName": guard_name,
                "shiftId": shift.id
            }));
        }

        tracing::info!(
            "No-show detected for shift {} (Guard: {}). Notified {} available guards.",
            shift.id,
            shift.guard_id,
            available_guards.len()
        );
    }

    tx.commit().await.map_err(|e| {
        AppError::DatabaseError(format!("Failed to complete no-show detection: {}", e))
    })?;

    Ok(Json(json!({
        "message": "No-show detection completed",
        "noShowsCount": no_show_shifts.len(),
        "notifiedGuards": notified_guards
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmReplacementRequest {
    shift_id: String,
    original_guard_id: String,
    replacement_guard_id: String,
    shift_updated_at: DateTime<Utc>,
    confirmed_available: bool,
}

#[derive(sqlx::FromRow)]
struct ReplacementShift {
    guard_id: String,
    client_site: String,
    start_time: DateTime<Utc>,
    end_time: DateTime<Utc>,
    status: String,
    updated_at: DateTime<Utc>,
    grace_minutes: i64,
}

fn replacement_database_error(error: sqlx::Error) -> AppError {
    AppError::DatabaseError(format!("Could not confirm guard replacement: {error}"))
}

pub async fn confirm_replacement(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<ConfirmReplacementRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let claims = utils::require_min_role(&headers, "supervisor")?;
    if !payload.confirmed_available {
        return Err(AppError::BadRequest(
            "Confirm the guard agreed to cover the remaining shift first.".to_string(),
        ));
    }
    if payload.shift_id.trim().is_empty()
        || payload.original_guard_id.trim().is_empty()
        || payload.replacement_guard_id.trim().is_empty()
        || payload.original_guard_id == payload.replacement_guard_id
    {
        return Err(AppError::BadRequest(
            "Select a different guard for this shift.".to_string(),
        ));
    }

    let mut tx = db.begin().await.map_err(replacement_database_error)?;
    let shift: ReplacementShift = sqlx::query_as(
        r#"SELECT guard_id, client_site, start_time, end_time, status, updated_at,
                  COALESCE(grace_period_minutes::bigint, $2) AS grace_minutes
           FROM shifts WHERE id = $1 FOR UPDATE"#,
    )
    .bind(&payload.shift_id)
    .bind(check_in_grace_minutes())
    .fetch_optional(&mut *tx)
    .await
    .map_err(replacement_database_error)?
    .ok_or_else(|| AppError::NotFound("Shift not found.".to_string()))?;
    if shift.guard_id != payload.original_guard_id || shift.updated_at != payload.shift_updated_at {
        return Err(AppError::Conflict(
            "The shift changed. Refresh it before choosing a replacement.".to_string(),
        ));
    }

    let existing_relief: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM shift_relief_requests WHERE shift_id = $1)",
    )
    .bind(&payload.shift_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(replacement_database_error)?;
    if existing_relief {
        return Err(AppError::Conflict(
            "Manage coverage for this shift in the relief queue.".into(),
        ));
    }

    if shift_has_attendance(&mut tx, &payload.shift_id).await? {
        return Err(AppError::Conflict(
            "Attendance is already recorded for this shift.".to_string(),
        ));
    }

    let site_id = attendance_policy::resolve_active_site(&mut tx, &shift.client_site)
        .await?
        .ok_or_else(|| {
            AppError::Conflict(
                "Set an active client site on this shift in Schedule before assigning coverage."
                    .into(),
            )
        })?;

    // Writes use actual time, even when a presentation read clock is configured.
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .map_err(replacement_database_error)?;
    let explicit_absence = matches!(shift.status.as_str(), "absent" | "no_show");
    let missed_check_in = shift.status == "scheduled"
        && shift.start_time + Duration::minutes(shift.grace_minutes) <= now;
    if shift.start_time > now || shift.end_time <= now || (!explicit_absence && !missed_check_in) {
        return Err(AppError::Conflict(
            "This shift no longer needs replacement coverage.".to_string(),
        ));
    }
    shift_relief::validate_staffing_candidate(
        &mut tx,
        &payload.replacement_guard_id,
        now,
        shift.end_time,
        Some(&payload.shift_id),
    )
    .await?;

    let covered_from: DateTime<Utc> = sqlx::query_scalar(
        r#"UPDATE shifts SET guard_id = $1, status = 'scheduled', replacement_status = 'accepted',
                            start_time = $2, updated_at = $2
           WHERE id = $3 AND end_time > clock_timestamp() RETURNING start_time"#,
    )
    .bind(&payload.replacement_guard_id)
    .bind(now)
    .bind(&payload.shift_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(replacement_database_error)?
    .ok_or_else(|| AppError::Conflict("The shift has already ended.".to_string()))?;

    if explicit_absence {
        sqlx::query(
            r#"INSERT INTO punctuality_records (
                   id, guard_id, shift_id, scheduled_start_time, is_on_time, status
               ) SELECT $1, $2, $3, $4, false, 'no_show'
                 WHERE NOT EXISTS (
                     SELECT 1 FROM punctuality_records
                     WHERE guard_id = $2 AND shift_id = $3 AND status = 'no_show'
                 )"#,
        )
        .bind(utils::generate_id())
        .bind(&shift.guard_id)
        .bind(&payload.shift_id)
        .bind(shift.start_time)
        .execute(&mut *tx)
        .await
        .map_err(replacement_database_error)?;
    }

    let history_id = utils::generate_id();
    let metadata = json!({
        "replacementId": history_id,
        "originalGuardId": shift.guard_id,
        "replacementGuardId": payload.replacement_guard_id,
        "confirmedBy": claims.sub,
        "confirmationSource": "supervisor_reported_guard_confirmation",
        "coverage": "unarmed",
        "siteId": site_id,
        "clientSite": shift.client_site,
        "originalStatus": shift.status,
        "originalShiftUpdatedAt": shift.updated_at,
        "originalStartTime": shift.start_time,
        "coverageStartTime": covered_from,
        "endTime": shift.end_time,
    });

    // The legacy history table requires numeric scores. This manual decision has no model scores.
    sqlx::query(
        r#"INSERT INTO smart_guard_replacements (
               id, shift_id, absent_guard_id, recommended_guard_id, compatibility_score,
               confidence_score, rationale, scoring_breakdown, recommendation_status,
               feature_version
           ) VALUES ($1, $2, $3, $4, 0, 0, $5, $6, 'accepted', 'supervisor-confirmed-v1')"#,
    )
    .bind(&history_id)
    .bind(&payload.shift_id)
    .bind(&shift.guard_id)
    .bind(&payload.replacement_guard_id)
    .bind("Supervisor confirmed the guard agreed to cover the remaining unarmed shift.")
    .bind(&metadata)
    .execute(&mut *tx)
    .await
    .map_err(replacement_database_error)?;

    sqlx::query(
        r#"INSERT INTO audit_logs (id, actor_user_id, action_key, entity_type, entity_id, result, metadata)
           VALUES ($1, $2, 'shift.replacement.confirmed', 'shift', $3, 'success', $4)"#,
    )
    .bind(utils::generate_id())
    .bind(&claims.sub)
    .bind(&payload.shift_id)
    .bind(&metadata)
    .execute(&mut *tx)
    .await
    .map_err(replacement_database_error)?;

    tx.commit().await.map_err(replacement_database_error)?;
    Ok(Json(json!({
        "message": "Replacement guard assigned to the remaining shift.",
        "shiftId": payload.shift_id,
        "guardId": payload.replacement_guard_id,
        "replacementId": history_id,
        "coverageStartTime": covered_from,
        "endTime": shift.end_time,
    })))
}

pub async fn request_replacement(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<RequestReplacementRequest>,
) -> AppResult<Json<serde_json::Value>> {
    utils::require_min_role(&headers, "supervisor")?;
    if payload.original_guard_id.is_empty()
        || payload.replacement_guard_id.is_empty()
        || payload.shift_id.is_empty()
        || payload.original_guard_id == payload.replacement_guard_id
    {
        return Err(AppError::BadRequest(
            "Choose another guard for this shift.".into(),
        ));
    }

    let mut tx = db.begin().await.map_err(replacement_database_error)?;
    let shift = lock_unattended_replacement_shift(&mut tx, &payload.shift_id).await?;
    if shift.guard_id != payload.original_guard_id {
        return Err(AppError::Conflict(
            "The guard assigned to this shift has changed.".into(),
        ));
    }
    let starts_at = shift.start_time.max(server_time(&mut tx).await?);
    if shift.end_time <= starts_at
        || !matches!(shift.status.as_str(), "scheduled" | "absent" | "no_show")
    {
        return Err(AppError::Conflict(
            "This shift is no longer available for coverage.".into(),
        ));
    }
    shift_relief::validate_staffing_candidate(
        &mut tx,
        &payload.replacement_guard_id,
        starts_at,
        shift.end_time,
        Some(&payload.shift_id),
    )
    .await?;
    sqlx::query("UPDATE shifts SET guard_id = $1, updated_at = clock_timestamp() WHERE id = $2")
        .bind(&payload.replacement_guard_id)
        .bind(&payload.shift_id)
        .execute(&mut *tx)
        .await
        .map_err(replacement_database_error)?;
    tx.commit().await.map_err(replacement_database_error)?;
    Ok(Json(
        json!({ "message": "Replacement accepted successfully" }),
    ))
}

async fn lock_unattended_replacement_shift(
    tx: &mut Transaction<'_, Postgres>,
    shift_id: &str,
) -> AppResult<AttendanceShift> {
    let shift = lock_unlinked_shift(tx, shift_id).await?;
    if shift_has_attendance(tx, shift_id).await? {
        return Err(AppError::Conflict(
            "Use Request reliever to arrange coverage for a checked-in guard.".into(),
        ));
    }
    Ok(shift)
}

pub async fn set_availability(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<SetAvailabilityRequest>,
) -> AppResult<Json<serde_json::Value>> {
    if payload.guard_id.is_empty() {
        return Err(AppError::BadRequest("Guard ID is required".to_string()));
    }

    let _claims = utils::require_self_or_min_role(&headers, &payload.guard_id, "supervisor")?;

    let mut tx = db.begin().await.map_err(attendance_database_error)?;
    // Availability is a guard status. Supervisors can update it for operations,
    // but the target account must still be a guard.
    // Lock the same guard row as staffing validation, including on first insert.
    let guard_role =
        sqlx::query_scalar::<_, String>("SELECT role FROM users WHERE id = $1 FOR UPDATE")
            .bind(&payload.guard_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(attendance_database_error)?
            .ok_or_else(|| AppError::NotFound("Guard not found".to_string()))?;

    if utils::normalize_role(&guard_role) != "guard" {
        return Err(AppError::BadRequest(
            "Availability can only be set for guard accounts".to_string(),
        ));
    }

    if let (Some(from), Some(to)) = (payload.available_from, payload.available_to) {
        if to <= from {
            return Err(AppError::BadRequest(
                "availableTo must be later than availableFrom".to_string(),
            ));
        }
    }

    let available = payload.available.unwrap_or(true);
    let notes = payload
        .notes
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    let existing = sqlx::query_scalar::<_, String>(
        "SELECT id FROM guard_availability
         WHERE guard_id = $1
         ORDER BY updated_at DESC NULLS LAST, created_at DESC NULLS LAST, id DESC
         LIMIT 1",
    )
    .bind(&payload.guard_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(attendance_database_error)?;

    if let Some(id) = existing {
        // Preserve legacy history when more than one row already exists.
        sqlx::query(
            "UPDATE guard_availability 
             SET available = $1, available_from = $2, available_to = $3, notes = $4,
                 updated_at = GREATEST(updated_at, clock_timestamp())
             WHERE id = $5",
        )
        .bind(available)
        .bind(payload.available_from)
        .bind(payload.available_to)
        .bind(notes)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to update availability: {}", e)))?;
    } else {
        // Create new record
        let id = utils::generate_id();
        sqlx::query(
            "INSERT INTO guard_availability
             (id, guard_id, available, available_from, available_to, notes)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&id)
        .bind(&payload.guard_id)
        .bind(available)
        .bind(payload.available_from)
        .bind(payload.available_to)
        .bind(notes)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to create availability: {}", e)))?;
    }

    tx.commit().await.map_err(attendance_database_error)?;

    Ok(Json(json!({
        "message": "Guard availability updated successfully"
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcceptReplacementRequest {
    guard_id: String,
    shift_id: String,
    notification_id: Option<String>,
}

pub async fn accept_replacement(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<AcceptReplacementRequest>,
) -> AppResult<Json<serde_json::Value>> {
    utils::require_self_or_min_role(&headers, &payload.guard_id, "supervisor")?;
    let mut tx = db.begin().await.map_err(replacement_database_error)?;
    let shift = lock_unattended_replacement_shift(&mut tx, &payload.shift_id).await?;
    let replacement_status: String = sqlx::query_scalar(
        "SELECT COALESCE(replacement_status, 'not_needed') FROM shifts WHERE id = $1",
    )
    .bind(&payload.shift_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(replacement_database_error)?;
    if replacement_status != "searching" {
        return Err(AppError::Conflict(
            "This shift is no longer looking for replacement coverage.".into(),
        ));
    }
    let invited: bool = sqlx::query_scalar(
        r#"SELECT EXISTS (SELECT 1 FROM notifications n JOIN shifts s ON s.id = n.related_shift_id
           WHERE n.user_id = $1 AND s.id = $2 AND ($3::text IS NULL OR n.id = $3)
             AND n.type = 'replacement_request' AND n.created_at >= s.updated_at)"#,
    )
    .bind(&payload.guard_id)
    .bind(&payload.shift_id)
    .bind(payload.notification_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(replacement_database_error)?;
    if !invited {
        return Err(AppError::Forbidden(
            "This guard has no current coverage invitation for the shift.".into(),
        ));
    }
    let now = server_time(&mut tx).await?;
    if now < shift.start_time || now >= shift.end_time {
        return Err(AppError::Conflict(
            "This shift is no longer open for coverage.".into(),
        ));
    }
    shift_relief::validate_staffing_candidate(
        &mut tx,
        &payload.guard_id,
        now,
        shift.end_time,
        Some(&payload.shift_id),
    )
    .await?;
    sqlx::query(
        r#"UPDATE shifts SET guard_id = $1, start_time = $3, replacement_status = 'accepted',
           status = 'scheduled', updated_at = $3 WHERE id = $2"#,
    )
    .bind(&payload.guard_id)
    .bind(&payload.shift_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(replacement_database_error)?;
    sqlx::query(
        r#"UPDATE notifications SET read = true, updated_at = $2
           WHERE related_shift_id = $1 AND type = 'replacement_request' AND read = false"#,
    )
    .bind(&payload.shift_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(replacement_database_error)?;
    tx.commit().await.map_err(replacement_database_error)?;
    Ok(Json(json!({
        "message": "Replacement shift accepted successfully",
        "shiftId": payload.shift_id,
        "guardId": payload.guard_id
    })))
}

// Get guard availability
pub async fn get_guard_availability(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(guard_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_self_or_min_role(&headers, &guard_id, "supervisor")?;

    let availability = sqlx::query(
        "SELECT id, guard_id, available, available_from, available_to, notes, created_at, updated_at 
         FROM guard_availability 
         WHERE guard_id = $1 
         ORDER BY updated_at DESC NULLS LAST, created_at DESC NULLS LAST, id DESC
         LIMIT 1"
    )
    .bind(&guard_id)
    .fetch_optional(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?;

    if let Some(row) = availability {
        Ok(Json(json!({
            "available": row.try_get::<bool, _>("available").unwrap_or(true),
            "availableFrom": row.try_get::<Option<chrono::DateTime<chrono::Utc>>, _>("available_from").ok().flatten(),
            "availableTo": row.try_get::<Option<chrono::DateTime<chrono::Utc>>, _>("available_to").ok().flatten(),
            "notes": row.try_get::<Option<String>, _>("notes").ok().flatten()
        })))
    } else {
        // Default to available if no record exists
        Ok(Json(json!({
            "available": true,
            "availableFrom": null,
            "availableTo": null,
            "notes": null
        })))
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadinessQuery {
    pub shift_id: String,
}

async fn verify_guard_shift<'e>(
    db: impl PgExecutor<'e>,
    guard_id: &str,
    shift_id: &str,
) -> AppResult<()> {
    let guard_role = sqlx::query_scalar::<_, String>(
        "SELECT u.role
         FROM shifts s
         JOIN users u ON u.id = s.guard_id
         WHERE s.id = $1 AND s.guard_id = $2",
    )
    .bind(shift_id)
    .bind(guard_id)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to verify assigned shift: {}", e)))?
    .ok_or_else(|| AppError::NotFound("Assigned shift not found".to_string()))?;

    if utils::normalize_role(&guard_role) != "guard" {
        return Err(AppError::BadRequest(
            "Readiness can only be recorded for guard shifts".to_string(),
        ));
    }

    Ok(())
}

pub async fn get_guard_shift_readiness(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(guard_id): Path<String>,
    Query(query): Query<ReadinessQuery>,
) -> AppResult<Json<serde_json::Value>> {
    if guard_id.is_empty() || query.shift_id.trim().is_empty() {
        return Err(AppError::BadRequest(
            "Guard ID and shift ID are required".to_string(),
        ));
    }

    let _claims = utils::require_self_or_min_role(&headers, &guard_id, "supervisor")?;
    verify_guard_shift(db.as_ref(), &guard_id, &query.shift_id).await?;

    let row = sqlx::query(
        "SELECT checked_items, notes, updated_at
         FROM guard_shift_readiness
         WHERE guard_id = $1 AND shift_id = $2
         LIMIT 1",
    )
    .bind(&guard_id)
    .bind(&query.shift_id)
    .fetch_optional(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to load shift readiness: {}", e)))?;

    let (checked_items, notes, updated_at) = match row {
        Some(row) => {
            let value = row
                .try_get::<serde_json::Value, _>("checked_items")
                .map_err(|e| {
                    AppError::DatabaseError(format!("Failed to parse readiness items: {}", e))
                })?;
            let items = serde_json::from_value::<Vec<String>>(value).map_err(|e| {
                AppError::DatabaseError(format!("Failed to decode readiness items: {}", e))
            })?;
            let notes = row.try_get::<Option<String>, _>("notes").map_err(|e| {
                AppError::DatabaseError(format!("Failed to parse readiness notes: {}", e))
            })?;
            let updated_at = row
                .try_get::<chrono::DateTime<chrono::Utc>, _>("updated_at")
                .map_err(|e| {
                    AppError::DatabaseError(format!("Failed to parse readiness timestamp: {}", e))
                })?;
            (items, notes, Some(updated_at))
        }
        None => (Vec::new(), None, None),
    };
    let ready = checked_items.len() == READINESS_ITEMS.len();

    Ok(Json(json!({
        "shiftId": query.shift_id,
        "guardId": guard_id,
        "checkedItems": checked_items,
        "ready": ready,
        "notes": notes,
        "updatedAt": updated_at,
        "requiredItems": READINESS_ITEMS,
    })))
}

pub async fn set_guard_shift_readiness(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<SetShiftReadinessRequest>,
) -> AppResult<Json<serde_json::Value>> {
    if payload.guard_id.trim().is_empty() || payload.shift_id.trim().is_empty() {
        return Err(AppError::BadRequest(
            "Guard ID and shift ID are required".to_string(),
        ));
    }

    let _claims = utils::require_self_or_min_role(&headers, &payload.guard_id, "supervisor")?;
    let checked_items = normalize_readiness_items(&payload.checked_items)?;
    let mut tx = db.begin().await.map_err(attendance_database_error)?;
    lock_shift(&mut tx, &payload.shift_id)
        .await
        .map_err(|error| match error {
            AppError::NotFound(_) => AppError::NotFound("Assigned shift not found".into()),
            other => other,
        })?;
    verify_guard_shift(&mut *tx, &payload.guard_id, &payload.shift_id).await?;

    let notes = payload
        .notes
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if notes.is_some_and(|value| value.chars().count() > 1000) {
        return Err(AppError::BadRequest(
            "Readiness notes cannot exceed 1000 characters".to_string(),
        ));
    }

    let checked_items_json = serde_json::to_value(&checked_items).map_err(|e| {
        AppError::InternalServerError(format!("Failed to encode readiness items: {}", e))
    })?;

    sqlx::query(
        "INSERT INTO guard_shift_readiness
         (id, shift_id, guard_id, checked_items, notes)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (shift_id, guard_id)
         DO UPDATE SET checked_items = EXCLUDED.checked_items,
                       notes = EXCLUDED.notes,
                       updated_at = CURRENT_TIMESTAMP",
    )
    .bind(utils::generate_id())
    .bind(&payload.shift_id)
    .bind(&payload.guard_id)
    .bind(checked_items_json)
    .bind(notes)
    .execute(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to save shift readiness: {}", e)))?;
    tx.commit().await.map_err(attendance_database_error)?;
    let ready = checked_items.len() == READINESS_ITEMS.len();

    Ok(Json(json!({
        "message": "Shift readiness saved successfully",
        "shiftId": payload.shift_id,
        "guardId": payload.guard_id,
        "checkedItems": checked_items,
        "ready": ready,
    })))
}

pub async fn get_guard_shifts(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(guard_id): Path<String>,
    Query(pagination): Query<utils::PaginationQuery>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_self_or_min_role(&headers, &guard_id, "supervisor")?;

    let (page, page_size, offset) = utils::resolve_pagination(pagination, 30, 120);

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM shifts WHERE guard_id = $1")
        .bind(&guard_id)
        .fetch_one(db.as_ref())
        .await
        .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?;

    let shifts = sqlx::query_as::<_, Shift>(
        "SELECT s.id, s.guard_id, s.start_time, s.end_time, s.client_site, a.status, s.created_at, s.updated_at
         FROM shifts s JOIN shift_attendance_states a ON a.shift_id = s.id
         WHERE s.guard_id = $1 ORDER BY s.start_time DESC LIMIT $2 OFFSET $3",
    )
    .bind(&guard_id)
    .bind(page_size)
    .bind(offset)
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?;

    Ok(Json(json!({
        "total": total,
        "page": page,
        "pageSize": page_size,
        "shifts": shifts
    })))
}

pub async fn get_guard_attendance(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(guard_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_self_or_min_role(&headers, &guard_id, "supervisor")?;

    let attendance = sqlx::query_as::<_, Attendance>(
        "SELECT id, guard_id, shift_id, check_in_time, check_out_time, status, created_at, updated_at FROM attendance WHERE guard_id = $1 ORDER BY check_in_time DESC",
    )
    .bind(&guard_id)
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?;

    Ok(Json(json!({
        "total": attendance.len(),
        "attendance": attendance
    })))
}

#[derive(Deserialize)]
pub struct AllShiftsQuery {
    page: Option<i64>,
    page_size: Option<i64>,
    scope: Option<String>,
}

// Get all shifts with guard information (admin view)
pub async fn get_all_shifts(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Query(query): Query<AllShiftsQuery>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    let today_only = match query.scope.as_deref() {
        None => false,
        Some("today") => true,
        Some(_) => return Err(AppError::BadRequest("Unknown shift scope.".to_string())),
    };
    let (page, page_size, offset) = utils::resolve_pagination(
        utils::PaginationQuery {
            page: query.page,
            page_size: query.page_size,
        },
        40,
        200,
    );

    #[derive(sqlx::FromRow, serde::Serialize)]
    struct ShiftWithGuard {
        id: String,
        guard_id: String,
        guard_name: Option<String>,
        guard_username: String,
        start_time: chrono::DateTime<chrono::Utc>,
        end_time: chrono::DateTime<chrono::Utc>,
        client_site: String,
        status: String,
        missed_check_in: bool,
        reviewable: bool,
        replacement_eligible: bool,
        replacement_status: String,
        replacement_site_id: Option<String>,
        availability_available: Option<bool>,
        availability_updated_at: Option<chrono::DateTime<chrono::Utc>>,
        readiness_ready: Option<bool>,
        readiness_updated_at: Option<chrono::DateTime<chrono::Utc>>,
        coverage_needed: bool,
        created_at: chrono::DateTime<chrono::Utc>,
        updated_at: chrono::DateTime<chrono::Utc>,
    }

    let total: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*) FROM shifts
           WHERE NOT $1 OR (
               start_time < ((timezone('Asia/Manila', CURRENT_TIMESTAMP)::date + 1)::timestamp AT TIME ZONE 'Asia/Manila')
               AND end_time > (timezone('Asia/Manila', CURRENT_TIMESTAMP)::date::timestamp AT TIME ZONE 'Asia/Manila')
           )"#,
    )
        .bind(today_only)
        .fetch_one(db.as_ref())
        .await
        .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?;

    let shifts = sqlx::query_as::<_, ShiftWithGuard>(
        r#"SELECT s.id, s.guard_id, u.full_name as guard_name, u.username as guard_username,
         s.start_time, s.end_time, s.client_site,
         attendance_state.status,
         (attendance_state.status = 'missed_check_in') AS missed_check_in,
         attendance_state.reviewable,
         (
           s.start_time <= CURRENT_TIMESTAMP AND s.end_time > CURRENT_TIMESTAMP
           AND (attendance_state.status IN ('missed_check_in', 'absent', 'no_show'))
           AND NOT EXISTS (SELECT 1 FROM attendance a WHERE a.shift_id = s.id)
         ) AS replacement_eligible,
         COALESCE(s.replacement_status, 'not_needed') AS replacement_status,
         replacement_site.id AS replacement_site_id,
         ga.available AS availability_available,
         ga.updated_at AS availability_updated_at,
         CASE WHEN gsr.checked_items IS NULL THEN NULL
              WHEN jsonb_typeof(gsr.checked_items) <> 'array' THEN false
              ELSE jsonb_array_length(gsr.checked_items) = 3 END AS readiness_ready,
         gsr.updated_at AS readiness_updated_at,
         EXISTS (
           SELECT 1 FROM shift_relief_requests r WHERE r.shift_id = s.id
             AND r.received_departure_at IS NOT NULL AND r.handed_off_at IS NULL
             AND r.shift_end_at > CURRENT_TIMESTAMP
         ) AS coverage_needed,
         s.created_at, s.updated_at
         FROM shifts s
         JOIN users u ON s.guard_id = u.id
         JOIN shift_attendance_review_states attendance_state ON attendance_state.shift_id = s.id
         LEFT JOIN LATERAL (
             SELECT COALESCE(MAX(cs.id) FILTER (WHERE cs.id = BTRIM(s.client_site)),
                             CASE WHEN COUNT(*) = 1 THEN MIN(cs.id) END) AS id
             FROM client_sites cs
             WHERE cs.is_active = true
               AND LOWER(BTRIM(s.client_site)) NOT IN ('', 'n/a', 'na', 'none', 'unassigned', '-', '—')
               AND (cs.id = BTRIM(s.client_site) OR LOWER(BTRIM(cs.name)) = LOWER(BTRIM(s.client_site)))
         ) replacement_site ON true
         LEFT JOIN LATERAL (
             SELECT available, updated_at
             FROM guard_availability
             WHERE guard_id = s.guard_id
             ORDER BY updated_at DESC NULLS LAST, created_at DESC NULLS LAST, id DESC
             LIMIT 1
         ) ga ON true
         LEFT JOIN guard_shift_readiness gsr
           ON gsr.shift_id = s.id AND gsr.guard_id = s.guard_id
         WHERE NOT $3 OR (
             s.start_time < ((timezone('Asia/Manila', CURRENT_TIMESTAMP)::date + 1)::timestamp AT TIME ZONE 'Asia/Manila')
             AND s.end_time > (timezone('Asia/Manila', CURRENT_TIMESTAMP)::date::timestamp AT TIME ZONE 'Asia/Manila')
         )
         ORDER BY ($3 AND s.start_time <= CURRENT_TIMESTAMP AND s.end_time > CURRENT_TIMESTAMP) DESC,
                  s.start_time DESC, s.id
         LIMIT $1 OFFSET $2"#,
    )
    .bind(page_size)
    .bind(offset)
    .bind(today_only)
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?;

    Ok(Json(json!({
        "total": total,
        "page": page,
        "pageSize": page_size,
        "shifts": shifts
    })))
}

// Update existing shift
pub async fn update_shift(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(shift_id): Path<String>,
    Json(payload): Json<CreateShiftRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    if payload.guard_id.is_empty()
        || payload.start_time.is_empty()
        || payload.end_time.is_empty()
        || payload.client_site.is_empty()
    {
        return Err(AppError::BadRequest("All fields are required".to_string()));
    }

    // Parse datetime strings
    let start_time = chrono::DateTime::parse_from_rfc3339(&payload.start_time)
        .ok()
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .ok_or_else(|| AppError::BadRequest("Invalid start_time format".to_string()))?;

    let end_time = chrono::DateTime::parse_from_rfc3339(&payload.end_time)
        .ok()
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .ok_or_else(|| AppError::BadRequest("Invalid end_time format".to_string()))?;

    if end_time <= start_time {
        return Err(AppError::BadRequest(
            "end_time must be later than start_time".to_string(),
        ));
    }

    let mut tx = db.begin().await.map_err(attendance_database_error)?;
    let shift = lock_unlinked_shift(&mut tx, &shift_id).await?;
    let assignment_changed = shift.guard_id != payload.guard_id
        || shift.client_site != payload.client_site
        || shift.start_time != start_time
        || shift.end_time != end_time;
    if assignment_changed && shift_has_attendance(&mut tx, &shift_id).await? {
        return Err(AppError::Conflict(
            "Cannot change a shift with recorded attendance.".into(),
        ));
    }
    lock_approved_guard(&mut tx, &payload.guard_id).await?;
    if guard_has_shift_conflict(
        &mut tx,
        &payload.guard_id,
        start_time,
        end_time,
        Some(&shift_id),
    )
    .await?
    {
        return Err(AppError::Conflict(
            "Guard already has an overlapping scheduled or in-progress shift".to_string(),
        ));
    }

    sqlx::query(
        "UPDATE shifts SET guard_id = $1, start_time = $2, end_time = $3, client_site = $4, updated_at = CURRENT_TIMESTAMP WHERE id = $5"
    )
    .bind(&payload.guard_id)
    .bind(start_time)
    .bind(end_time)
    .bind(&payload.client_site)
    .bind(&shift_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to update shift: {}", e)))?;

    tx.commit().await.map_err(attendance_database_error)?;

    Ok(Json(json!({
        "message": "Shift updated successfully",
        "shiftId": shift_id
    })))
}

// Delete shift
pub async fn delete_shift(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(shift_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    let mut tx = db.begin().await.map_err(attendance_database_error)?;
    lock_unlinked_shift(&mut tx, &shift_id).await?;
    if shift_has_attendance(&mut tx, &shift_id).await? {
        return Err(AppError::Conflict(
            "Cannot delete a shift with recorded attendance.".into(),
        ));
    }
    sqlx::query("DELETE FROM shifts WHERE id = $1")
        .bind(&shift_id)
        .execute(&mut *tx)
        .await
        .map_err(attendance_database_error)?;
    tx.commit().await.map_err(attendance_database_error)?;

    Ok(Json(json!({
        "message": "Shift deleted successfully"
    })))
}

async fn lock_unlinked_shift(
    tx: &mut Transaction<'_, Postgres>,
    shift_id: &str,
) -> AppResult<AttendanceShift> {
    let shift = lock_shift(tx, shift_id).await?;
    let has_relief_request: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM shift_relief_requests WHERE shift_id = $1 OR relief_shift_id = $1)",
    )
    .bind(shift_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(attendance_database_error)?;
    if has_relief_request {
        return Err(AppError::Conflict(
            "This shift has a relief record. Use the relief queue to manage coverage.".into(),
        ));
    }
    Ok(shift)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approved_guard_check_rejects_wrong_role_or_status() {
        assert!(is_approved_guard("guard", true, "approved"));
        assert!(is_approved_guard(" GUARD ", true, "Approved"));
        assert!(!is_approved_guard("admin", true, "approved"));
        assert!(!is_approved_guard("guard", false, "approved"));
        assert!(!is_approved_guard("guard", true, "pending"));
    }

    #[test]
    fn readiness_items_are_whitelisted_and_deduplicated() {
        let valid = vec!["uniform".to_string(), " ENDORSEMENT_FORM ".to_string()];
        assert_eq!(
            normalize_readiness_items(&valid).expect("valid readiness items"),
            vec!["uniform", "endorsement_form"]
        );

        let unknown = vec!["keys".to_string()];
        assert!(normalize_readiness_items(&unknown).is_err());

        let duplicate = vec!["uniform".to_string(), "UNIFORM".to_string()];
        assert!(normalize_readiness_items(&duplicate).is_err());
    }

    #[sqlx::test(migrations = false)]
    #[ignore = "requires an isolated PostgreSQL instance"]
    async fn concurrent_availability_updates_preserve_one_current_record(pool: PgPool) {
        crate::db::run_migrations(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO users (id, username, email, password, role, verified, full_name, phone_number)
             VALUES ('guard', 'guard', 'guard@example.test', 'fixture', 'guard', true, 'Fixture Guard', '')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let token =
            utils::generate_access_token("guard", "guard@example.test", "guard", true).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("Authorization", format!("Bearer {token}").parse().unwrap());
        let state = State(Arc::new(pool.clone()));
        let write = |available, note: &str| {
            set_availability(
                state.clone(),
                headers.clone(),
                Json(SetAvailabilityRequest {
                    guard_id: "guard".into(),
                    available: Some(available),
                    available_from: None,
                    available_to: None,
                    notes: Some(note.into()),
                }),
            )
        };
        let (first, second) = tokio::join!(write(true, "available"), write(false, "unavailable"));
        assert!(first.is_ok());
        assert!(second.is_ok());
        let stored: Vec<(bool, String)> = sqlx::query_as(
            "SELECT available, notes FROM guard_availability WHERE guard_id = 'guard'",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(stored.len(), 1);
        let Json(current) = get_guard_availability(state, headers, Path("guard".into()))
            .await
            .unwrap();
        assert_eq!(current["available"], stored[0].0);
        assert_eq!(current["notes"], stored[0].1);
        assert_eq!(
            current["notes"],
            if stored[0].0 {
                "available"
            } else {
                "unavailable"
            }
        );
    }

    #[sqlx::test(migrations = false)]
    #[ignore = "requires an isolated PostgreSQL instance"]
    async fn geofenced_attendance_and_due_checkout_share_one_schedule_status(pool: PgPool) {
        crate::db::run_migrations(&pool).await.unwrap();
        sqlx::raw_sql(
            r#"
            INSERT INTO users (id, username, email, password, role, verified, full_name, phone_number, location_tracking_consent) VALUES
              ('leader', 'leader', 'leader@example.test', 'fixture', 'supervisor', true, 'Fixture Leader', '', false),
              ('guard', 'guard', 'guard@example.test', 'fixture', 'guard', true, 'Fixture Guard', '', true),
              ('other', 'other', 'other@example.test', 'fixture', 'guard', true, 'Other Guard', '', true);
            INSERT INTO client_sites (id, name, latitude, longitude) VALUES
              ('site', 'Fixture Post', 7.0, 125.0), ('other-site', 'Other Post', 7.0, 125.1);
            INSERT INTO site_geofences (id, client_site_id, zone_type, radius_km) VALUES
              ('zone', 'site', 'radius', 0.2), ('other-zone', 'other-site', 'radius', 0.2);
            INSERT INTO shifts (id, guard_id, client_site, start_time, end_time, status)
              VALUES ('fixture-shift', 'guard', ' fixture post ', NOW() - INTERVAL '20 minutes', NOW() + INTERVAL '2 hours', 'scheduled');
            INSERT INTO tracking_points
              (id, entity_type, entity_id, user_id, created_by, status, latitude, longitude, accuracy_meters, recorded_at, received_via_heartbeat)
              VALUES ('old-onsite', 'guard', 'guard', 'guard', 'guard', 'gps', 7.0,125.0,10,NOW() - INTERVAL '10 minutes',true),
                     ('display-marker', 'guard', 'guard', 'guard', 'guard', 'gps', 7.0,125.0,10,NOW(),false);
            "#,
        ).execute(&pool).await.unwrap();

        let token = |role, user: &str| {
            utils::generate_access_token(user, &format!("{user}@example.test"), role, true).unwrap()
        };
        let leader = token("supervisor", "leader");
        let guard = token("guard", "guard");
        let other = token("guard", "other");
        let auth_headers = |token: &str| {
            let mut headers = HeaderMap::new();
            headers.insert("Authorization", format!("Bearer {token}").parse().unwrap());
            headers
        };
        let shifts = |scope: Option<String>| {
            get_all_shifts(
                State(Arc::new(pool.clone())),
                auth_headers(&leader),
                Query(AllShiftsQuery {
                    page: None,
                    page_size: None,
                    scope,
                }),
            )
        };
        let check_in_request = || {
            check_in(
                State(Arc::new(pool.clone())),
                auth_headers(&guard),
                Json(CheckInRequest {
                    guard_id: "guard".into(),
                    shift_id: "fixture-shift".into(),
                }),
            )
        };
        let Json(before) = shifts(Some("today".into())).await.unwrap();
        assert_eq!(before["shifts"][0]["status"], "missed_check_in");
        assert!(
            matches!(check_in_request().await, Err(AppError::Conflict(message)) if message.contains("current location"))
        );

        let set_heartbeat = |id: &'static str, longitude: f64, accuracy: f64| {
            sqlx::query(r#"
                INSERT INTO tracking_points
                  (id, entity_type, entity_id, user_id, created_by, status, latitude, longitude, accuracy_meters, received_via_heartbeat)
                  VALUES ($1, 'guard', 'guard', 'guard', 'guard', 'gps', 7.0, $2, $3, true)
            "#).bind(id).bind(longitude).bind(accuracy).execute(&pool)
        };
        set_heartbeat("poor-gps", 125.0, 200.0).await.unwrap();
        assert!(
            matches!(check_in_request().await, Err(AppError::Conflict(message)) if message.contains("precise GPS"))
        );
        set_heartbeat("wrong-site", 125.1, 10.0).await.unwrap();
        for source in ["manual", "geofence"] {
            assert!(matches!(
                record_check_in(&pool, "guard", "fixture-shift", source).await,
                Err(AppError::Conflict(message)) if message.contains("assigned site")
            ));
        }
        let not_saved: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM attendance")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(not_saved, 0);

        set_heartbeat("current-onsite", 125.0, 10.0).await.unwrap();
        let (status, Json(check_in_result)) = check_in_request().await.unwrap();
        assert_eq!(status, StatusCode::CREATED);
        let (duplicate_status, Json(repeated)) = check_in_request().await.unwrap();
        assert_eq!(duplicate_status, StatusCode::OK);
        assert_eq!(check_in_result["attendanceId"], repeated["attendanceId"]);
        let attendance_id = check_in_result["attendanceId"].as_str().unwrap();
        let scheduled: (DateTime<Utc>, DateTime<Utc>) =
            sqlx::query_as("SELECT start_time, end_time FROM shifts WHERE id = 'fixture-shift'")
                .fetch_one(&pool)
                .await
                .unwrap();
        let edit = |shift: &str, guard_id: &str, site: &str, end_time: DateTime<Utc>| {
            update_shift(
                State(Arc::new(pool.clone())),
                auth_headers(&leader),
                Path(shift.to_string()),
                Json(CreateShiftRequest {
                    guard_id: guard_id.to_string(),
                    client_site: site.to_string(),
                    start_time: scheduled.0.to_rfc3339(),
                    end_time: end_time.to_rfc3339(),
                }),
            )
        };
        let remove = |shift: &str| {
            delete_shift(
                State(Arc::new(pool.clone())),
                auth_headers(&leader),
                Path(shift.to_string()),
            )
        };
        for (new_guard, new_site, new_end) in [
            ("other", " fixture post ", scheduled.1),
            ("guard", "other-site", scheduled.1),
            ("guard", " fixture post ", scheduled.1 + Duration::hours(1)),
        ] {
            assert!(matches!(
                edit("fixture-shift", new_guard, new_site, new_end).await,
                Err(AppError::Conflict(_))
            ));
        }
        assert!(matches!(
            remove("fixture-shift").await,
            Err(AppError::Conflict(_))
        ));
        let recorded: (String, String, String, DateTime<Utc>, DateTime<Utc>) = sqlx::query_as(
            "SELECT a.id, s.guard_id, s.client_site, s.start_time, s.end_time
             FROM shifts s JOIN attendance a ON a.shift_id = s.id
             WHERE s.id = 'fixture-shift'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            recorded,
            (
                attendance_id.to_string(),
                "guard".into(),
                " fixture post ".into(),
                scheduled.0,
                scheduled.1,
            )
        );
        sqlx::query(
            "INSERT INTO shifts (id, guard_id, client_site, start_time, end_time, status)
             VALUES ('untouched-shift', 'other', 'Other Post', $1, $2, 'scheduled')",
        )
        .bind(scheduled.0)
        .bind(scheduled.1)
        .execute(&pool)
        .await
        .unwrap();
        let Json(edited) = edit("untouched-shift", "other", "Fixture Post", scheduled.1)
            .await
            .unwrap();
        assert_eq!(edited["message"], "Shift updated successfully");
        let Json(removed) = remove("untouched-shift").await.unwrap();
        assert_eq!(removed["message"], "Shift deleted successfully");

        let dtr = |page, guard_id: &str| {
            super::super::dtr::get_dtr_report(
                State(Arc::new(pool.clone())),
                auth_headers(&leader),
                Query(super::super::dtr::DtrQuery {
                    guard_id: Some(guard_id.to_string()),
                    from: None,
                    to: None,
                    site: None,
                    status: Some("checked_in".into()),
                    page: Some(page),
                    page_size: Some(1),
                }),
            )
        };
        let Json(first) = dtr(1, "guard").await.unwrap();
        assert_eq!(first["items"][0]["attendanceId"], attendance_id);
        assert_eq!(first["total"], 1);
        let Json(tail) = dtr(2, "guard").await.unwrap();
        assert_eq!(tail["total"], 1);
        assert_eq!(tail["items"], json!([]));
        let Json(empty) = dtr(1, "other").await.unwrap();
        assert_eq!(empty["total"], 0);
        assert_eq!(empty["items"], json!([]));

        let legacy_replacement = |actor| {
            request_replacement(
                State(Arc::new(pool.clone())),
                auth_headers(actor),
                Json(RequestReplacementRequest {
                    original_guard_id: "guard".into(),
                    replacement_guard_id: "other".into(),
                    shift_id: "fixture-shift".into(),
                }),
            )
        };
        assert!(matches!(
            legacy_replacement(&guard).await,
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            legacy_replacement(&leader).await,
            Err(AppError::Conflict(_))
        ));
        let Json(on_duty) = shifts(Some("today".into())).await.unwrap();
        assert_eq!(on_duty["shifts"][0]["status"], "in_progress");
        assert_eq!(on_duty["shifts"][0]["missed_check_in"], false);

        let intent = |actor| {
            create_checkout_intent(
                State(Arc::new(pool.clone())),
                auth_headers(actor),
                Json(CheckOutRequest {
                    attendance_id: attendance_id.into(),
                    checkout_intent: None,
                }),
            )
        };
        let checkout = |actor, checkout_intent| {
            check_out(
                State(Arc::new(pool.clone())),
                auth_headers(actor),
                Json(CheckOutRequest {
                    attendance_id: attendance_id.into(),
                    checkout_intent,
                }),
            )
        };
        assert!(matches!(intent(&other).await, Err(AppError::Forbidden(_))));
        assert!(
            matches!(intent(&guard).await, Err(AppError::Conflict(message)) if message.contains("Philippine time"))
        );
        assert!(matches!(
            checkout(&guard, None).await,
            Err(AppError::Conflict(_))
        ));
        sqlx::query("UPDATE shifts SET end_time = clock_timestamp() WHERE id = 'fixture-shift'")
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            matches!(checkout(&guard, None).await, Err(AppError::Conflict(message)) if message.contains("fresh online confirmation"))
        );

        let Json(intent_payload) = intent(&guard).await.unwrap();
        let nonce = intent_payload["checkoutIntent"]
            .as_str()
            .unwrap()
            .to_owned();
        let Json(saved) = checkout(&guard, Some(nonce)).await.unwrap();
        assert_eq!(saved["message"], "Check-out recorded successfully");
        let Json(retry) = checkout(&guard, None).await.unwrap();
        assert_eq!(retry["message"], "Check-out already recorded");
        assert!(intent(&guard).await.unwrap().0["checkoutIntent"].is_null());
        for scope in [Some("today".into()), None] {
            let Json(result) = shifts(scope).await.unwrap();
            assert_eq!(result["shifts"][0]["status"], "completed");
            assert_eq!(result["shifts"][0]["missed_check_in"], false);
        }

        sqlx::query(
            "UPDATE shifts SET end_time = NOW() + INTERVAL '2 hours' WHERE id = 'fixture-shift'",
        )
        .execute(&pool)
        .await
        .unwrap();
        for scope in [Some("today".into()), None] {
            let Json(result) = shifts(scope).await.unwrap();
            assert_eq!(result["shifts"][0]["status"], "early_checkout_review");
        }
    }

    #[sqlx::test(migrations = false)]
    #[ignore = "requires an isolated PostgreSQL instance"]
    async fn supervisor_confirms_exact_remaining_shift_and_preserves_original_guard(pool: PgPool) {
        crate::db::run_migrations(&pool).await.unwrap();
        sqlx::query("INSERT INTO users (id, username, email, password, role, verified, full_name, phone_number) VALUES
            ('leader', 'leader', 'leader@example.test', 'fixture', 'supervisor', true, 'Fixture Leader', ''),
            ('original', 'original', 'original@example.test', 'fixture', 'guard', true, 'Original Guard', ''),
            ('replacement', 'replacement', 'replacement@example.test', 'fixture', 'guard', true, 'Replacement Guard', ''),
            ('backup', 'backup', 'backup@example.test', 'fixture', 'guard', true, 'Backup Guard', '')")
            .execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO client_sites (id, name, latitude, longitude) VALUES ('site', 'Fixture Post', 7, 125)")
            .execute(&pool).await.unwrap();
        let (version, original_start): (DateTime<Utc>, DateTime<Utc>) = sqlx::query_as(
            "INSERT INTO shifts (id, guard_id, client_site, start_time, end_time, status)
             VALUES ('target', 'original', 'Fixture Post', NOW() - INTERVAL '45 minutes', NOW() + INTERVAL '2 hours', 'scheduled')
             RETURNING updated_at, start_time",
        ).fetch_one(&pool).await.unwrap();
        let leader_token =
            utils::generate_access_token("leader", "leader@example.test", "supervisor", true)
                .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "Authorization",
            format!("Bearer {leader_token}").parse().unwrap(),
        );
        let Json(before) = get_all_shifts(
            State(Arc::new(pool.clone())),
            headers,
            Query(AllShiftsQuery {
                page: None,
                page_size: None,
                scope: Some("today".into()),
            }),
        )
        .await
        .unwrap();
        assert_eq!(before["shifts"][0]["missed_check_in"], true);
        assert_eq!(before["shifts"][0]["replacement_eligible"], true);
        assert_eq!(before["shifts"][0]["replacement_site_id"], "site");
        let submit = |id: &str, role: &str, confirmed: bool| {
            let token =
                utils::generate_access_token(id, "fixture@example.test", role, true).unwrap();
            let mut headers = HeaderMap::new();
            headers.insert("Authorization", format!("Bearer {token}").parse().unwrap());
            confirm_replacement(
                State(Arc::new(pool.clone())),
                headers,
                Json(ConfirmReplacementRequest {
                    shift_id: "target".into(),
                    original_guard_id: "original".into(),
                    replacement_guard_id: "replacement".into(),
                    shift_updated_at: version,
                    confirmed_available: confirmed,
                }),
            )
        };
        assert!(matches!(
            submit("original", "guard", true).await,
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            submit("leader", "supervisor", false).await,
            Err(AppError::BadRequest(_))
        ));
        let (first, second) = tokio::join!(
            submit("leader", "supervisor", true),
            submit("leader", "supervisor", true)
        );
        assert!(matches!(
            (first, second),
            (Ok(_), Err(AppError::Conflict(_))) | (Err(AppError::Conflict(_)), Ok(_))
        ));

        let (assigned, starts_at, status): (String, DateTime<Utc>, String) = sqlx::query_as(
            "SELECT guard_id, start_time, replacement_status FROM shifts WHERE id = 'target'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            (assigned.as_str(), status.as_str()),
            ("replacement", "accepted")
        );
        assert!(starts_at > original_start);
        let audit: (i64, Option<String>) = sqlx::query_as(
            "SELECT COUNT(*), MAX(metadata->>'originalGuardId') FROM audit_logs WHERE action_key = 'shift.replacement.confirmed' AND entity_id = 'target'",
        ).fetch_one(&pool).await.unwrap();
        assert_eq!(audit, (1, Some("original".into())));
        let attendance: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM attendance WHERE shift_id = 'target'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(attendance, 0);

        let retry_handoff = |shift_updated_at: DateTime<Utc>| {
            let mut headers = HeaderMap::new();
            headers.insert(
                "Authorization",
                format!("Bearer {leader_token}").parse().unwrap(),
            );
            confirm_replacement(
                State(Arc::new(pool.clone())),
                headers,
                Json(ConfirmReplacementRequest {
                    shift_id: "target".into(),
                    original_guard_id: "replacement".into(),
                    replacement_guard_id: "backup".into(),
                    shift_updated_at,
                    confirmed_available: true,
                }),
            )
        };
        assert!(matches!(
            retry_handoff(starts_at).await,
            Err(AppError::Conflict(_))
        ));

        let overdue_version: DateTime<Utc> = sqlx::query_scalar(
            "UPDATE shifts SET start_time = NOW() - INTERVAL '20 minutes', updated_at = NOW()
             WHERE id = 'target' RETURNING updated_at",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "Authorization",
            format!("Bearer {leader_token}").parse().unwrap(),
        );
        let Json(overdue) = get_all_shifts(
            State(Arc::new(pool.clone())),
            headers,
            Query(AllShiftsQuery {
                page: None,
                page_size: None,
                scope: Some("today".into()),
            }),
        )
        .await
        .unwrap();
        assert_eq!(overdue["shifts"][0]["replacement_eligible"], true);
        assert_eq!(overdue["shifts"][0]["guard_id"], "replacement");
        let candidates = crate::services::replacement_scoring_service::suggest_shift_replacement(
            &pool, "site", "target",
        )
        .await
        .unwrap();
        assert!(candidates.iter().any(|guard| guard.guard_id == "backup"));
        assert!(!candidates
            .iter()
            .any(|guard| guard.guard_id == "replacement"));
        let _ = retry_handoff(overdue_version).await.unwrap();
        let previous_guards: Vec<String> = sqlx::query_scalar(
            "SELECT absent_guard_id FROM smart_guard_replacements WHERE shift_id = 'target' ORDER BY created_at",
        ).fetch_all(&pool).await.unwrap();
        assert_eq!(previous_guards, ["original", "replacement"]);
    }
}
