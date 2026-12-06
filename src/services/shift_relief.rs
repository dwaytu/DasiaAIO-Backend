use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};

use crate::{
    error::{AppError, AppResult},
    utils::generate_id,
};

type Time = DateTime<Utc>;

pub(crate) const STAFFED_SHIFT_STATUSES: &[&str] = &["scheduled", "in_progress", "active"];

pub(crate) async fn guard_has_shift_conflict(
    tx: &mut Transaction<'_, Postgres>,
    guard_id: &str,
    starts_at: Time,
    ends_at: Time,
    exclude_shift_id: Option<&str>,
) -> AppResult<bool> {
    sqlx::query_scalar(
        r#"SELECT EXISTS (
               SELECT 1 FROM shifts
               WHERE guard_id = $1 AND ($4::text IS NULL OR id <> $4)
                 AND status = ANY($5::text[])
                 AND start_time < $3 AND end_time > $2
           )"#,
    )
    .bind(guard_id)
    .bind(starts_at)
    .bind(ends_at)
    .bind(exclude_shift_id)
    .bind(STAFFED_SHIFT_STATUSES)
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| AppError::DatabaseError(format!("Failed to evaluate shift conflict: {error}")))
}

fn database_error(error: sqlx::Error) -> AppError {
    AppError::DatabaseError(format!("Shift relief: {error}"))
}

pub async fn migrate(db: &PgPool) -> AppResult<()> {
    let mut tx = db.begin().await.map_err(database_error)?;
    lock_request_key(&mut tx, "sentinel:shift-relief:migration").await?;
    sqlx::raw_sql(include_str!("shift_relief.sql"))
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;
    tx.commit().await.map_err(database_error)
}

#[derive(Debug, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct ReliefRequest {
    id: String,
    shift_id: String,
    guard_id: String,
    guard_name: String,
    site_name: String,
    shift_end_at: Time,
    reason: String,
    status: String,
    requested_at: Time,
    reported_departure_at: Option<Time>,
    received_departure_at: Option<Time>,
    reliever_id: Option<String>,
    reliever_name: Option<String>,
    relief_shift_id: Option<String>,
    assigned_at: Option<Time>,
    handed_off_at: Option<Time>,
    coverage_needed: bool,
}

const REQUEST_DETAILS: &str = r#"
    SELECT r.id, r.shift_id, r.guard_id,
           COALESCE(NULLIF(outgoing.full_name, ''), outgoing.username, 'Guard account unavailable') AS guard_name,
           r.site_name, r.shift_end_at, r.reason,
           CASE WHEN r.handed_off_at IS NOT NULL THEN 'completed'
                WHEN r.shift_end_at <= CURRENT_TIMESTAMP THEN 'expired'
                WHEN r.relief_shift_id IS NOT NULL THEN 'assigned'
                ELSE 'pending' END AS status,
           r.requested_at, r.reported_departure_at, r.received_departure_at,
           COALESCE(child.guard_id, r.reliever_id) AS reliever_id,
           COALESCE(NULLIF(reliever.full_name, ''), reliever.username) AS reliever_name,
           r.relief_shift_id, r.assigned_at, r.handed_off_at,
           (r.received_departure_at IS NOT NULL AND r.handed_off_at IS NULL
               AND r.shift_end_at > CURRENT_TIMESTAMP) AS coverage_needed
    FROM shift_relief_requests r
    LEFT JOIN shifts child ON child.id = r.relief_shift_id AND r.handed_off_at IS NULL
    LEFT JOIN users outgoing ON outgoing.id = r.guard_id
    LEFT JOIN users reliever ON reliever.id = COALESCE(child.guard_id, r.reliever_id)
"#;

pub async fn list(db: &PgPool, guard_id: Option<&str>) -> AppResult<Vec<ReliefRequest>> {
    let query = format!(
        "{REQUEST_DETAILS}
         WHERE ($1::text IS NULL OR r.guard_id = $1)
           AND (r.shift_end_at > CURRENT_TIMESTAMP OR r.requested_at >= CURRENT_TIMESTAMP - INTERVAL '30 days')
         ORDER BY coverage_needed DESC, (r.handed_off_at IS NULL AND r.shift_end_at > CURRENT_TIMESTAMP) DESC,
           r.requested_at DESC"
    );
    sqlx::query_as(&query)
        .bind(guard_id)
        .fetch_all(db)
        .await
        .map_err(database_error)
}

async fn detail(tx: &mut PgConnection, request_id: &str) -> AppResult<ReliefRequest> {
    let query = format!("{REQUEST_DETAILS} WHERE r.id = $1");
    sqlx::query_as(&query)
        .bind(request_id)
        .fetch_optional(tx)
        .await
        .map_err(database_error)?
        .ok_or_else(request_unavailable)
}

fn request_unavailable() -> AppError {
    AppError::NotFound("Relief request unavailable.".into())
}

#[derive(sqlx::FromRow)]
struct Shift {
    guard_id: String,
    client_site: String,
    start_time: Time,
    end_time: Time,
    status: String,
}

async fn lock_shift(tx: &mut PgConnection, shift_id: &str) -> AppResult<Shift> {
    sqlx::query_as(
        "SELECT guard_id, client_site, start_time, end_time, status FROM shifts WHERE id = $1 FOR UPDATE",
    )
    .bind(shift_id)
    .fetch_optional(tx)
    .await
    .map_err(database_error)?
    .ok_or_else(|| AppError::NotFound("Shift unavailable.".into()))
}

#[derive(sqlx::FromRow)]
struct ReliefState {
    id: String,
    shift_id: String,
    guard_id: String,
    departure_request_id: Option<String>,
    received_departure_at: Option<Time>,
    reliever_id: Option<String>,
    relief_shift_id: Option<String>,
    handed_off_at: Option<Time>,
}

const RELIEF_STATE: &str = r#"
    SELECT id, shift_id, guard_id, departure_request_id, received_departure_at,
           reliever_id, relief_shift_id, handed_off_at FROM shift_relief_requests
"#;

async fn locked_state(tx: &mut PgConnection, shift_id: &str) -> AppResult<Option<ReliefState>> {
    let query = format!("{RELIEF_STATE} WHERE shift_id = $1 FOR UPDATE");
    sqlx::query_as(&query)
        .bind(shift_id)
        .fetch_optional(tx)
        .await
        .map_err(database_error)
}

async fn clock(tx: &mut PgConnection) -> AppResult<Time> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(tx)
        .await
        .map_err(database_error)
}

async fn lock_request_key(tx: &mut PgConnection, key: &str) -> AppResult<()> {
    // The two request-id columns share a namespace so an emergency upgrade can replay safely.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 74210303))")
        .bind(key)
        .execute(tx)
        .await
        .map_err(database_error)?;
    Ok(())
}

async fn audit(
    tx: &mut PgConnection,
    actor_id: &str,
    key: &str,
    request_id: &str,
    metadata: Value,
) -> AppResult<()> {
    sqlx::query(
        r#"INSERT INTO audit_logs (id, actor_user_id, action_key, entity_type, entity_id, result, metadata)
           VALUES ($1, $2, $3, 'shift_relief', $4, 'success', $5)"#,
    )
    .bind(generate_id())
    .bind(actor_id)
    .bind(key)
    .bind(request_id)
    .bind(metadata)
    .execute(tx)
    .await
    .map_err(database_error)?;
    Ok(())
}

async fn notify(
    tx: &mut PgConnection,
    recipient: Option<&str>,
    title: &str,
    message: &str,
    kind: &str,
    shift_id: &str,
) -> AppResult<()> {
    sqlx::query(
        r#"INSERT INTO notifications (id, user_id, title, message, type, related_shift_id)
           SELECT gen_random_uuid()::text, u.id, $2, $3, $4, $5 FROM users u
           WHERE COALESCE(u.status, 'active') = 'active' AND u.verified = true
             AND COALESCE(u.approval_status, 'approved') = 'approved'
             AND (u.id = $1 OR ($1::text IS NULL
                 AND LOWER(BTRIM(u.role)) IN ('supervisor', 'admin', 'superadmin')))"#,
    )
    .bind(recipient)
    .bind(title)
    .bind(message)
    .bind(kind)
    .bind(shift_id)
    .execute(tx)
    .await
    .map_err(database_error)?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct Site {
    name: String,
    geofenced: bool,
}

async fn active_site(tx: &mut PgConnection, assignment: &str) -> AppResult<Option<Site>> {
    let mut matches: Vec<Site> = sqlx::query_as(
        r#"SELECT s.name,
                  EXISTS (SELECT 1 FROM site_geofences f WHERE f.client_site_id = s.id AND f.is_active) AS geofenced
           FROM client_sites s
           WHERE s.is_active AND (
               s.id = BTRIM($1) OR (
                   LOWER(BTRIM($1)) NOT IN ('', '-', '—', 'n/a', 'na', 'none', 'unassigned')
                   AND LOWER(BTRIM(s.name)) = LOWER(BTRIM($1))
                   AND NOT EXISTS (SELECT 1 FROM client_sites exact WHERE exact.id = BTRIM($1))
               )
           )
           ORDER BY s.id LIMIT 2"#,
    )
    .bind(assignment)
    .fetch_all(tx)
    .await
    .map_err(database_error)?;
    Ok(if matches.len() == 1 {
        matches.pop()
    } else {
        None
    })
}

pub struct RequestInput {
    pub shift_id: String,
    pub reason: String,
    pub reported_departure_at: Option<Time>,
    pub request_id: String,
}

pub async fn request(db: &PgPool, guard_id: &str, input: RequestInput) -> AppResult<ReliefRequest> {
    let reason = input.reason.trim();
    if reason.is_empty() || reason.chars().count() > 300 {
        return Err(AppError::BadRequest(
            "Enter a reason of 1 to 300 characters.".into(),
        ));
    }
    let mut tx = db.begin().await.map_err(database_error)?;
    lock_request_key(&mut tx, &input.request_id).await?;
    let replay_query = format!("{RELIEF_STATE} WHERE id = $1 OR departure_request_id = $1");
    let replay: Option<ReliefState> = sqlx::query_as(&replay_query)
        .bind(&input.request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_error)?;
    if let Some(replay) = replay {
        if replay.guard_id != guard_id
            || replay.shift_id != input.shift_id
            || (input.reported_departure_at.is_some()
                && replay.departure_request_id.as_deref() != Some(input.request_id.as_str()))
        {
            return Err(AppError::Conflict(
                "This request ID is already in use.".into(),
            ));
        }
        let row = detail(&mut tx, &replay.id).await?;
        tx.commit().await.map_err(database_error)?;
        return Ok(row);
    }

    let shift = lock_shift(&mut tx, &input.shift_id).await?;
    if shift.guard_id != guard_id {
        return Err(AppError::NotFound(
            "Your assigned shift is unavailable.".into(),
        ));
    }
    let existing = locked_state(&mut tx, &input.shift_id).await?;
    if let Some(row) = &existing {
        if row.guard_id != guard_id {
            return Err(AppError::Conflict(
                "The shift already has relief history for another guard.".into(),
            ));
        }
        if input.reported_departure_at.is_none() || row.received_departure_at.is_some() {
            let row = detail(&mut tx, &row.id).await?;
            tx.commit().await.map_err(database_error)?;
            return Ok(row);
        }
    }
    let received_at = clock(&mut tx).await?;
    let immediate = input.reported_departure_at.is_some();
    let in_progress = matches!(
        shift.status.as_str(),
        "scheduled" | "in_progress" | "active"
    );
    let reconciles_saved_checkout = immediate
        && matches!(
            shift.status.as_str(),
            "authorized_early_release" | "completed"
        );
    if !(in_progress || reconciles_saved_checkout) || (!immediate && received_at >= shift.end_time)
    {
        return Err(AppError::Conflict(
            "Relief requires a checked-in shift with remaining coverage.".into(),
        ));
    }

    let (attendance_id, checked_in_at, previous_checkout): (String, Time, Option<Time>) =
        sqlx::query_as(
            r#"SELECT id, check_in_time, check_out_time FROM attendance
           WHERE shift_id = $1 AND guard_id = $2
             AND ((status = 'checked_in' AND check_out_time IS NULL)
                  OR ($3 AND check_out_time IS NOT NULL
                      AND status IN ('checked_out', 'completed', 'authorized_early_release')))
           ORDER BY check_in_time DESC LIMIT 1 FOR UPDATE"#,
        )
        .bind(&input.shift_id)
        .bind(guard_id)
        .bind(immediate)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_error)?
        .ok_or_else(|| {
            AppError::Conflict("Only the checked-in guard can request relief.".into())
        })?;

    let site_name = active_site(&mut tx, &shift.client_site)
        .await?
        .map_or_else(|| shift.client_site.clone(), |site| site.name);
    let request_id = existing
        .as_ref()
        .map_or(input.request_id.as_str(), |row| row.id.as_str());
    if let Some(reported_at) = input.reported_departure_at {
        // Preserve the reported device time while bounding the attendance duration with server evidence.
        if reported_at < checked_in_at - Duration::minutes(2)
            || reported_at > received_at + Duration::minutes(2)
            || reported_at >= shift.end_time
            || previous_checkout.is_some_and(|checkout| reported_at >= checkout)
        {
            return Err(AppError::BadRequest("The reported departure must be within the checked-in shift and recorded in the past.".into()));
        }
        let departure_at = reported_at.max(checked_in_at).min(received_at);
        sqlx::query(
            r#"UPDATE attendance SET status = 'emergency_departure', check_out_time = $2, updated_at = $3
               WHERE id = $1"#,
        )
        .bind(&attendance_id)
        .bind(departure_at)
        .bind(received_at)
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;
        sqlx::query(
            "UPDATE shifts SET status = 'emergency_departure', updated_at = $2 WHERE id = $1",
        )
        .bind(&input.shift_id)
        .bind(received_at)
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;
    }
    sqlx::query(
        r#"INSERT INTO shift_relief_requests (
               id, shift_id, guard_id, site_name, shift_end_at, reason, requested_at,
               departure_request_id, reported_departure_at, received_departure_at
           ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
           ON CONFLICT (shift_id) DO UPDATE SET
               reason = EXCLUDED.reason, departure_request_id = EXCLUDED.departure_request_id,
               reported_departure_at = EXCLUDED.reported_departure_at,
               received_departure_at = EXCLUDED.received_departure_at"#,
    )
    .bind(request_id)
    .bind(&input.shift_id)
    .bind(guard_id)
    .bind(&site_name)
    .bind(shift.end_time)
    .bind(reason)
    .bind(received_at)
    .bind(
        input
            .reported_departure_at
            .map(|_| input.request_id.as_str()),
    )
    .bind(input.reported_departure_at)
    .bind(input.reported_departure_at.map(|_| received_at))
    .execute(&mut *tx)
    .await
    .map_err(database_error)?;

    let (title, kind, audit_key, message) = if immediate {
        let coverage_message = if existing
            .as_ref()
            .is_some_and(|row| row.handed_off_at.is_some())
        {
            "Review the departure. Relief coverage has already been confirmed."
        } else if received_at < shift.end_time {
            "Review the departure and confirm relief coverage."
        } else {
            "Review the departure for the ended shift."
        };
        (
            "Emergency departure reported",
            "shift_emergency_departure",
            "shift.relief.departure_reported",
            format!("A guard reported leaving {site_name}. {coverage_message}"),
        )
    } else {
        (
            "Reliever requested",
            "shift_relief_requested",
            "shift.relief.requested",
            format!("A checked-in guard requests relief at {site_name}. Review the relief queue."),
        )
    };
    notify(&mut tx, None, title, &message, kind, &input.shift_id).await?;
    audit(
        &mut tx,
        guard_id,
        audit_key,
        request_id,
        json!({ "shiftId": input.shift_id, "attendanceId": attendance_id,
                "reportedDepartureAt": input.reported_departure_at, "receivedAt": received_at,
                "previousCheckoutAt": previous_checkout }),
    )
    .await?;
    let row = detail(&mut tx, request_id).await?;
    tx.commit().await.map_err(database_error)?;
    Ok(row)
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Candidate {
    id: String,
    name: String,
}

async fn available_candidates(
    tx: &mut PgConnection,
    candidate_id: Option<&str>,
    excluded_guard_id: Option<&str>,
    exclude_shift_id: Option<&str>,
    starts_at: Time,
    ends_at: Time,
) -> AppResult<Vec<Candidate>> {
    sqlx::query_as(
        r#"SELECT u.id, COALESCE(NULLIF(u.full_name, ''), u.username) AS name
           FROM users u
           LEFT JOIN LATERAL (
               SELECT available, available_from, available_to FROM guard_availability
               WHERE guard_id = u.id
               ORDER BY updated_at DESC NULLS LAST, created_at DESC NULLS LAST, id DESC LIMIT 1
           ) a ON true
           WHERE ($1::text IS NULL OR u.id = $1) AND ($2::text IS NULL OR u.id <> $2)
             AND LOWER(BTRIM(u.role)) = 'guard' AND u.verified = true
             AND LOWER(BTRIM(COALESCE(u.approval_status, 'approved'))) = 'approved'
             AND LOWER(BTRIM(COALESCE(u.status, 'active'))) = 'active'
             AND COALESCE(a.available, true)
             AND (a.available_from IS NULL OR a.available_from <= $4)
             AND (a.available_to IS NULL OR a.available_to >= $5)
             AND NOT EXISTS (
                 SELECT 1 FROM shifts s
                 WHERE s.guard_id = u.id AND ($3::text IS NULL OR s.id <> $3)
                   AND s.status = ANY($6::text[])
                   AND s.start_time < $5 AND s.end_time > $4
             )
           ORDER BY LOWER(COALESCE(NULLIF(u.full_name, ''), u.username)), u.id"#,
    )
    .bind(candidate_id)
    .bind(excluded_guard_id)
    .bind(exclude_shift_id)
    .bind(starts_at)
    .bind(ends_at)
    .bind(STAFFED_SHIFT_STATUSES)
    .fetch_all(tx)
    .await
    .map_err(database_error)
}

pub(crate) async fn validate_staffing_candidate(
    tx: &mut Transaction<'_, Postgres>,
    candidate_id: &str,
    starts_at: Time,
    ends_at: Time,
    exclude_shift_id: Option<&str>,
) -> AppResult<()> {
    let candidate: Option<String> =
        sqlx::query_scalar("SELECT id FROM users WHERE id = $1 FOR UPDATE")
            .bind(candidate_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(database_error)?;
    if candidate.is_none() {
        return Err(AppError::Conflict(
            "The selected guard is unavailable.".into(),
        ));
    }
    sqlx::query("SELECT id FROM guard_availability WHERE guard_id = $1 FOR UPDATE")
        .bind(candidate_id)
        .execute(&mut **tx)
        .await
        .map_err(database_error)?;
    if available_candidates(
        tx,
        Some(candidate_id),
        None,
        exclude_shift_id,
        starts_at,
        ends_at,
    )
    .await?
    .is_empty()
    {
        return Err(AppError::Conflict(
            "The selected guard must be active, available, and free of overlapping shifts for the remaining coverage.".into(),
        ));
    }
    Ok(())
}

pub async fn candidates(db: &PgPool, request_id: &str) -> AppResult<Vec<Candidate>> {
    let mut conn = db.acquire().await.map_err(database_error)?;
    let query = format!("{RELIEF_STATE} WHERE id = $1");
    let state: ReliefState = sqlx::query_as(&query)
        .bind(request_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(database_error)?
        .ok_or_else(request_unavailable)?;
    let end: Time =
        sqlx::query_scalar("SELECT end_time FROM shifts WHERE id = $1 AND guard_id = $2")
            .bind(&state.shift_id)
            .bind(&state.guard_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(database_error)?
            .ok_or_else(request_unavailable)?;
    let now = clock(&mut conn).await?;
    if now >= end || state.relief_shift_id.is_some() {
        return Ok(Vec::new());
    }
    available_candidates(&mut conn, None, Some(&state.guard_id), None, now, end).await
}

pub async fn assign(
    db: &PgPool,
    actor_id: &str,
    request_id: &str,
    candidate_id: &str,
) -> AppResult<ReliefRequest> {
    let mut tx = db.begin().await.map_err(database_error)?;
    let original_shift_id: String =
        sqlx::query_scalar("SELECT shift_id FROM shift_relief_requests WHERE id = $1")
            .bind(request_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(database_error)?
            .ok_or_else(request_unavailable)?;
    let shift = lock_shift(&mut tx, &original_shift_id).await?;
    let state = locked_state(&mut tx, &original_shift_id)
        .await?
        .ok_or_else(request_unavailable)?;
    if let Some(assigned_guard) = state.reliever_id.as_deref() {
        if assigned_guard == candidate_id {
            let row = detail(&mut tx, request_id).await?;
            tx.commit().await.map_err(database_error)?;
            return Ok(row);
        }
        return Err(AppError::Conflict(
            "A reliever is already assigned. Refresh the relief queue.".into(),
        ));
    }
    let now = clock(&mut tx).await?;
    if state.guard_id != shift.guard_id
        || &shift.guard_id == candidate_id
        || now >= shift.end_time
        || !matches!(
            shift.status.as_str(),
            "scheduled" | "in_progress" | "active" | "emergency_departure"
        )
    {
        return Err(AppError::Conflict(
            "Select a different guard for an open shift that still needs relief.".into(),
        ));
    }
    if !active_site(&mut tx, &shift.client_site)
        .await?
        .is_some_and(|site| site.geofenced)
    {
        return Err(AppError::Conflict(
            "The assigned site needs an active geofence before a reliever can check in.".into(),
        ));
    }
    let starts_at = now.max(shift.start_time);
    validate_staffing_candidate(&mut tx, candidate_id, starts_at, shift.end_time, None).await?;
    let relief_shift_id = generate_id();
    sqlx::query(
        r#"INSERT INTO shifts (id, guard_id, start_time, end_time, client_site, status)
           VALUES ($1, $2, $3, $4, $5, 'scheduled')"#,
    )
    .bind(&relief_shift_id)
    .bind(candidate_id)
    .bind(starts_at)
    .bind(shift.end_time)
    .bind(&shift.client_site)
    .execute(&mut *tx)
    .await
    .map_err(database_error)?;
    sqlx::query(
        r#"UPDATE shift_relief_requests SET relief_shift_id = $2, reliever_id = $3,
                  assigned_by = $4, assigned_at = $5 WHERE id = $1"#,
    )
    .bind(request_id)
    .bind(&relief_shift_id)
    .bind(candidate_id)
    .bind(actor_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(database_error)?;
    notify(
        &mut tx,
        Some(candidate_id),
        "Relief shift assigned",
        "Open Mission and check in at the assigned site to confirm coverage.",
        "shift_relief_assigned",
        &relief_shift_id,
    )
    .await?;
    notify(
        &mut tx,
        Some(&state.guard_id),
        "Reliever assigned",
        "Your relief request was assigned. Coverage is confirmed when the reliever checks in.",
        "shift_reliever_assigned",
        &original_shift_id,
    )
    .await?;
    audit(
        &mut tx, actor_id, "shift.relief.assigned", request_id,
        json!({ "shiftId": original_shift_id, "relieverId": candidate_id, "reliefShiftId": relief_shift_id }),
    )
    .await?;
    let row = detail(&mut tx, request_id).await?;
    tx.commit().await.map_err(database_error)?;
    Ok(row)
}

pub(crate) async fn complete_handoff(
    tx: &mut Transaction<'_, Postgres>,
    shift_id: &str,
    guard_id: &str,
    now: Time,
) -> AppResult<()> {
    // The check-in transaction holds the reliever's shift lock before this hook runs.
    let original_shift_id: Option<String> = sqlx::query_scalar(
        "SELECT shift_id FROM shift_relief_requests WHERE relief_shift_id = $1 AND handed_off_at IS NULL",
    )
    .bind(shift_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(database_error)?;
    let Some(original_shift_id) = original_shift_id else {
        return Ok(());
    };
    let original = lock_shift(tx, &original_shift_id).await?;
    let state = locked_state(tx, &original_shift_id)
        .await?
        .ok_or_else(request_unavailable)?;
    if state.handed_off_at.is_some() || state.relief_shift_id.as_deref() != Some(shift_id) {
        return Ok(());
    }
    if state.received_departure_at.is_none() && state.guard_id == original.guard_id {
        let released = sqlx::query(
            r#"UPDATE attendance SET status = 'authorized_early_release', check_out_time = $3, updated_at = $3
               WHERE shift_id = $1 AND guard_id = $2 AND status = 'checked_in'
                 AND check_out_time IS NULL AND check_in_time <= $3"#,
        )
        .bind(&original_shift_id)
        .bind(&state.guard_id)
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(database_error)?;
        if released.rows_affected() > 0 {
            sqlx::query("UPDATE shifts SET status = 'authorized_early_release', updated_at = $2 WHERE id = $1")
                .bind(&original_shift_id)
                .bind(now)
                .execute(&mut **tx)
                .await
                .map_err(database_error)?;
        }
    }
    sqlx::query(
        "UPDATE shift_relief_requests SET handed_off_at = $2, reliever_id = $3 WHERE id = $1",
    )
    .bind(&state.id)
    .bind(now)
    .bind(guard_id)
    .execute(&mut **tx)
    .await
    .map_err(database_error)?;
    let message = "The reliever checked in at the assigned site. Coverage is confirmed.";
    notify(
        tx,
        None,
        "Relief coverage confirmed",
        message,
        "shift_relief_completed",
        &original_shift_id,
    )
    .await?;
    notify(
        tx,
        Some(&state.guard_id),
        "Relief handoff complete",
        message,
        "shift_relief_completed",
        &original_shift_id,
    )
    .await?;
    audit(
        tx,
        guard_id,
        "shift.relief.handoff_completed",
        &state.id,
        json!({ "shiftId": original_shift_id, "reliefShiftId": shift_id, "handedOffAt": now }),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(shift: &str, id: &str, departure: Option<Time>) -> RequestInput {
        RequestInput {
            shift_id: shift.into(),
            reason: "Fixture relief request".into(),
            reported_departure_at: departure,
            request_id: id.into(),
        }
    }

    async fn check_in_reliever(db: &PgPool, child_id: &str, guard_id: &str) -> Time {
        let mut tx = db.begin().await.unwrap();
        lock_shift(&mut tx, child_id).await.unwrap();
        let now = clock(&mut tx).await.unwrap();
        sqlx::query(
            "INSERT INTO attendance (id, shift_id, guard_id, check_in_time) VALUES ($1, $2, $3, $4)",
        )
        .bind(generate_id())
        .bind(child_id)
        .bind(guard_id)
        .bind(now)
        .execute(&mut *tx)
        .await
        .unwrap();
        complete_handoff(&mut tx, child_id, guard_id, now)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        now
    }

    #[sqlx::test(migrations = false)]
    #[ignore = "requires isolated PostgreSQL"]
    async fn relief_requests_record_emergencies_and_preserve_both_attendance_records(pool: PgPool) {
        crate::db::run_migrations(&pool).await.unwrap();
        sqlx::raw_sql(
            r#"
            INSERT INTO users (id, username, email, password, role, verified, full_name, phone_number)
            VALUES ('manager', 'manager', 'manager@example.test', 'fixture', 'supervisor', true, 'Manager', ''),
                   ('admin', 'admin', 'admin@example.test', 'fixture', 'admin', true, 'Admin', ''),
                   ('owner', 'owner', 'owner@example.test', 'fixture', 'superadmin', true, 'Owner', ''),
                   ('outgoing', 'outgoing', 'outgoing@example.test', 'fixture', 'guard', true, 'Outgoing', ''),
                   ('outgoing-2', 'outgoing-2', 'outgoing-2@example.test', 'fixture', 'guard', true, 'Outgoing 2', ''),
                   ('reliever', 'reliever', 'reliever@example.test', 'fixture', 'guard', true, 'Reliever', ''),
                   ('reliever-2', 'reliever-2', 'reliever-2@example.test', 'fixture', 'guard', true, 'Reliever 2', ''),
                   ('unavailable', 'unavailable', 'unavailable@example.test', 'fixture', 'guard', true, 'Unavailable', ''),
                   ('busy', 'busy', 'busy@example.test', 'fixture', 'guard', true, 'Busy', '');
            INSERT INTO client_sites (id, name, latitude, longitude)
              VALUES ('site', 'Guard Post', 7.447, 125.809);
            INSERT INTO site_geofences (id, client_site_id, zone_type, radius_km)
              VALUES ('zone', 'site', 'radius', 0.2);
            INSERT INTO shifts (id, guard_id, start_time, end_time, client_site)
              VALUES ('normal', 'outgoing', NOW()-INTERVAL '30 minutes', NOW()+INTERVAL '1 hour', 'Guard Post'),
                     ('emergency', 'outgoing-2', NOW()-INTERVAL '20 minutes', NOW()+INTERVAL '1 hour', 'site'),
                     ('busy-shift', 'busy', NOW()+INTERVAL '15 minutes', NOW()+INTERVAL '2 hours', 'site');
            INSERT INTO attendance (id, shift_id, guard_id, check_in_time)
              VALUES ('normal-att', 'normal', 'outgoing', NOW()-INTERVAL '30 minutes'),
                     ('emergency-att', 'emergency', 'outgoing-2', NOW()-INTERVAL '20 minutes');
            INSERT INTO guard_availability (id, guard_id, available)
              VALUES ('unavailable-slot', 'unavailable', false);
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();

        assert!(matches!(
            request(&pool, "reliever", input("normal", "wrong-guard", None)).await,
            Err(AppError::NotFound(_))
        ));
        let (original, duplicate) = tokio::join!(
            request(&pool, "outgoing", input("normal", "normal-request", None)),
            request(&pool, "outgoing", input("normal", "normal-request", None)),
        );
        assert_eq!(original.unwrap().status, "pending");
        assert_eq!(duplicate.unwrap().id, "normal-request");
        let alert_targets: Vec<String> = sqlx::query_scalar(
            "SELECT user_id FROM notifications WHERE type = 'shift_relief_requested' ORDER BY user_id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(alert_targets, ["admin", "manager", "owner"]);
        let candidates = candidates(&pool, "normal-request").await.unwrap();
        assert_eq!(
            candidates
                .iter()
                .map(|guard| guard.id.as_str())
                .collect::<Vec<_>>(),
            ["reliever", "reliever-2"]
        );
        assert!(matches!(
            assign(&pool, "manager", "normal-request", "busy").await,
            Err(AppError::Conflict(_))
        ));

        let assigned = assign(&pool, "manager", "normal-request", "reliever")
            .await
            .unwrap();
        let child = assigned.relief_shift_id.as_deref().unwrap();
        assert_eq!(assigned.status, "assigned");
        assert_eq!(
            assign(&pool, "manager", "normal-request", "reliever")
                .await
                .unwrap()
                .relief_shift_id
                .as_deref(),
            Some(child)
        );
        let still_checked_in: Option<Time> =
            sqlx::query_scalar("SELECT check_out_time FROM attendance WHERE id = 'normal-att'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(still_checked_in.is_none());
        let handoff = check_in_reliever(&pool, child, "reliever").await;
        let (status, scheduled_end, checked_out_at): (String, Time, Time) = sqlx::query_as(
            "SELECT s.status, s.end_time, a.check_out_time FROM shifts s JOIN attendance a ON s.id = a.shift_id WHERE s.id = 'normal'",
        )
        .fetch_one(&pool).await.unwrap();
        assert_eq!(
            (status.as_str(), scheduled_end, checked_out_at),
            ("authorized_early_release", assigned.shift_end_at, handoff)
        );

        // A delayed emergency report can arrive after the reliever's geofenced handoff.
        let departed_before_handoff = handoff - Duration::minutes(4);
        let late = request(
            &pool,
            "outgoing",
            input("normal", "late-emergency", Some(departed_before_handoff)),
        )
        .await
        .unwrap();
        assert_eq!(late.status, "completed");
        assert!(!late.coverage_needed);
        assert_eq!(late.reported_departure_at, Some(departed_before_handoff));
        assert!(late.received_departure_at.unwrap() > departed_before_handoff);
        assert_eq!(late.handed_off_at, Some(handoff));

        let reported_at = Utc::now() - Duration::minutes(3);
        let immediate = request(
            &pool,
            "outgoing-2",
            input("emergency", "emergency-request", Some(reported_at)),
        )
        .await
        .unwrap();
        assert!(immediate.coverage_needed);
        assert!(
            immediate.received_departure_at.unwrap() > immediate.reported_departure_at.unwrap()
        );
        assert_eq!(
            request(
                &pool,
                "outgoing-2",
                input("emergency", "emergency-request", Some(reported_at))
            )
            .await
            .unwrap()
            .received_departure_at,
            immediate.received_departure_at
        );
        let emergency_assigned = assign(&pool, "manager", &immediate.id, "reliever-2")
            .await
            .unwrap();
        assert!(emergency_assigned.coverage_needed);
        let emergency_child = emergency_assigned.relief_shift_id.as_deref().unwrap();
        check_in_reliever(&pool, emergency_child, "reliever-2").await;
        let done = list(&pool, Some("outgoing-2")).await.unwrap();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].status, "completed");
        assert!(!done[0].coverage_needed);
        let outgoing_status: String =
            sqlx::query_scalar("SELECT status FROM attendance WHERE id = 'emergency-att'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(outgoing_status, "emergency_departure");
        let separate_attendance: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM attendance WHERE shift_id = $1 AND guard_id = 'reliever-2' AND check_out_time IS NULL)",
        )
        .bind(emergency_child).fetch_one(&pool).await.unwrap();
        assert!(separate_attendance);
        let emergency_alerts: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM notifications WHERE related_shift_id = 'emergency' AND type = 'shift_emergency_departure'",
        )
        .fetch_one(&pool).await.unwrap();
        assert_eq!(emergency_alerts, 3);
    }
}
