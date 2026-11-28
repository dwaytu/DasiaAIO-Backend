use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::error::{AppError, AppResult};

type Time = DateTime<Utc>;

fn database_error(error: sqlx::Error) -> AppError {
    AppError::DatabaseError(format!("Attendance review: {error}"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewInput {
    request_id: Uuid,
    expected_version: String,
    outcome: String,
    reason: String,
    verified_check_in: Option<Time>,
    verified_check_out: Option<Time>,
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    shift_id: String,
    guard_id: String,
    guard_name: String,
    site: String,
    scheduled_start: Time,
    scheduled_end: Time,
    recorded_check_in: Option<Time>,
    recorded_check_out: Option<Time>,
    check_in_source: Option<String>,
    status: String,
    allowed_outcomes: Vec<String>,
    handoff: Option<Value>,
    review: Option<Value>,
    version: String,
}

async fn evidence(conn: &mut PgConnection, shift_id: &str) -> AppResult<Evidence> {
    sqlx::query_as(
        r#"SELECT s.id AS shift_id, s.guard_id, COALESCE(NULLIF(g.full_name, ''), g.username) AS guard_name,
           s.client_site AS site, s.start_time AS scheduled_start, s.end_time AS scheduled_end,
           v.recorded_check_in, v.recorded_check_out, a.check_in_source, v.status,
           CASE WHEN v.reviewable AND v.recorded_check_in IS NULL
                     AND NOT EXISTS (SELECT 1 FROM punctuality_records p WHERE p.shift_id = s.id
                                    AND p.guard_id = s.guard_id AND p.actual_check_in_time IS NOT NULL)
                THEN ARRAY['partial_shift_worked', 'authorized_early_release', 'completed', 'absent']
                WHEN v.reviewable AND s.end_time <= CURRENT_TIMESTAMP
                THEN ARRAY['partial_shift_worked', 'authorized_early_release', 'completed']
                WHEN v.reviewable THEN ARRAY['partial_shift_worked', 'authorized_early_release']
                ELSE ARRAY[]::text[] END AS allowed_outcomes,
           CASE WHEN h.id IS NOT NULL THEN jsonb_build_object(
               'status', CASE WHEN h.handed_off_at IS NOT NULL THEN 'completed'
                              WHEN h.shift_end_at <= CURRENT_TIMESTAMP THEN 'expired'
                              WHEN h.relief_shift_id IS NOT NULL THEN 'assigned' ELSE 'pending' END,
               'reportedDepartureAt', h.reported_departure_at, 'receivedDepartureAt', h.received_departure_at,
               'handedOffAt', h.handed_off_at) END AS handoff,
           CASE WHEN r.id IS NOT NULL THEN jsonb_build_object(
               'id', r.id, 'outcome', r.outcome, 'reason', r.reason, 'reviewerName', r.reviewer_name,
               'reviewedAt', r.reviewed_at, 'verifiedCheckIn', r.verified_check_in,
               'verifiedCheckOut', r.verified_check_out) END AS review,
           md5(jsonb_build_array(s.guard_id, s.updated_at, s.start_time, s.end_time, s.client_site,
               v.original_status, v.recorded_check_in, v.recorded_check_out, r.id, h.assigned_at,
               h.received_departure_at, h.handed_off_at)::text) AS version
        FROM shifts s
        JOIN users g ON g.id = s.guard_id
        JOIN shift_attendance_review_states v ON v.shift_id = s.id
        LEFT JOIN shift_attendance_reviews r ON r.id = v.review_id
        LEFT JOIN shift_relief_requests h ON h.shift_id = s.id AND h.guard_id = s.guard_id
        LEFT JOIN LATERAL (
            SELECT check_in_source FROM attendance a WHERE a.shift_id = s.id AND a.guard_id = s.guard_id
            ORDER BY a.check_in_time, a.id LIMIT 1
        ) a ON true
        WHERE s.id = $1"#,
    )
    .bind(shift_id)
    .fetch_optional(conn)
    .await
    .map_err(database_error)?
    .ok_or_else(|| AppError::NotFound("Shift unavailable.".into()))
}

pub async fn get(db: &PgPool, shift_id: &str) -> AppResult<Evidence> {
    let mut conn = db.acquire().await.map_err(database_error)?;
    evidence(&mut conn, shift_id).await
}

fn validate_times(input: &ReviewInput, record: &Evidence, now: Time) -> AppResult<()> {
    if input.outcome == "absent" {
        if input.verified_check_in.is_some() || input.verified_check_out.is_some() {
            return Err(AppError::BadRequest(
                "An absence cannot have verified worked times.".into(),
            ));
        }
        return Ok(());
    }
    let start = input.verified_check_in.or(record.recorded_check_in);
    let end = input.verified_check_out.or(record.recorded_check_out);
    if start.is_some_and(|start| start > now)
        || end.is_some_and(|end| end > now)
        || start.zip(end).is_some_and(|(start, end)| start >= end)
    {
        return Err(AppError::BadRequest(
            "Verified times must be in order and cannot be in the future.".into(),
        ));
    }
    if input.outcome == "completed"
        && (input.verified_check_in.is_some() || input.verified_check_out.is_some())
        && (start.is_some_and(|start| start > record.scheduled_start)
            || end.is_some_and(|end| end < record.scheduled_end))
    {
        return Err(AppError::BadRequest(
            "Verified times for Completed must cover the scheduled shift.".into(),
        ));
    }
    if input.outcome != "completed" && end.is_some_and(|end| end >= record.scheduled_end) {
        return Err(AppError::BadRequest(
            "Early departures must end before the scheduled end.".into(),
        ));
    }
    if start.is_some_and(|start| start >= record.scheduled_end)
        || end.is_some_and(|end| end <= record.scheduled_start)
    {
        return Err(AppError::BadRequest(
            "Worked times must overlap the scheduled shift.".into(),
        ));
    }
    Ok(())
}

pub async fn save(
    db: &PgPool,
    shift_id: &str,
    reviewer_id: &str,
    input: ReviewInput,
) -> AppResult<Evidence> {
    let reason = input.reason.trim();
    if !(1..=500).contains(&reason.chars().count()) {
        return Err(AppError::BadRequest(
            "Enter a review reason of up to 500 characters.".into(),
        ));
    }
    let id = input.request_id.to_string();
    let mut tx = db.begin().await.map_err(database_error)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 603919))")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;
    let shift_exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM shifts WHERE id = $1 FOR UPDATE")
            .bind(shift_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(database_error)?;
    if shift_exists.is_none() {
        return Err(AppError::NotFound("Shift unavailable.".into()));
    }
    let current = evidence(&mut tx, shift_id).await?;
    let replay: Option<bool> = sqlx::query_scalar(
        r#"SELECT shift_id = $2 AND reviewer_id = $3 AND prior_version = $4 AND outcome = $5
           AND reason = $6 AND verified_check_in IS NOT DISTINCT FROM $7
           AND verified_check_out IS NOT DISTINCT FROM $8
           FROM shift_attendance_reviews WHERE id = $1"#,
    )
    .bind(&id)
    .bind(shift_id)
    .bind(reviewer_id)
    .bind(&input.expected_version)
    .bind(&input.outcome)
    .bind(reason)
    .bind(input.verified_check_in)
    .bind(input.verified_check_out)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_error)?;
    if let Some(replay) = replay {
        return if replay {
            Ok(current)
        } else {
            Err(AppError::Conflict(
                "This review request was already used.".into(),
            ))
        };
    }
    if input.expected_version != current.version {
        return Err(AppError::Conflict(
            "Attendance evidence changed. Reopen the review before saving.".into(),
        ));
    }
    if !current.allowed_outcomes.contains(&input.outcome) {
        return Err(AppError::Conflict(
            "This outcome is unavailable for the current attendance evidence.".into(),
        ));
    }
    validate_times(
        &input,
        &current,
        super::attendance_policy::server_time(&mut tx).await?,
    )?;
    sqlx::query(
        r#"INSERT INTO shift_attendance_reviews
            (id, shift_id, guard_id, reviewer_id, reviewer_name, prior_version, outcome, reason, verified_check_in, verified_check_out)
           SELECT $1, $2, $3, u.id, COALESCE(NULLIF(u.full_name, ''), u.username), $4, $5, $6, $7, $8
           FROM users u WHERE u.id = $9"#,
    )
    .bind(&id).bind(shift_id).bind(&current.guard_id).bind(&input.expected_version)
    .bind(&input.outcome).bind(reason).bind(input.verified_check_in).bind(input.verified_check_out)
    .bind(reviewer_id).execute(&mut *tx).await.map_err(database_error)?;
    sqlx::query(
        r#"INSERT INTO audit_logs (id, actor_user_id, action_key, entity_type, entity_id, result, metadata)
           VALUES ($1, $2, 'shift.attendance.reviewed', 'shift', $3, 'success', $4)"#,
    )
    .bind(crate::utils::generate_id()).bind(reviewer_id).bind(shift_id)
    .bind(json!({"reviewId": id, "guardId": current.guard_id, "previousOutcome": current.status, "outcome": input.outcome}))
    .execute(&mut *tx).await.map_err(database_error)?;
    let result = evidence(&mut tx, shift_id).await?;
    tx.commit().await.map_err(database_error)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn submission(id: Uuid, version: &str, outcome: &str) -> ReviewInput {
        ReviewInput {
            request_id: id,
            expected_version: version.into(),
            outcome: outcome.into(),
            reason: "Verified with the site duty log.".into(),
            verified_check_in: None,
            verified_check_out: None,
        }
    }

    #[sqlx::test(migrations = false)]
    #[ignore = "requires an isolated PostgreSQL instance"]
    async fn preserves_legacy_evidence_and_serializes_review_decisions(pool: PgPool) {
        crate::db::run_migrations(&pool).await.unwrap();
        sqlx::raw_sql(r#"
            INSERT INTO users(id, username, email, password, role, full_name, phone_number, verified) VALUES
                ('guard-fixture', 'guard-fixture', 'guard@example.test', 'fixture', 'guard', 'Guard Fixture', '', true),
                ('reviewer-a', 'reviewer-a', 'a@example.test', 'fixture', 'supervisor', 'Reviewer A', '', true),
                ('reviewer-b', 'reviewer-b', 'b@example.test', 'fixture', 'admin', 'Reviewer B', '', true);
            INSERT INTO shifts (id, guard_id, client_site, start_time, end_time, grace_period_minutes) VALUES
                ('upcoming', 'guard-fixture', 'East Gate', NOW()+INTERVAL '1 hour', NOW()+INTERVAL '5 hours', 15),
                ('grace', 'guard-fixture', 'East Gate', NOW()-INTERVAL '1 minute', NOW()+INTERVAL '1 hour', 15),
                ('late', 'guard-fixture', 'East Gate', NOW()-INTERVAL '1 hour', NOW()+INTERVAL '1 hour', 15),
                ('unverified', 'guard-fixture', 'Unassigned', NOW()-INTERVAL '5 minutes', NOW()-INTERVAL '1 minute', 15),
                ('early', 'guard-fixture', 'East Gate', NOW()-INTERVAL '9 hours', NOW()-INTERVAL '1 hour', 15),
                ('overnight', 'guard-fixture', 'East Gate', '2020-10-17 23:00:00+08', '2020-10-18 07:00:00+08', 15);
            INSERT INTO attendance (id, shift_id, guard_id, check_in_time, check_out_time, status)
                SELECT 'raw-early', id, guard_id, start_time, end_time-INTERVAL '1 hour', 'checked_out' FROM shifts WHERE id = 'early';
        "#).execute(&pool).await.unwrap();
        for (shift, status) in [
            ("upcoming", "scheduled"),
            ("grace", "awaiting_check_in"),
            ("late", "missed_check_in"),
            ("unverified", "attendance_unverified"),
            ("early", "early_checkout_review"),
            ("overnight", "attendance_unverified"),
        ] {
            assert_eq!(get(&pool, shift).await.unwrap().status, status);
        }
        let record = get(&pool, "early").await.unwrap();
        assert!(!record.allowed_outcomes.contains(&"absent".into()));
        let first_id = Uuid::new_v4();
        let first = save(
            &pool,
            "early",
            "reviewer-a",
            submission(first_id, &record.version, "partial_shift_worked"),
        );
        let second = save(
            &pool,
            "early",
            "reviewer-b",
            submission(Uuid::new_v4(), &record.version, "completed"),
        );
        let (first, second) = tokio::join!(first, second);
        assert_ne!(first.is_ok(), second.is_ok());
        let current = get(&pool, "early").await.unwrap();
        assert_eq!(current.recorded_check_out, record.recorded_check_out);
        assert_eq!(current.recorded_check_in, record.recorded_check_in);
        if first.is_ok() {
            let result = save(
                &pool,
                "early",
                "reviewer-a",
                submission(first_id, &record.version, "partial_shift_worked"),
            )
            .await
            .unwrap();
            assert_eq!(result.version, current.version);
        }
        let outcome = save(
            &pool,
            "early",
            "reviewer-a",
            submission(Uuid::new_v4(), &current.version, "authorized_early_release"),
        )
        .await
        .unwrap();
        assert_eq!(outcome.status, "authorized_early_release");
        let unverified = get(&pool, "unverified").await.unwrap();
        let absent = save(
            &pool,
            "unverified",
            "reviewer-b",
            submission(Uuid::new_v4(), &unverified.version, "absent"),
        )
        .await
        .unwrap();
        assert_eq!(absent.status, "absent");
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs WHERE action_key = 'shift.attendance.reviewed'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 3);
        crate::db::run_migrations(&pool).await.unwrap();
        assert_eq!(
            get(&pool, "early").await.unwrap().status,
            "authorized_early_release"
        );
    }
}
