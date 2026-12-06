use chrono::{DateTime, Duration, Utc};
use rand::{rngs::OsRng, Rng};
use sqlx::{PgPool, Postgres, Transaction};
use std::{sync::Arc, time::Duration as StdDuration};

use crate::error::{AppError, AppResult};

const POLL_INTERVAL: u64 = 15;
const POST_CHECK_LOCK: i64 = 0x53454E54504F5354;

pub(crate) async fn migrate_post_checks(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    lock_post_checks(&mut tx).await?;
    sqlx::raw_sql(
        r#"
        CREATE TABLE IF NOT EXISTS post_check_sites (
            site_id VARCHAR(36) PRIMARY KEY REFERENCES client_sites(id) ON DELETE CASCADE,
            enabled BOOLEAN NOT NULL DEFAULT false,
            response_minutes INTEGER NOT NULL CHECK (response_minutes BETWEEN 2 AND 30),
            supervisor_id VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
        );

        CREATE TABLE IF NOT EXISTS post_check_exceptions (
            id VARCHAR(36) PRIMARY KEY,
            shift_id VARCHAR(36) NOT NULL,
            guard_id VARCHAR(36) NOT NULL,
            site_id VARCHAR(36) NOT NULL,
            kind TEXT NOT NULL CHECK (kind IN ('break', 'patrol', 'relief')),
            starts_at TIMESTAMPTZ NOT NULL,
            ends_at TIMESTAMPTZ NOT NULL CHECK (ends_at > starts_at),
            created_by VARCHAR(36) NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
            revoked_at TIMESTAMPTZ
        );

        CREATE TABLE IF NOT EXISTS post_checks (
            id VARCHAR(36) PRIMARY KEY,
            shift_id VARCHAR(36) NOT NULL,
            guard_id VARCHAR(36) NOT NULL,
            site_id VARCHAR(36) NOT NULL,
            shift_start_time TIMESTAMPTZ,
            shift_end_time TIMESTAMPTZ,
            scheduled_at TIMESTAMPTZ NOT NULL,
            sent_at TIMESTAMPTZ,
            due_at TIMESTAMPTZ,
            responded_at TIMESTAMPTZ,
            missed_at TIMESTAMPTZ,
            cancelled_at TIMESTAMPTZ,
            resolved_at TIMESTAMPTZ,
            resolved_by VARCHAR(36),
            method TEXT CHECK (method IN ('phone', 'site_contact', 'in_person')),
            outcome TEXT CHECK (outcome IN ('confirmed_present', 'confirmed_away', 'unable_to_verify')),
            notes TEXT,
            CHECK ((sent_at IS NULL AND due_at IS NULL)
                OR (sent_at IS NOT NULL AND due_at IS NOT NULL AND due_at > sent_at))
        );

        ALTER TABLE post_checks ADD COLUMN IF NOT EXISTS triggered_by VARCHAR(36);

        CREATE TABLE IF NOT EXISTS post_check_site_observations (
            shift_id VARCHAR(36) NOT NULL,
            guard_id VARCHAR(36) NOT NULL,
            site_id VARCHAR(36) NOT NULL,
            recorded_at TIMESTAMPTZ NOT NULL,
            PRIMARY KEY (shift_id, guard_id, site_id)
        );

        CREATE UNIQUE INDEX IF NOT EXISTS idx_post_checks_one_outstanding_shift
            ON post_checks (shift_id)
            WHERE cancelled_at IS NULL AND responded_at IS NULL AND missed_at IS NULL AND resolved_at IS NULL;
        CREATE INDEX IF NOT EXISTS idx_post_checks_guard_assignment
            ON post_checks (shift_id, guard_id, site_id);
        CREATE INDEX IF NOT EXISTS idx_post_checks_follow_up
            ON post_checks (site_id, missed_at DESC)
            WHERE missed_at IS NOT NULL AND resolved_at IS NULL;
        CREATE INDEX IF NOT EXISTS idx_post_check_exception_windows
            ON post_check_exceptions (shift_id, guard_id, site_id, starts_at, ends_at);

        CREATE OR REPLACE VIEW post_check_assignments AS
        SELECT s.id AS shift_id, s.guard_id, p.site_id, s.start_time, s.end_time,
               p.response_minutes, p.supervisor_id
        FROM shifts s
        JOIN users guard ON guard.id = s.guard_id
        JOIN LATERAL (
            SELECT COALESCE(MAX(site.id) FILTER (WHERE site.id = BTRIM(s.client_site)),
                            CASE WHEN COUNT(*) = 1 THEN MIN(site.id) END) AS id
            FROM client_sites site
            WHERE site.is_active
              AND LOWER(BTRIM(s.client_site)) NOT IN ('', 'n/a', 'na', 'none', 'unassigned', '-', '—')
              AND (site.id = BTRIM(s.client_site) OR LOWER(BTRIM(site.name)) = LOWER(BTRIM(s.client_site)))
        ) client ON client.id IS NOT NULL
        JOIN post_check_sites p ON p.site_id = client.id AND p.enabled
        WHERE LOWER(BTRIM(s.status)) IN ('scheduled', 'in_progress', 'active')
          AND LOWER(BTRIM(guard.role)) = 'guard'
          AND guard.verified = true
          AND LOWER(BTRIM(COALESCE(guard.status, 'active'))) = 'active'
          AND LOWER(BTRIM(COALESCE(guard.approval_status, 'approved'))) = 'approved'
          AND NOT EXISTS (
            SELECT 1 FROM attendance a
            WHERE a.shift_id = s.id AND a.guard_id = s.guard_id AND a.check_out_time IS NOT NULL
          );
        "#,
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

pub(crate) async fn lock_post_checks(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(POST_CHECK_LOCK)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn run_post_check_loop(
    pool: Arc<PgPool>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(StdDuration::from_secs(POLL_INTERVAL));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    while crate::shutdown::wait_for_tick(&mut shutdown, interval.tick()).await {
        if let Err(error) = evaluate_post_checks(&pool).await {
            tracing::error!(%error, "Post check evaluation failed");
        }
    }
}

pub(crate) async fn evaluate_post_checks(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    lock_post_checks(&mut tx).await?;
    let now = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await?;
    reconcile_in_flight(&mut tx, now).await?;
    plan_checks(&mut tx, now).await?;
    send_due_checks(&mut tx, now, None).await?;
    tx.commit().await
}

pub(crate) async fn reconcile_in_flight(
    tx: &mut Transaction<'_, Postgres>,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    // Match the current assignment for open checks. For an overdue sent check, preserve a
    // valid deadline if the recorded checkout or assignment change occurred afterward.
    sqlx::query(
        r#"
        WITH invalid AS (
            SELECT c.id
            FROM post_checks c
            LEFT JOIN post_check_assignments a
              ON a.shift_id = c.shift_id AND a.guard_id = c.guard_id AND a.site_id = c.site_id
             AND (c.shift_start_time IS NULL OR a.start_time = c.shift_start_time)
             AND (c.shift_end_time IS NULL OR a.end_time = c.shift_end_time)
            LEFT JOIN shifts s ON s.id = c.shift_id
            LEFT JOIN users guard ON guard.id = c.guard_id
            LEFT JOIN client_sites site ON site.id = c.site_id
            LEFT JOIN post_check_sites policy ON policy.site_id = c.site_id
            WHERE c.cancelled_at IS NULL AND c.responded_at IS NULL AND c.missed_at IS NULL
              AND c.resolved_at IS NULL
              AND (
                (c.sent_at IS NULL AND (
                    a.shift_id IS NULL
                    OR GREATEST(c.scheduled_at, $1) + a.response_minutes * INTERVAL '1 minute' > a.end_time
                    OR EXISTS (
                        SELECT 1 FROM post_check_exceptions e
                        WHERE e.shift_id = c.shift_id AND e.guard_id = c.guard_id AND e.site_id = c.site_id
                          AND e.revoked_at IS NULL
                          AND e.starts_at < GREATEST(c.scheduled_at, $1) + a.response_minutes * INTERVAL '1 minute'
                          AND e.ends_at > GREATEST(c.scheduled_at, $1)
                    )
                ))
                OR (c.sent_at IS NOT NULL AND (
                    EXISTS (
                        SELECT 1 FROM post_check_exceptions e
                        WHERE e.shift_id = c.shift_id AND e.guard_id = c.guard_id AND e.site_id = c.site_id
                          AND GREATEST(c.sent_at, e.starts_at, e.created_at)
                              < LEAST(c.due_at, e.ends_at, COALESCE(e.revoked_at, 'infinity'))
                    )
                    OR NOT (
                        COALESCE(a.end_time >= c.due_at AND (c.due_at <= $1 OR a.end_time > $1), false)
                        OR COALESCE(
                            c.due_at <= $1 AND COALESCE(c.shift_end_time, s.end_time) >= c.due_at
                            AND (s.updated_at >= c.due_at OR (
                                s.guard_id = c.guard_id
                                AND LOWER(BTRIM(s.status)) IN ('scheduled', 'in_progress', 'active')
                                AND (c.shift_start_time IS NULL OR s.start_time = c.shift_start_time)
                                AND (c.shift_end_time IS NULL OR s.end_time = c.shift_end_time)
                                AND (BTRIM(s.client_site) = site.id OR (
                                    LOWER(BTRIM(s.client_site)) = LOWER(BTRIM(site.name))
                                    AND NOT EXISTS (
                                        SELECT 1 FROM client_sites alternative
                                        WHERE alternative.id <> site.id AND alternative.is_active
                                          AND alternative.created_at <= c.due_at
                                          AND (
                                              alternative.id = BTRIM(s.client_site)
                                              OR LOWER(BTRIM(alternative.name)) = LOWER(BTRIM(s.client_site))
                                          )
                                    )
                                ))
                            ))
                            AND (guard.updated_at >= c.due_at OR (
                                LOWER(BTRIM(guard.role)) = 'guard' AND guard.verified = true
                                AND LOWER(BTRIM(COALESCE(guard.status, 'active'))) = 'active'
                                AND LOWER(BTRIM(COALESCE(guard.approval_status, 'approved'))) = 'approved'
                            ))
                            AND (site.is_active OR site.updated_at >= c.due_at)
                            AND (policy.enabled OR policy.updated_at >= c.due_at)
                            AND NOT EXISTS (
                                SELECT 1 FROM attendance ac
                                WHERE ac.shift_id = c.shift_id AND ac.guard_id = c.guard_id
                                  AND ac.check_out_time < c.due_at
                            ), false
                        )
                    )
                ))
              )
        ), cancelled AS (
            UPDATE post_checks c SET cancelled_at = $1 FROM invalid
            WHERE c.id = invalid.id RETURNING c.id
        )
        UPDATE notifications n SET read = true, updated_at = $1
        FROM cancelled WHERE n.id = cancelled.id AND n.type = 'post_check_prompt'
        "#,
    )
    .bind(now)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        r#"
        WITH missed AS (
            UPDATE post_checks SET missed_at = due_at
            WHERE sent_at IS NOT NULL AND due_at <= $1 AND cancelled_at IS NULL
              AND responded_at IS NULL AND missed_at IS NULL AND resolved_at IS NULL
            RETURNING id, shift_id, guard_id, site_id
        ), cleared_prompts AS (
            UPDATE notifications n SET read = true, updated_at = $1
            FROM missed WHERE n.id = missed.id AND n.type = 'post_check_prompt'
        )
        INSERT INTO notifications (id, user_id, title, message, type, related_shift_id, read)
        SELECT gen_random_uuid()::text, recipient.id, 'Missed post check',
               COALESCE(NULLIF(guard.full_name, ''), guard.username, 'The assigned guard')
               || ' missed a post check at ' || COALESCE(site.name, 'the assigned post')
               || '. Confirm the guard’s status and record the outcome.',
               'post_check_follow_up', m.shift_id, false
        FROM missed m
        LEFT JOIN users guard ON guard.id = m.guard_id
        LEFT JOIN client_sites site ON site.id = m.site_id
        LEFT JOIN post_check_sites p ON p.site_id = m.site_id
        LEFT JOIN users supervisor ON supervisor.id = p.supervisor_id
          AND LOWER(BTRIM(supervisor.role)) = 'supervisor' AND supervisor.verified = true
          AND LOWER(BTRIM(COALESCE(supervisor.status, 'active'))) = 'active'
          AND LOWER(BTRIM(COALESCE(supervisor.approval_status, 'approved'))) = 'approved'
        JOIN users recipient ON recipient.id = supervisor.id OR (
            supervisor.id IS NULL AND LOWER(BTRIM(recipient.role)) IN ('admin', 'superadmin')
            AND recipient.verified = true
            AND LOWER(BTRIM(COALESCE(recipient.status, 'active'))) = 'active'
            AND LOWER(BTRIM(COALESCE(recipient.approval_status, 'approved'))) = 'approved'
        )
        "#,
    )
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct PlannableAssignment {
    shift_id: String,
    guard_id: String,
    site_id: String,
    start_time: DateTime<Utc>,
    end_time: DateTime<Utc>,
    response_minutes: i32,
}

pub(crate) async fn trigger_manual_check(
    tx: &mut Transaction<'_, Postgres>,
    now: DateTime<Utc>,
    shift_id: &str,
    guard_id: &str,
    site_id: &str,
    request_id: &str,
    actor_id: &str,
) -> AppResult<bool> {
    let db_error =
        |error: sqlx::Error| AppError::DatabaseError(format!("Manual post check: {error}"));
    // The caller holds the scheduler's advisory lock until commit.
    let replay: Option<bool> = sqlx::query_scalar(
        r#"SELECT COALESCE(triggered_by = $5, false) AND shift_id = $2
                  AND guard_id = $3 AND site_id = $4 AND sent_at IS NOT NULL
           FROM post_checks WHERE id = $1"#,
    )
    .bind(request_id)
    .bind(shift_id)
    .bind(guard_id)
    .bind(site_id)
    .bind(actor_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?;
    if let Some(replay) = replay {
        return if replay {
            Ok(false)
        } else {
            Err(AppError::Conflict(
                "This post check request ID is already in use.".into(),
            ))
        };
    }

    reconcile_in_flight(tx, now).await.map_err(db_error)?;
    let assignment = sqlx::query_as::<_, PlannableAssignment>(
        r#"SELECT a.shift_id, a.guard_id, a.site_id, a.start_time, a.end_time, a.response_minutes
           FROM post_check_assignments a JOIN shifts s ON s.id = a.shift_id
           WHERE a.shift_id = $1 AND a.guard_id = $2 AND a.site_id = $3
           FOR UPDATE OF s"#,
    )
    .bind(shift_id)
    .bind(guard_id)
    .bind(site_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?
    .ok_or_else(|| {
        AppError::Conflict(
            "This pilot shift assignment is no longer available. Refresh post checks.".into(),
        )
    })?;
    if assignment.start_time > now
        || assignment.end_time < now + Duration::minutes(i64::from(assignment.response_minutes))
    {
        return Err(AppError::Conflict(
            "The shift must be active with enough time left for the full response window.".into(),
        ));
    }

    let awaiting_reply: bool = sqlx::query_scalar(
        r#"SELECT EXISTS (SELECT 1 FROM post_checks WHERE shift_id = $1 AND sent_at IS NOT NULL
           AND cancelled_at IS NULL AND responded_at IS NULL AND missed_at IS NULL AND resolved_at IS NULL)"#,
    )
    .bind(shift_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_error)?;
    if awaiting_reply {
        return Err(AppError::Conflict(
            "A post check is already awaiting a response for this shift.".into(),
        ));
    }

    sqlx::query(
        "UPDATE post_checks SET cancelled_at = $2 WHERE shift_id = $1 AND sent_at IS NULL AND cancelled_at IS NULL",
    )
    .bind(shift_id)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(db_error)?;
    sqlx::query(
        r#"INSERT INTO post_checks
           (id, shift_id, guard_id, site_id, scheduled_at, shift_start_time, shift_end_time, triggered_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"#,
    )
    .bind(request_id)
    .bind(shift_id)
    .bind(guard_id)
    .bind(site_id)
    .bind(now)
    .bind(assignment.start_time)
    .bind(assignment.end_time)
    .bind(actor_id)
    .execute(&mut **tx)
    .await
    .map_err(db_error)?;
    if send_due_checks(tx, now, Some(request_id))
        .await
        .map_err(db_error)?
        == 0
    {
        return Err(AppError::Conflict(
            "The response window overlaps an approved break, patrol, or relief window, or the shift assignment changed.".into(),
        ));
    }
    Ok(true)
}

async fn plan_checks(
    tx: &mut Transaction<'_, Postgres>,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let assignments = sqlx::query_as::<_, PlannableAssignment>(
        r#"SELECT shift_id, guard_id, site_id, start_time, end_time, response_minutes
           FROM post_check_assignments a
           WHERE a.start_time <= $1 AND a.end_time >= $1 + a.response_minutes * INTERVAL '1 minute'
             AND NOT EXISTS (
               SELECT 1 FROM post_checks c WHERE c.shift_id = a.shift_id AND c.guard_id = a.guard_id
                 AND c.site_id = a.site_id AND (c.shift_start_time IS NULL OR c.shift_start_time = a.start_time)
                 AND (c.shift_end_time IS NULL OR c.shift_end_time = a.end_time)
                 AND c.cancelled_at IS NULL
                 AND (c.triggered_by IS NULL OR
                      (c.responded_at IS NULL AND c.missed_at IS NULL AND c.resolved_at IS NULL))
             )"#,
    )
    .bind(now)
    .fetch_all(&mut **tx)
    .await?;

    for assignment in assignments {
        let windows = sqlx::query_as::<_, (DateTime<Utc>, DateTime<Utc>)>(
            r#"SELECT starts_at, ends_at FROM post_check_exceptions
               WHERE shift_id = $1 AND guard_id = $2 AND site_id = $3 AND revoked_at IS NULL
                 AND starts_at < $4 AND ends_at > $5 ORDER BY starts_at, ends_at"#,
        )
        .bind(&assignment.shift_id)
        .bind(&assignment.guard_id)
        .bind(&assignment.site_id)
        .bind(assignment.end_time)
        .bind(now)
        .fetch_all(&mut **tx)
        .await?;

        let response_window = Duration::minutes(i64::from(assignment.response_minutes));
        let Some(scheduled_at) =
            random_check_time(now, assignment.end_time, response_window, &windows)
        else {
            continue;
        };
        sqlx::query(
            r#"INSERT INTO post_checks (id, shift_id, guard_id, site_id, scheduled_at, shift_start_time, shift_end_time)
               VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING"#,
        )
        .bind(crate::utils::generate_id())
        .bind(assignment.shift_id)
        .bind(assignment.guard_id)
        .bind(assignment.site_id)
        .bind(scheduled_at)
        .bind(assignment.start_time)
        .bind(assignment.end_time)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

fn random_check_time(
    earliest: DateTime<Utc>,
    shift_end: DateTime<Utc>,
    response_window: Duration,
    exception_windows: &[(DateTime<Utc>, DateTime<Utc>)],
) -> Option<DateTime<Utc>> {
    let latest = shift_end - response_window;
    let latest_offset = (latest - earliest).num_microseconds()?;
    if latest_offset < 0 {
        return None;
    }

    let mut cursor = 0;
    let mut allowed = Vec::new();
    for &(starts, ends) in exception_windows {
        let last_safe_start = (starts - response_window - earliest).num_microseconds()?;
        let next_safe_start = (ends - earliest).num_microseconds()?;
        if cursor <= last_safe_start.min(latest_offset) {
            allowed.push((cursor, last_safe_start.min(latest_offset)));
        }
        cursor = cursor.max(next_safe_start);
        if cursor > latest_offset {
            break;
        }
    }
    if cursor <= latest_offset {
        allowed.push((cursor, latest_offset));
    }

    // Reserve a polling tick after the chosen time, including before exception boundaries.
    // If a short unblocked slot cannot accommodate the buffer, send at its first instant.
    let lead = i64::try_from(POLL_INTERVAL).ok()? * 1_000_000;
    let mut weighted = Vec::new();
    let mut total = 0;
    for (start, end) in allowed {
        let last = start.max(end - lead);
        let weight = last - start + 1;
        total += weight;
        weighted.push((start, weight));
    }
    if total == 0 {
        return None;
    }
    let mut target = OsRng.gen_range(0..total);
    for (start, weight) in weighted {
        if target < weight {
            return earliest.checked_add_signed(Duration::microseconds(start + target));
        }
        target -= weight;
    }
    None
}

async fn send_due_checks(
    tx: &mut Transaction<'_, Postgres>,
    now: DateTime<Utc>,
    only_id: Option<&str>,
) -> Result<u64, sqlx::Error> {
    let sent = sqlx::query(
        r#"
        WITH sent AS (
            UPDATE post_checks c SET sent_at = $1, due_at = $1 + a.response_minutes * INTERVAL '1 minute'
            FROM post_check_assignments a
            WHERE a.shift_id = c.shift_id AND a.guard_id = c.guard_id AND a.site_id = c.site_id
              AND (c.shift_start_time IS NULL OR a.start_time = c.shift_start_time)
              AND (c.shift_end_time IS NULL OR a.end_time = c.shift_end_time)
              AND a.start_time <= $1 AND a.end_time >= $1 + a.response_minutes * INTERVAL '1 minute'
              AND c.scheduled_at <= $1 AND c.sent_at IS NULL AND c.cancelled_at IS NULL
              AND ($2::varchar IS NULL OR c.id = $2)
              AND NOT EXISTS (
                SELECT 1 FROM post_check_exceptions e
                WHERE e.shift_id = c.shift_id AND e.guard_id = c.guard_id AND e.site_id = c.site_id
                  AND e.revoked_at IS NULL AND e.starts_at < $1 + a.response_minutes * INTERVAL '1 minute'
                  AND e.ends_at > $1
              )
            RETURNING c.id, c.guard_id, c.shift_id
        )
        INSERT INTO notifications (id, user_id, title, message, type, related_shift_id, read)
        SELECT id, guard_id, 'Post check requested',
               'Open SENTINEL and respond to the post check before its deadline.',
               'post_check_prompt', shift_id, false
        FROM sent
        "#,
    )
    .bind(now)
    .bind(only_id)
    .execute(&mut **tx)
    .await?;
    Ok(sent.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedules_only_when_the_response_window_fits() {
        let start = Utc::now();
        let response = Duration::minutes(2);
        let end = start + Duration::minutes(15);
        let break_start = start + Duration::minutes(5);
        let break_end = start + Duration::minutes(9);
        for _ in 0..32 {
            let check = random_check_time(start, end, response, &[(break_start, break_end)])
                .expect("schedule fits on either side of the break");
            assert!(check >= start && check + response <= end);
            assert!(check + response <= break_start || check >= break_end);
        }
        assert_eq!(
            random_check_time(start, start + response, response, &[]),
            Some(start)
        );
        assert!(random_check_time(start, end, response, &[(start, end)]).is_none());
    }

    #[sqlx::test(migrations = false)]
    #[ignore = "requires isolated PostgreSQL"]
    async fn manual_trigger_replays_safely_and_preserves_the_automatic_check(pool: PgPool) {
        crate::db::run_migrations(&pool).await.unwrap();
        sqlx::raw_sql(
            r#"
            INSERT INTO users (id, username, email, password, role, verified, full_name, phone_number)
              VALUES ('guard', 'guard', '', 'fixture', 'guard', true, 'Guard', '');
            INSERT INTO client_sites (id, name, latitude, longitude)
              VALUES ('site', 'Pilot Post', 0, 0);
            INSERT INTO post_check_sites (site_id, enabled, response_minutes)
              VALUES ('site', true, 5);
            INSERT INTO shifts (id, guard_id, start_time, end_time, client_site, status)
              VALUES ('shift', 'guard', NOW() - INTERVAL '10 minutes', NOW() + INTERVAL '2 hours', 'site', 'scheduled');
            INSERT INTO post_checks (id, shift_id, guard_id, site_id, scheduled_at)
              VALUES ('automatic', 'shift', 'guard', 'site', NOW() + INTERVAL '1 hour');
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();

        let mut tx = pool.begin().await.unwrap();
        lock_post_checks(&mut tx).await.unwrap();
        let now = Utc::now();
        assert!(
            trigger_manual_check(&mut tx, now, "shift", "guard", "site", "manual", "admin")
                .await
                .unwrap()
        );
        assert!(matches!(
            trigger_manual_check(&mut tx, now, "shift", "guard", "site", "other", "admin").await,
            Err(AppError::Conflict(_))
        ));
        tx.commit().await.unwrap();

        sqlx::query("UPDATE post_checks SET responded_at = clock_timestamp() WHERE id = 'manual'")
            .execute(&pool)
            .await
            .unwrap();
        let mut tx = pool.begin().await.unwrap();
        lock_post_checks(&mut tx).await.unwrap();
        assert!(!trigger_manual_check(
            &mut tx,
            Utc::now(),
            "shift",
            "guard",
            "site",
            "manual",
            "admin"
        )
        .await
        .unwrap());
        tx.commit().await.unwrap();
        let notification_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM notifications WHERE id = 'manual'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(notification_count, 1);

        evaluate_post_checks(&pool).await.unwrap();
        let resumed: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM post_checks WHERE shift_id = 'shift' AND triggered_by IS NULL AND cancelled_at IS NULL",
        )
        .fetch_one(&pool).await.unwrap();
        assert_eq!(resumed, 1);
    }

    #[sqlx::test(migrations = false)]
    #[ignore = "requires isolated PostgreSQL"]
    async fn post_checks_plan_notify_expire_and_replan_without_attendance(pool: PgPool) {
        crate::db::run_migrations(&pool).await.unwrap();
        sqlx::raw_sql(
            r#"
            INSERT INTO users (id, username, email, password, role, verified, full_name, phone_number)
              VALUES ('guard-a', 'guard-a', '', 'fixture', 'guard', true, 'Guard A', ''),
                     ('guard-b', 'guard-b', '', 'fixture', 'guard', true, 'Guard B', ''),
                     ('supervisor', 'supervisor', '', 'fixture', 'supervisor', true, 'Supervisor', ''),
                     ('admin', 'admin', '', 'fixture', 'admin', true, 'Admin', '');
            INSERT INTO client_sites (id, name, latitude, longitude)
              VALUES ('clear-site', 'Clear Post', 0, 0), ('ambiguous-site', 'Duplicate Post', 0, 0),
                     ('duplicate-site', ' duplicate post ', 0, 0);
            INSERT INTO post_check_sites (site_id, enabled, response_minutes, supervisor_id)
              VALUES ('clear-site', true, 2, 'supervisor'), ('ambiguous-site', true, 2, 'supervisor');
            INSERT INTO shifts (id, guard_id, start_time, end_time, client_site, status)
              VALUES ('shift-a', 'guard-a', NOW() - INTERVAL '40 minutes', NOW() + INTERVAL '30 minutes', ' clear post ', 'scheduled'),
                     ('shift-ambiguous', 'guard-b', NOW() - INTERVAL '10 minutes', NOW() + INTERVAL '20 minutes', 'Duplicate Post', 'scheduled');
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();

        let (first, second) =
            tokio::join!(evaluate_post_checks(&pool), evaluate_post_checks(&pool));
        first.unwrap();
        second.unwrap();
        let first_id: String =
            sqlx::query_scalar("SELECT id FROM post_checks WHERE shift_id = 'shift-a'")
                .fetch_one(&pool)
                .await
                .unwrap();
        let checks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM post_checks")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(checks, 1);

        // A relief window approved before the first send invalidates the planned check.
        sqlx::raw_sql(
            r#"
            UPDATE post_checks SET scheduled_at = NOW() WHERE shift_id = 'shift-a';
            INSERT INTO post_check_exceptions (id, shift_id, guard_id, site_id, kind, starts_at, ends_at, created_by)
              VALUES ('relief', 'shift-a', 'guard-a', 'clear-site', 'relief', NOW() - INTERVAL '1 minute', NOW() + INTERVAL '4 minutes', 'supervisor');
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        evaluate_post_checks(&pool).await.unwrap();
        let (replacement_plan, beyond_relief): (String, bool) = sqlx::query_as(
            r#"SELECT c.id, c.scheduled_at >= e.ends_at
               FROM post_checks c JOIN post_check_exceptions e ON e.shift_id = c.shift_id
               WHERE e.id = 'relief' AND c.cancelled_at IS NULL"#,
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_ne!(replacement_plan, first_id);
        assert!(beyond_relief);
        let notification_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM notifications")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(notification_count, 0);

        // Once the guard assignment changes, only the new assignment should receive a prompt.
        sqlx::query("UPDATE shifts SET guard_id = 'guard-b', updated_at = clock_timestamp() WHERE id = 'shift-a'")
            .execute(&pool).await.unwrap();
        evaluate_post_checks(&pool).await.unwrap();
        let replacement_guard: String = sqlx::query_scalar(
            "SELECT guard_id FROM post_checks WHERE shift_id = 'shift-a' AND cancelled_at IS NULL",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(replacement_guard, "guard-b");
        sqlx::query("UPDATE post_checks SET scheduled_at = NOW() WHERE cancelled_at IS NULL")
            .execute(&pool)
            .await
            .unwrap();
        evaluate_post_checks(&pool).await.unwrap();
        evaluate_post_checks(&pool).await.unwrap();
        let running: (String, String, bool) = sqlx::query_as(
            r#"SELECT n.user_id, n.type, c.due_at > c.sent_at
               FROM post_checks c JOIN notifications n ON n.id = c.id WHERE c.cancelled_at IS NULL"#,
        )
        .fetch_one(&pool).await.unwrap();
        assert_eq!(
            running,
            ("guard-b".to_string(), "post_check_prompt".to_string(), true)
        );

        // An approved patrol that intersects a pending response cancels it and permits replanning.
        sqlx::query(
            r#"INSERT INTO post_check_exceptions (id, shift_id, guard_id, site_id, kind, starts_at, ends_at, created_by)
               VALUES ('patrol', 'shift-a', 'guard-b', 'clear-site', 'patrol', NOW(), NOW() + INTERVAL '4 minutes', 'supervisor')"#,
        )
        .execute(&pool).await.unwrap();
        evaluate_post_checks(&pool).await.unwrap();
        let (pending, active_prompt_count, cancelled_prompt_count): (i64, i64, i64) = sqlx::query_as(
            r#"SELECT
                 (SELECT COUNT(*) FROM post_checks c JOIN post_check_exceptions e ON e.shift_id = c.shift_id
                   WHERE e.id = 'patrol' AND c.cancelled_at IS NULL AND c.sent_at IS NULL AND c.scheduled_at >= e.ends_at),
                 (SELECT COUNT(*) FROM notifications WHERE type = 'post_check_prompt' AND NOT read),
                 (SELECT COUNT(*) FROM notifications WHERE type = 'post_check_prompt' AND read)"#,
        )
        .fetch_one(&pool).await.unwrap();
        assert_eq!(
            (pending, active_prompt_count, cancelled_prompt_count),
            (1, 0, 1)
        );
        sqlx::raw_sql(
            r#"
            UPDATE post_check_exceptions SET revoked_at = NOW() WHERE id = 'patrol';
            UPDATE post_checks SET scheduled_at = NOW() WHERE cancelled_at IS NULL;
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        evaluate_post_checks(&pool).await.unwrap();

        // A genuine miss remains a miss if the worker resumes after a checkout that followed the deadline.
        sqlx::raw_sql(
            r#"
            UPDATE post_checks SET sent_at = NOW() - INTERVAL '6 minutes', due_at = NOW() - INTERVAL '4 minutes'
              WHERE sent_at IS NOT NULL AND cancelled_at IS NULL;
            INSERT INTO attendance (id, guard_id, shift_id, check_in_time, check_out_time)
              VALUES ('checkout', 'guard-b', 'shift-a', NOW() - INTERVAL '15 minutes', NOW() - INTERVAL '2 minutes');
            UPDATE post_check_sites SET enabled = false, updated_at = clock_timestamp() WHERE site_id = 'clear-site';
            UPDATE users SET status = 'inactive' WHERE id = 'supervisor';
            "#,
        )
        .execute(&pool)
        .await
        .unwrap();
        evaluate_post_checks(&pool).await.unwrap();
        evaluate_post_checks(&pool).await.unwrap();
        let follow_up: Vec<String> = sqlx::query_scalar(
            "SELECT user_id FROM notifications WHERE type = 'post_check_follow_up'",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(follow_up, vec!["admin".to_string()]);
        let (historical_miss, missed_prompt_cleared): (bool, bool) = sqlx::query_as(
            r#"SELECT c.missed_at = c.due_at AND c.cancelled_at IS NULL, n.read
               FROM post_checks c JOIN notifications n ON n.id = c.id WHERE c.missed_at IS NOT NULL"#,
        )
        .fetch_one(&pool).await.unwrap();
        assert!(historical_miss && missed_prompt_cleared);
        let recorded_attendance: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM attendance")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(recorded_attendance, 1);
    }
}
