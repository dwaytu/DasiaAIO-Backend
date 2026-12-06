use chrono::{DateTime, Utc};
use sqlx::{PgPool, Row};
use std::sync::Arc;
use tracing::{error, info};

const DEFAULT_ALERT_INTERVAL_SECS: u64 = 60;
const DEFAULT_CHECK_IN_GRACE_MINUTES: i64 = 15;

fn alert_interval_secs() -> u64 {
    std::env::var("SHIFT_ALERT_INTERVAL_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_ALERT_INTERVAL_SECS)
}

pub(crate) fn check_in_grace_minutes() -> i64 {
    std::env::var("SHIFT_CHECK_IN_GRACE_MINUTES")
        .ok()
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|value| (0..=1440).contains(value))
        .unwrap_or(DEFAULT_CHECK_IN_GRACE_MINUTES)
}

/// Repeatedly alerts leadership when a scheduled guard has not checked in
/// after the configured grace period.
pub async fn run_shift_alert_loop(
    pool: Arc<PgPool>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let interval_duration = std::time::Duration::from_secs(alert_interval_secs());
    let mut interval = tokio::time::interval(interval_duration);

    info!(
        interval_secs = interval_duration.as_secs(),
        grace_minutes = check_in_grace_minutes(),
        "Shift attendance alert loop started"
    );

    while crate::shutdown::wait_for_tick(&mut shutdown, interval.tick()).await {
        match evaluate_missing_check_ins(&pool).await {
            Ok(created) if created > 0 => {
                info!(
                    notifications_created = created,
                    "Created missing check-in alerts"
                )
            }
            Ok(_) => {}
            Err(err) => error!("Missing check-in evaluation failed: {err}"),
        }
    }
}

async fn evaluate_missing_check_ins(pool: &PgPool) -> Result<usize, sqlx::Error> {
    let candidates = sqlx::query(
        r#"
        SELECT
            s.id AS shift_id,
            s.guard_id,
            COALESCE(NULLIF(g.full_name, ''), g.username) AS guard_name,
            s.client_site,
            s.start_time,
            COALESCE(s.grace_period_minutes::bigint, $1::bigint) AS grace_minutes,
            leadership.id AS recipient_id
        FROM shifts s
        JOIN users g ON g.id = s.guard_id
        CROSS JOIN users leadership
        WHERE s.status = 'scheduled'
          AND s.start_time <= CURRENT_TIMESTAMP - COALESCE(s.grace_period_minutes::bigint, $1::bigint) * INTERVAL '1 minute'
          AND s.end_time >= CURRENT_TIMESTAMP - INTERVAL '24 hours'
          AND LOWER(BTRIM(leadership.role)) IN ('supervisor', 'admin', 'superadmin')
          AND COALESCE(leadership.verified, true) = true
          AND COALESCE(leadership.status, 'active') = 'active'
          AND NOT EXISTS (
              SELECT 1
              FROM attendance a
              WHERE a.shift_id = s.id
                AND a.guard_id = s.guard_id
                AND a.check_in_time IS NOT NULL
          )
          AND NOT EXISTS (
              SELECT 1
              FROM notifications n
              WHERE n.user_id = leadership.id
                AND n.type = 'missing_check_in'
                AND n.related_shift_id = s.id
                AND n.created_at >= s.start_time
          )
        ORDER BY s.start_time ASC, leadership.id ASC
        "#,
    )
    .bind(check_in_grace_minutes())
    .fetch_all(pool)
    .await?;

    let mut notifications_created = 0;
    for candidate in candidates {
        let shift_id: String = candidate.try_get("shift_id")?;
        let guard_id: String = candidate.try_get("guard_id")?;
        let guard_name: String = candidate.try_get("guard_name")?;
        let client_site: String = candidate.try_get("client_site")?;
        let start_time: DateTime<Utc> = candidate.try_get("start_time")?;
        let grace_minutes: i64 = candidate.try_get("grace_minutes")?;
        let recipient_id: String = candidate.try_get("recipient_id")?;

        let mut tx = pool.begin().await?;
        let locked = sqlx::query_scalar::<_, String>(
            "SELECT id FROM shifts WHERE id = $1 FOR NO KEY UPDATE",
        )
        .bind(&shift_id)
        .fetch_optional(&mut *tx)
        .await?;
        if locked.is_none() {
            continue;
        }
        let inserted = sqlx::query(
            r#"INSERT INTO notifications
               (id, user_id, title, message, type, related_shift_id, read)
               SELECT $1, recipient.id, $3, $4, 'missing_check_in', s.id, false
               FROM shifts s CROSS JOIN users recipient
               WHERE s.id = $5 AND s.guard_id = $6 AND s.start_time = $7 AND s.client_site = $8
                 AND s.status = 'scheduled'
                 AND COALESCE(s.grace_period_minutes::bigint, $9) = $10
                 AND s.start_time <= CURRENT_TIMESTAMP - $10::bigint * INTERVAL '1 minute'
                 AND s.end_time >= CURRENT_TIMESTAMP - INTERVAL '24 hours'
                 AND recipient.id = $2
                 AND LOWER(BTRIM(recipient.role)) IN ('supervisor', 'admin', 'superadmin')
                 AND COALESCE(recipient.verified, true) = true
                 AND COALESCE(recipient.status, 'active') = 'active'
                 AND NOT EXISTS (
                     SELECT 1 FROM attendance a
                     WHERE a.shift_id = s.id AND a.guard_id = s.guard_id
                       AND a.check_in_time IS NOT NULL
                 )
                 AND NOT EXISTS (
                     SELECT 1 FROM notifications n
                     WHERE n.user_id = recipient.id AND n.type = 'missing_check_in'
                       AND n.related_shift_id = s.id AND n.created_at >= s.start_time
                 )"#,
        )
        .bind(crate::utils::generate_id())
        .bind(recipient_id)
        .bind("Missed Check-In Alert")
        .bind(format!(
            "{} has not checked in for the scheduled shift at {}. The shift started at {} and passed the {}-minute grace period.",
            guard_name,
            client_site,
            start_time.format("%I:%M %p"),
            grace_minutes
        ))
        .bind(shift_id)
        .bind(guard_id)
        .bind(start_time)
        .bind(client_site)
        .bind(check_in_grace_minutes())
        .bind(grace_minutes)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        notifications_created += usize::from(inserted.rows_affected() > 0);
    }

    Ok(notifications_created)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::postgres::PgPoolOptions;

    #[sqlx::test(migrations = false)]
    #[ignore = "requires an isolated PostgreSQL instance"]
    async fn missed_check_in_uses_real_time_and_the_shifts_grace_period(pool: PgPool) {
        crate::db::run_migrations(&pool).await.unwrap();
        let operational_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(pool.connect_options().as_ref().clone())
            .await
            .unwrap();
        sqlx::query("SELECT set_config('sentinel.reference_time', '2000-01-01T00:00:00Z', false)")
            .execute(&operational_pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO users (id, username, email, password, role, verified, full_name, phone_number) VALUES
            ('leader', 'leader', 'leader@example.test', 'fixture', 'supervisor', true, 'Fixture Leader', ''),
            ('guard', 'guard', 'guard@example.test', 'fixture', 'guard', true, 'Fixture Guard', '')")
            .execute(&operational_pool).await.unwrap();
        sqlx::query("INSERT INTO shifts (id, guard_id, client_site, start_time, end_time, status, grace_period_minutes) VALUES
            ('missed', 'guard', 'Fixture Post', NOW() - INTERVAL '10 minutes', NOW() + INTERVAL '1 hour', 'scheduled', 5),
            ('grace', 'guard', 'Fixture Post', NOW() - INTERVAL '10 minutes', NOW() + INTERVAL '1 hour', 'scheduled', 20)")
            .execute(&operational_pool).await.unwrap();
        let (first, second) = tokio::join!(
            evaluate_missing_check_ins(&operational_pool),
            evaluate_missing_check_ins(&pool),
        );
        assert_eq!(first.unwrap() + second.unwrap(), 1);
        assert_eq!(
            evaluate_missing_check_ins(&operational_pool).await.unwrap(),
            0
        );
        let related_shift: String = sqlx::query_scalar(
            "SELECT related_shift_id FROM notifications WHERE type = 'missing_check_in'",
        )
        .fetch_one(&operational_pool)
        .await
        .unwrap();
        assert_eq!(related_shift, "missed");
        sqlx::query("UPDATE notifications SET created_at = NOW() - INTERVAL '30 minutes' WHERE related_shift_id = 'missed'")
            .execute(&operational_pool).await.unwrap();
        sqlx::query("UPDATE shifts SET replacement_status = 'accepted' WHERE id = 'missed'")
            .execute(&operational_pool)
            .await
            .unwrap();
        assert_eq!(
            evaluate_missing_check_ins(&operational_pool).await.unwrap(),
            1
        );
        assert_eq!(
            evaluate_missing_check_ins(&operational_pool).await.unwrap(),
            0
        );
        operational_pool.close().await;
    }
}
