use sqlx::PgPool;
use std::{sync::Arc, time::Duration};
use tokio::time::{interval, MissedTickBehavior};

async fn publish_pending_revocations(db: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"WITH delivered AS (
            DELETE FROM tracking_revocation_audit_outbox
            WHERE id IN (
                SELECT id FROM tracking_revocation_audit_outbox
                ORDER BY occurred_at, id
                LIMIT 50
                FOR UPDATE SKIP LOCKED
            )
            RETURNING id, actor_user_id, subject_user_id, occurred_at, source_ip, user_agent, metadata
        )
        INSERT INTO audit_logs (
            id, actor_user_id, action_key, entity_type, entity_id, result,
            reason, source_ip, user_agent, metadata, created_at
        )
        SELECT id, actor_user_id, 'TRACKING_CONSENT_REVOKED', 'tracking_consent',
               subject_user_id, 'success', 'User updated own location tracking consent',
               source_ip, user_agent, metadata, occurred_at
        FROM delivered"#,
    )
    .execute(db)
    .await?;
    Ok(())
}

pub async fn run_tracking_consent_audit_loop(
    db: Arc<PgPool>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut polls = interval(Duration::from_secs(5));
    polls.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut delivery_failed = false;
    while crate::shutdown::wait_for_tick(&mut shutdown, polls.tick()).await {
        match publish_pending_revocations(&db).await {
            Ok(()) => delivery_failed = false,
            Err(error) => {
                if !delivery_failed {
                    tracing::error!(%error, "Tracking revocation audit delivery failed; events remain queued");
                }
                delivery_failed = true;
            }
        }
    }
}
