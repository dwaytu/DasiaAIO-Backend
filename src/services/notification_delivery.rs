//! Asynchronous email and Web Push delivery for persisted notifications.
//!
//! Notification writes are intentionally kept inside the feature workflows. This
//! worker polls the durable notification records after the transaction commits,
//! so provider failures never roll back approvals, schedules, or incidents.

use chrono::{DateTime, Utc};
use reqwest::Url;
use serde_json::json;
use sqlx::{PgPool, Row};
use std::{sync::Arc, time::Duration};
use web_push::{
    ContentEncoding, IsahcWebPushClient, SubscriptionInfo, Urgency, VapidSignatureBuilder,
    WebPushClient, WebPushMessageBuilder,
};

const POLL_INTERVAL: Duration = Duration::from_secs(15);
const RETRY_INTERVAL: &str = "15 minutes";
const LOOKBACK_INTERVAL: &str = "7 days";
const MAX_BATCH_SIZE: i64 = 50;

pub(crate) fn validate_push_endpoint(raw: &str) -> Option<Url> {
    if raw.len() > 4096 || raw.chars().any(char::is_whitespace) || raw.contains('\\') {
        return None;
    }

    let url = Url::parse(raw).ok()?;
    if url.scheme() != "https"
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.path() == "/"
    {
        return None;
    }

    let domain = url.domain()?;
    let supported = match domain {
        "fcm.googleapis.com" => {
            url.path().starts_with("/wp/") || url.path().starts_with("/fcm/send/")
        }
        "updates.push.services.mozilla.com" => true,
        _ => domain.ends_with(".push.apple.com") || domain.ends_with(".notify.windows.com"),
    };
    supported.then_some(url)
}

#[derive(Debug, sqlx::FromRow)]
struct PendingNotification {
    id: String,
    user_id: String,
    email: String,
    title: String,
    message: String,
    email_sent_at: Option<DateTime<Utc>>,
    push_sent_at: Option<DateTime<Utc>>,
}

struct EmailConfig {
    api_key: String,
    from: String,
    client: reqwest::Client,
}

struct PushConfig {
    private_key: String,
    subject: String,
    client: IsahcWebPushClient,
}

pub async fn run_notification_delivery_loop(
    pool: Arc<PgPool>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let email_config = email_config();
    let push_config = push_config();

    tracing::info!(
        email_enabled = email_config.is_some(),
        push_enabled = push_config.is_some(),
        "Notification delivery worker started"
    );

    if email_config.is_none() {
        tracing::warn!(
            "Email notification delivery is disabled: configure RESEND_API_KEY and NOTIFICATION_EMAIL_ENABLED=true"
        );
    }
    if push_config.is_none() {
        tracing::warn!(
            "Push notification delivery is disabled: configure VAPID_PRIVATE_KEY and VAPID_SUBJECT"
        );
    }

    while !*shutdown.borrow() {
        if let Err(error) = process_pending_notifications(
            pool.as_ref(),
            email_config.as_ref(),
            push_config.as_ref(),
        )
        .await
        {
            tracing::error!(error = %error, "Notification delivery pass failed");
        }
        if !crate::shutdown::wait_for_tick(&mut shutdown, tokio::time::sleep(POLL_INTERVAL)).await {
            break;
        }
    }
}

fn email_config() -> Option<EmailConfig> {
    if !env_bool("NOTIFICATION_EMAIL_ENABLED", true) {
        return None;
    }

    let api_key = std::env::var("RESEND_API_KEY").ok()?.trim().to_string();
    if api_key.is_empty() {
        return None;
    }

    let from = std::env::var("RESEND_FROM_EMAIL")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "Sentinel DASIA <noreply@dasiasentinel.xyz>".to_string());

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|error| tracing::error!(%error, "Failed to initialize email delivery client"))
        .ok()?;
    Some(EmailConfig {
        api_key,
        from,
        client,
    })
}

fn push_config() -> Option<PushConfig> {
    let private_key = std::env::var("VAPID_PRIVATE_KEY").ok()?.trim().to_string();
    if private_key.is_empty() {
        return None;
    }

    let subject = std::env::var("VAPID_SUBJECT")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "mailto:noreply@dasiasentinel.xyz".to_string());

    Some(PushConfig {
        private_key,
        subject,
        client: IsahcWebPushClient::new()
            .map_err(|error| tracing::error!(?error, "Failed to initialize push delivery client"))
            .ok()?,
    })
}

fn env_bool(name: &str, default: bool) -> bool {
    match std::env::var(name) {
        Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => default,
        },
        Err(_) => default,
    }
}

async fn process_pending_notifications(
    pool: &PgPool,
    email: Option<&EmailConfig>,
    push: Option<&PushConfig>,
) -> Result<(), String> {
    if email.is_none() && push.is_none() {
        return Ok(());
    }

    for notification in pending_notifications(pool, email.is_some(), push.is_some())
        .await
        .map_err(|error| format!("failed to query pending notifications: {error}"))?
    {
        deliver_notification(pool, &notification, email, push).await;
    }
    Ok(())
}

async fn pending_notifications(
    pool: &PgPool,
    email_enabled: bool,
    push_enabled: bool,
) -> Result<Vec<PendingNotification>, sqlx::Error> {
    sqlx::query_as(
        r#"SELECT n.id, n.user_id, u.email, n.title, n.message,
                  n.email_sent_at, n.push_sent_at
           FROM notifications n
           JOIN users u ON u.id = n.user_id
           WHERE n.created_at >= CURRENT_TIMESTAMP - $1::TEXT::INTERVAL
             AND (($4 AND n.email_sent_at IS NULL) OR ($5 AND n.push_sent_at IS NULL))
             AND (n.delivery_last_attempt_at IS NULL
                  OR n.delivery_last_attempt_at < CURRENT_TIMESTAMP - $2::TEXT::INTERVAL)
             AND (n.type IS DISTINCT FROM 'post_check_prompt' OR EXISTS (
                 SELECT 1 FROM post_checks pc WHERE pc.id = n.id
                   AND pc.cancelled_at IS NULL AND pc.responded_at IS NULL
                   AND pc.missed_at IS NULL AND pc.due_at > CURRENT_TIMESTAMP
             ))
           ORDER BY n.created_at ASC, n.id ASC
           LIMIT $3"#,
    )
    .bind(LOOKBACK_INTERVAL)
    .bind(RETRY_INTERVAL)
    .bind(MAX_BATCH_SIZE)
    .bind(email_enabled)
    .bind(push_enabled)
    .fetch_all(pool)
    .await
}

async fn deliver_notification(
    pool: &PgPool,
    notification: &PendingNotification,
    email: Option<&EmailConfig>,
    push: Option<&PushConfig>,
) {
    let mut attempted = false;
    let mut errors = Vec::new();

    if notification.email_sent_at.is_none() {
        if let Some(config) = email {
            attempted = true;
            match send_email(config, notification).await {
                Ok(()) => {
                    if let Err(error) = mark_email_sent(pool, &notification.id).await {
                        errors.push(error);
                    }
                }
                Err(error) => errors.push(format!("email: {error}")),
            }
        }
    }

    if notification.push_sent_at.is_none() {
        if let Some(config) = push {
            attempted = true;
            match send_push(pool, config, notification).await {
                Ok(()) => {
                    if let Err(error) = mark_push_sent(pool, &notification.id).await {
                        errors.push(error);
                    }
                }
                Err(error) => errors.push(format!("push: {error}")),
            }
        }
    }

    if attempted {
        let error_text = if errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        };
        if let Err(error) = record_attempt(pool, &notification.id, error_text.as_deref()).await {
            tracing::error!(notification_id = %notification.id, error = %error, "Failed to record notification delivery attempt");
        }
    }
}

async fn send_email(
    config: &EmailConfig,
    notification: &PendingNotification,
) -> Result<(), String> {
    let html_body = format!(
        r#"<div style="font-family:Arial,sans-serif;max-width:640px;margin:0 auto">
             <h2>{}</h2>
             <p>{}</p>
             <p style="color:#667085;font-size:12px">This notification was generated by SENTINEL.</p>
           </div>"#,
        escape_html(&notification.title),
        escape_html(&notification.message)
    );

    let response = config
        .client
        .post("https://api.resend.com/emails")
        .header("Authorization", format!("Bearer {}", config.api_key))
        .json(&json!({
            "from": config.from,
            "to": [notification.email],
            "subject": format!("[SENTINEL] {}", notification.title),
            "html": html_body,
        }))
        .send()
        .await
        .map_err(|error| format!("email provider request failed: {error}"))?;

    if response.status().is_success() {
        Ok(())
    } else {
        Err(format!("email provider returned {}", response.status()))
    }
}

async fn send_push(
    pool: &PgPool,
    config: &PushConfig,
    notification: &PendingNotification,
) -> Result<(), String> {
    let subscriptions =
        sqlx::query("SELECT endpoint, p256dh, auth FROM push_subscriptions WHERE user_id = $1")
            .bind(&notification.user_id)
            .fetch_all(pool)
            .await
            .map_err(|error| format!("failed to load push subscriptions: {error}"))?;

    if subscriptions.is_empty() {
        // There is nothing to deliver for this channel. Mark it complete so the
        // worker does not repeatedly scan users who have not enabled push.
        return Ok(());
    }

    let payload = serde_json::to_vec(&json!({
        "title": notification.title,
        "body": notification.message,
        "url": "/",
        "tag": format!("sentinel-{}", notification.id),
        "requireInteraction": false,
    }))
    .map_err(|error| format!("failed to encode push payload: {error}"))?;

    let mut delivered = 0usize;
    let mut skipped = 0usize;
    let mut failures = Vec::new();
    for subscription in subscriptions {
        let endpoint: String = subscription
            .try_get("endpoint")
            .map_err(|error| format!("invalid push endpoint: {error}"))?;
        let Some(endpoint) = validate_push_endpoint(&endpoint) else {
            skipped += 1;
            continue;
        };
        let p256dh: String = subscription
            .try_get("p256dh")
            .map_err(|error| format!("invalid push key: {error}"))?;
        let auth: String = subscription
            .try_get("auth")
            .map_err(|error| format!("invalid push auth key: {error}"))?;

        // The locked Isahc transport does not follow redirects by default.
        let info = SubscriptionInfo::new(endpoint.as_str(), p256dh.as_str(), auth.as_str());
        let mut signature_builder = VapidSignatureBuilder::from_base64(&config.private_key, &info)
            .map_err(|error| format!("invalid VAPID private key: {error:?}"))?;
        signature_builder.add_claim("sub", config.subject.as_str());
        let signature = signature_builder
            .build()
            .map_err(|error| format!("failed to sign push message: {error:?}"))?;

        let mut message_builder = WebPushMessageBuilder::new(&info);
        message_builder.set_ttl(86_400);
        message_builder.set_urgency(Urgency::Normal);
        message_builder.set_payload(ContentEncoding::Aes128Gcm, &payload);
        message_builder.set_vapid_signature(signature);

        let message = message_builder
            .build()
            .map_err(|_| "failed to build push message".to_string())?;
        match tokio::time::timeout(Duration::from_secs(10), config.client.send(message)).await {
            Ok(Ok(())) => delivered += 1,
            Ok(Err(_)) => failures.push("push provider rejected the request"),
            Err(_) => failures.push("push provider request timed out"),
        }
    }

    if skipped > 0 {
        tracing::warn!(
            skipped,
            "Ignored stored Web Push subscriptions for unsupported endpoints"
        );
    }

    if delivered > 0 || failures.is_empty() {
        if !failures.is_empty() {
            tracing::warn!(
                notification_id = %notification.id,
                delivered,
                failed = failures.len(),
                "Some push subscriptions rejected a notification"
            );
        }
        Ok(())
    } else {
        Err(format!(
            "all push subscriptions failed: {}",
            failures.join("; ")
        ))
    }
}

async fn mark_email_sent(pool: &PgPool, notification_id: &str) -> Result<(), String> {
    sqlx::query("UPDATE notifications SET email_sent_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = $1")
        .bind(notification_id)
        .execute(pool)
        .await
        .map_err(|error| format!("failed to mark email delivery: {error}"))?;
    Ok(())
}

async fn mark_push_sent(pool: &PgPool, notification_id: &str) -> Result<(), String> {
    sqlx::query("UPDATE notifications SET push_sent_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = $1")
        .bind(notification_id)
        .execute(pool)
        .await
        .map_err(|error| format!("failed to mark push delivery: {error}"))?;
    Ok(())
}

async fn record_attempt(
    pool: &PgPool,
    notification_id: &str,
    error: Option<&str>,
) -> Result<(), String> {
    sqlx::query(
        "UPDATE notifications
         SET delivery_attempts = delivery_attempts + 1,
             delivery_last_attempt_at = CURRENT_TIMESTAMP,
             delivery_last_error = $2,
             updated_at = CURRENT_TIMESTAMP
         WHERE id = $1",
    )
    .bind(notification_id)
    .bind(error)
    .execute(pool)
    .await
    .map_err(|db_error| format!("failed to record delivery attempt: {db_error}"))?;
    Ok(())
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::{escape_html, pending_notifications, validate_push_endpoint, MAX_BATCH_SIZE};
    use sqlx::PgPool;

    #[sqlx::test(migrations = false)]
    #[ignore = "requires isolated PostgreSQL"]
    async fn delivery_batch_selects_pending_enabled_channels(pool: PgPool) -> sqlx::Result<()> {
        sqlx::raw_sql(
            "CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL);
             CREATE TABLE notifications (
                 id TEXT PRIMARY KEY, user_id TEXT, title TEXT, message TEXT, type TEXT,
                 created_at TIMESTAMPTZ, delivery_last_attempt_at TIMESTAMPTZ,
                 email_sent_at TIMESTAMPTZ, push_sent_at TIMESTAMPTZ
             );
             CREATE TABLE post_checks (
                 id TEXT, cancelled_at TIMESTAMPTZ, responded_at TIMESTAMPTZ,
                 missed_at TIMESTAMPTZ, due_at TIMESTAMPTZ
             );
             INSERT INTO users VALUES ('recipient', 'recipient@example.test');
             INSERT INTO notifications
             SELECT 'old-' || id, 'recipient', '', '', NULL, NOW() - INTERVAL '1 hour',
                    NULL, NOW(), NULL
             FROM generate_series(1, 60) id;
             INSERT INTO notifications VALUES
                 ('new', 'recipient', '', '', NULL, NOW(), NULL, NULL, NOW()),
                 ('retry', 'recipient', '', '', NULL, NOW(), NOW(), NULL, NULL),
                 ('cancelled', 'recipient', '', '', 'post_check_prompt', NOW(), NULL, NULL, NULL);
             INSERT INTO post_checks VALUES ('cancelled', NOW(), NULL, NULL, NOW() + INTERVAL '1 hour');",
        )
        .execute(&pool)
        .await?;

        let email = pending_notifications(&pool, true, false).await?;
        assert_eq!(email.len(), 1);
        assert_eq!(email[0].id, "new");
        let push = pending_notifications(&pool, false, true).await?;
        assert_eq!(push.len() as i64, MAX_BATCH_SIZE);
        assert!(push.iter().all(|row| row.id.starts_with("old-")));
        assert!(pending_notifications(&pool, false, false).await?.is_empty());
        Ok(())
    }

    #[test]
    fn web_push_accepts_supported_provider_urls() {
        for url in [
            "https://fcm.googleapis.com/wp/fixture",
            "https://fcm.googleapis.com/fcm/send/fixture",
            "https://updates.push.services.mozilla.com/wpush/v2/fixture",
            "https://web.push.apple.com/QHfixture",
            "https://wns2-par02p.notify.windows.com/w/?fixture",
        ] {
            assert!(validate_push_endpoint(url).is_some(), "{url}");
        }
    }

    #[test]
    fn web_push_rejects_urls_outside_the_delivery_policy() {
        for url in [
            "https://example.test/push/fixture",
            "https://fcm.googleapis.com.example.test/wp/fixture",
            "http://fcm.googleapis.com/wp/fixture",
            "https://fcm.googleapis.com/wp/fixture#fragment",
            "https://fcm.googleapis.com/",
            "https://fcm.googleapis.com/v1/projects/example",
        ] {
            assert!(validate_push_endpoint(url).is_none(), "{url}");
        }

        let mut alternate_port = validate_push_endpoint("https://fcm.googleapis.com/wp/fixture")
            .expect("canonical provider endpoint");
        alternate_port.set_port(Some(8443)).expect("valid port");
        assert!(validate_push_endpoint(alternate_port.as_str()).is_none());
    }

    #[test]
    fn email_content_escapes_untrusted_notification_text() {
        assert_eq!(
            escape_html(r#"<script>alert('x')</script>"#),
            "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;"
        );
    }
}
