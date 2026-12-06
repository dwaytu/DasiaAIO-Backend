use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;

use crate::{
    error::{AppError, AppResult},
    models::{CreateNotificationRequest, Notification},
    services::notification_delivery::validate_push_endpoint,
    utils,
};

#[derive(Deserialize)]
pub struct PushSubscribeRequest {
    #[serde(rename = "userId")]
    pub user_id: String,
    pub subscription: serde_json::Value,
}

const NOTIFICATION_PAGE_SIZE: u16 = 50;

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationFeedQuery {
    page_size: Option<u16>,
    cursor: Option<String>,
}

fn parse_feed_cursor(raw: &str) -> AppResult<(DateTime<Utc>, &str)> {
    let invalid = || AppError::BadRequest("Invalid notification cursor".into());
    let (created_at, id) = raw.split_once('|').ok_or_else(invalid)?;
    if created_at.len() > 40
        || id.is_empty()
        || id.chars().count() > 36
        || id.chars().any(char::is_control)
    {
        return Err(invalid());
    }
    let created_at = DateTime::parse_from_rfc3339(created_at)
        .map_err(|_| invalid())?
        .with_timezone(&Utc);
    Ok((created_at, id))
}

pub async fn get_user_notifications(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Query(query): Query<NotificationFeedQuery>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_self_or_min_role(&headers, &user_id, "supervisor")?;

    let paginated = query.page_size.is_some() || query.cursor.is_some();
    let page_size = query
        .page_size
        .unwrap_or(NOTIFICATION_PAGE_SIZE)
        .clamp(1, NOTIFICATION_PAGE_SIZE);
    let cursor = query.cursor.as_deref().map(parse_feed_cursor).transpose()?;
    let (before_time, before_id) = match cursor {
        Some((created_at, id)) => (Some(created_at), Some(id)),
        None => (None, None),
    };
    let mut notifications = sqlx::query_as::<_, Notification>(
        "SELECT id, user_id, title, message, type as notification_type, related_shift_id, related_request_id, read, created_at, updated_at
         FROM notifications 
         WHERE user_id = $1
           AND ($2::timestamptz IS NULL OR (created_at, id) < ($2, $3::varchar))
         ORDER BY created_at DESC, id DESC
         LIMIT $4",
    )
    .bind(&user_id)
    .bind(before_time)
    .bind(before_id)
    .bind(i64::from(page_size) + i64::from(paginated))
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?;

    let (total, unread_count, current_unread_count): (i64, i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COUNT(*) FILTER (WHERE read = false),
                COUNT(*) FILTER (WHERE read = false AND created_at >= CURRENT_TIMESTAMP - INTERVAL '7 days')
         FROM notifications WHERE user_id = $1",
    )
    .bind(&user_id)
    .fetch_one(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to count notifications: {e}")))?;

    let next_cursor = if paginated && notifications.len() > usize::from(page_size) {
        notifications.pop();
        notifications
            .last()
            .map(|row| format!("{}|{}", row.created_at.to_rfc3339(), row.id))
    } else {
        None
    };
    let mut feed = json!({
        "total": total,
        "unreadCount": unread_count,
        "currentUnreadCount": current_unread_count,
        "notifications": notifications
    });
    if paginated {
        feed["nextCursor"] = json!(next_cursor);
    }
    Ok(Json(feed))
}

// Get unread notifications count for a user
pub async fn get_unread_count(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_self_or_min_role(&headers, &user_id, "supervisor")?;

    let count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM notifications WHERE user_id = $1 AND read = false",
    )
    .bind(&user_id)
    .fetch_one(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?;

    Ok(Json(json!({
        "unreadCount": count
    })))
}

// Create a notification
pub async fn create_notification(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<CreateNotificationRequest>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    if payload.user_id.is_empty() || payload.title.is_empty() || payload.message.is_empty() {
        return Err(AppError::BadRequest(
            "User ID, title, and message are required".to_string(),
        ));
    }

    let _claims = utils::require_min_role(&headers, "supervisor")?;

    // Verify user exists
    sqlx::query("SELECT id FROM users WHERE id = $1")
        .bind(&payload.user_id)
        .fetch_optional(db.as_ref())
        .await
        .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?
        .ok_or_else(|| AppError::NotFound("User not found".to_string()))?;

    let id = utils::generate_id();

    sqlx::query(
        "INSERT INTO notifications (id, user_id, title, message, type, related_shift_id, related_request_id, read)
         VALUES ($1, $2, $3, $4, $5, $6, $7, false)",
    )
    .bind(&id)
    .bind(&payload.user_id)
    .bind(&payload.title)
    .bind(&payload.message)
    .bind(&payload.notification_type)
    .bind(&payload.related_shift_id)
    .bind(&payload.related_request_id)
    .execute(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create notification: {}", e)))?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "message": "Notification created successfully",
            "notificationId": id
        })),
    ))
}

// Mark notification as read
pub async fn mark_notification_read(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(notification_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    // Check if notification exists and enforce ownership/elevated access.
    let notif_user_id =
        sqlx::query_scalar::<_, String>("SELECT user_id FROM notifications WHERE id = $1")
            .bind(&notification_id)
            .fetch_optional(db.as_ref())
            .await
            .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?
            .ok_or_else(|| AppError::NotFound("Notification not found".to_string()))?;

    let _claims = utils::require_self_or_min_role(&headers, &notif_user_id, "supervisor")?;

    sqlx::query(
        "UPDATE notifications SET read = true, updated_at = CURRENT_TIMESTAMP WHERE id = $1",
    )
    .bind(&notification_id)
    .execute(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to mark notification as read: {}", e)))?;

    Ok(Json(json!({
        "message": "Notification marked as read"
    })))
}

// Mark one notification as unread for its owner.
pub async fn mark_notification_unread(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(notification_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let notif_user_id =
        sqlx::query_scalar::<_, String>("SELECT user_id FROM notifications WHERE id = $1")
            .bind(&notification_id)
            .fetch_optional(db.as_ref())
            .await
            .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?
            .ok_or_else(|| AppError::NotFound("Notification not found".to_string()))?;

    let _claims = utils::require_self_or_min_role(&headers, &notif_user_id, "supervisor")?;

    sqlx::query(
        "UPDATE notifications SET read = false, updated_at = CURRENT_TIMESTAMP WHERE id = $1",
    )
    .bind(&notification_id)
    .execute(db.as_ref())
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to mark notification as unread: {}", e))
    })?;

    Ok(Json(json!({
        "message": "Notification marked as unread"
    })))
}

// Mark all notifications as read for a user
pub async fn mark_all_read(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_self_or_min_role(&headers, &user_id, "supervisor")?;

    let result = sqlx::query(
        "UPDATE notifications SET read = true, updated_at = CURRENT_TIMESTAMP WHERE user_id = $1 AND read = false",
    )
    .bind(&user_id)
    .execute(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to mark notifications as read: {}", e)))?;

    Ok(Json(json!({
        "message": "All notifications marked as read",
        "updated": result.rows_affected()
    })))
}

// Mark all notifications as unread for a user.
pub async fn mark_all_unread(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_self_or_min_role(&headers, &user_id, "supervisor")?;

    let result = sqlx::query(
        "UPDATE notifications SET read = false, updated_at = CURRENT_TIMESTAMP WHERE user_id = $1 AND read = true",
    )
    .bind(&user_id)
    .execute(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to mark notifications as unread: {}", e)))?;

    Ok(Json(json!({
        "message": "All notifications marked as unread",
        "updated": result.rows_affected()
    })))
}

// Delete a notification
pub async fn delete_notification(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(notification_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let notif_user_id =
        sqlx::query_scalar::<_, String>("SELECT user_id FROM notifications WHERE id = $1")
            .bind(&notification_id)
            .fetch_optional(db.as_ref())
            .await
            .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?
            .ok_or_else(|| AppError::NotFound("Notification not found".to_string()))?;

    let _claims = utils::require_self_or_min_role(&headers, &notif_user_id, "supervisor")?;

    sqlx::query("DELETE FROM notifications WHERE id = $1")
        .bind(&notification_id)
        .execute(db.as_ref())
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to delete notification: {}", e)))?;

    Ok(Json(json!({
        "message": "Notification deleted successfully"
    })))
}

// Store a WebPush subscription for a user
pub async fn push_subscribe(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<PushSubscribeRequest>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let claims = utils::require_min_role(&headers, "guard")?;
    if claims.sub != payload.user_id {
        return Err(AppError::Forbidden(
            "Push subscriptions are registered by their recipient".to_string(),
        ));
    }

    let endpoint = payload
        .subscription
        .get("endpoint")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("subscription.endpoint is required".to_string()))?;
    let endpoint = validate_push_endpoint(endpoint).ok_or_else(|| {
        AppError::BadRequest("subscription.endpoint must use a supported Web Push provider".into())
    })?;

    let p256dh = payload
        .subscription
        .pointer("/keys/p256dh")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("subscription.keys.p256dh is required".to_string()))?
        .to_string();

    let auth = payload
        .subscription
        .pointer("/keys/auth")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("subscription.keys.auth is required".to_string()))?
        .to_string();

    let id = uuid::Uuid::new_v4().to_string();

    // Upsert — update keys if the same user+endpoint re-subscribes
    sqlx::query(
        "INSERT INTO push_subscriptions (id, user_id, endpoint, p256dh, auth)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (user_id, endpoint) DO UPDATE
         SET p256dh = EXCLUDED.p256dh,
             auth   = EXCLUDED.auth,
             updated_at = CURRENT_TIMESTAMP",
    )
    .bind(&id)
    .bind(&claims.sub)
    .bind(endpoint.as_str())
    .bind(&p256dh)
    .bind(&auth)
    .execute(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to save push subscription: {}", e)))?;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "message": "Push subscription saved" })),
    ))
}
