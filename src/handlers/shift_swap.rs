use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::Deserialize;
use serde_json::json;
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::sync::Arc;

use crate::{
    error::{AppError, AppResult},
    utils,
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateSwapRequest {
    pub requester_id: Option<String>,
    pub target_id: String,
    pub shift_id: String,
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RespondSwapRequest {
    /// "accepted" or "declined"
    pub status: String,
}

fn guard_actor(headers: &HeaderMap) -> AppResult<utils::TokenClaims> {
    let actor = utils::require_min_role(headers, "guard")?;
    if utils::normalize_role(&actor.role) != "guard" {
        return Err(AppError::Forbidden("This action is for guards".into()));
    }
    Ok(actor)
}

fn swap_error(error: sqlx::Error) -> AppError {
    AppError::DatabaseError(format!("Shift swap database operation failed: {error}"))
}

async fn write_audit(
    tx: &mut Transaction<'_, Postgres>,
    actor: &str,
    swap_id: &str,
    action: &str,
    status: &str,
) -> AppResult<()> {
    sqlx::query(
        r#"INSERT INTO audit_logs (id, actor_user_id, action_key, entity_type, entity_id, result, metadata)
           VALUES ($1, $2, $3, 'shift_swap', $4, 'success', $5)"#,
    )
    .bind(utils::generate_id())
    .bind(actor)
    .bind(action)
    .bind(swap_id)
    .bind(json!({ "status": status }))
    .execute(&mut **tx)
    .await
    .map_err(swap_error)?;
    Ok(())
}

/// POST /api/shifts/swap-request — guard requests a shift swap with another guard
pub async fn create_swap_request(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<CreateSwapRequest>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let actor = guard_actor(&headers)?;
    if payload
        .requester_id
        .as_deref()
        .is_some_and(|id| id != actor.sub)
    {
        return Err(AppError::Forbidden(
            "The requester must be the signed-in guard".into(),
        ));
    }
    let target_id = payload.target_id.trim();
    let shift_id = payload.shift_id.trim();
    if target_id.is_empty() || shift_id.is_empty() || target_id == actor.sub {
        return Err(AppError::BadRequest(
            "A shift and a different target guard are required".to_string(),
        ));
    }

    let id = utils::generate_id();
    let mut tx = db.begin().await.map_err(swap_error)?;

    let created = sqlx::query(
        r#"
        INSERT INTO guard_shift_swaps
            (id, requester_id, target_id, shift_id, reason, status)
        SELECT $1, s.guard_id, target.id, s.id, $5, 'pending'
        FROM shifts s CROSS JOIN users target
        WHERE s.id = $4 AND s.guard_id = $2
          AND LOWER(BTRIM(s.status)) = 'scheduled' AND s.end_time > CURRENT_TIMESTAMP
          AND target.id = $3 AND LOWER(BTRIM(target.role)) = 'guard' AND target.verified
          AND COALESCE(target.approval_status, 'approved') = 'approved'
          AND LOWER(BTRIM(COALESCE(target.status, 'active'))) = 'active'
        FOR SHARE OF s, target
        "#,
    )
    .bind(&id)
    .bind(&actor.sub)
    .bind(target_id)
    .bind(shift_id)
    .bind(&payload.reason)
    .execute(&mut *tx)
    .await
    .map_err(swap_error)?;
    if created.rows_affected() == 0 {
        return Err(AppError::BadRequest(
            "Choose one of your scheduled shifts and an active guard".into(),
        ));
    }
    write_audit(&mut tx, &actor.sub, &id, "SHIFT_SWAP_REQUESTED", "pending").await?;
    tx.commit().await.map_err(swap_error)?;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": id, "message": "Shift swap request created" })),
    ))
}

/// GET /api/shifts/swap-requests — list all swap requests (supervisors/admins); guards see own
pub async fn list_swap_requests(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let actor = utils::require_min_role(&headers, "guard")?;
    let can_view_all = utils::role_rank(&actor.role).is_some_and(|rank| rank >= 2);
    let rows = sqlx::query(
        r#"
        SELECT
            s.id,
            s.requester_id,
            r.full_name AS requester_name,
            s.target_id,
            t.full_name AS target_name,
            s.shift_id,
            s.reason,
            s.status,
            s.responded_at,
            s.created_at
        FROM guard_shift_swaps s
        JOIN users r ON r.id = s.requester_id
        JOIN users t ON t.id = s.target_id
        WHERE $2 OR s.requester_id = $1 OR s.target_id = $1
        ORDER BY s.created_at DESC
        LIMIT 200
        "#,
    )
    .bind(&actor.sub)
    .bind(can_view_all)
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to list swap requests: {e}")))?;

    let items: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|row| {
            json!({
                "id":            row.get::<String, _>("id"),
                "requesterId":   row.get::<String, _>("requester_id"),
                "requesterName": row.get::<Option<String>, _>("requester_name"),
                "targetId":      row.get::<String, _>("target_id"),
                "targetName":    row.get::<Option<String>, _>("target_name"),
                "shiftId":       row.get::<String, _>("shift_id"),
                "reason":        row.get::<Option<String>, _>("reason"),
                "status":        row.get::<String, _>("status"),
                "respondedAt":   row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("responded_at"),
                "createdAt":     row.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
            })
        })
        .collect();

    Ok(Json(json!({ "swapRequests": items, "total": items.len() })))
}

/// PATCH /api/shifts/swap-requests/:id/respond — target guard accepts or declines
pub async fn respond_to_swap(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(swap_id): Path<String>,
    Json(payload): Json<RespondSwapRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let actor = guard_actor(&headers)?;
    let status = payload.status.trim().to_lowercase();
    if status != "accepted" && status != "declined" {
        return Err(AppError::BadRequest(
            "status must be 'accepted' or 'declined'".into(),
        ));
    }

    let mut tx = db.begin().await.map_err(swap_error)?;
    let (current, requester_id, shift_id) = sqlx::query_as::<_, (String, String, String)>(
        "SELECT status, requester_id, shift_id FROM guard_shift_swaps WHERE id = $1 AND target_id = $2 FOR UPDATE",
    )
    .bind(&swap_id)
    .bind(&actor.sub)
    .fetch_optional(&mut *tx)
    .await
    .map_err(swap_error)?
    .ok_or_else(|| AppError::NotFound("Swap request not found".into()))?;
    if current == "pending" {
        if status == "accepted" {
            let shift = sqlx::query_scalar::<_, String>(
                "SELECT id FROM shifts WHERE id = $1 AND guard_id = $2
                 AND LOWER(BTRIM(status)) = 'scheduled' AND end_time > CURRENT_TIMESTAMP FOR SHARE",
            )
            .bind(&shift_id)
            .bind(&requester_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(swap_error)?;
            if shift.is_none() {
                return Err(AppError::Conflict(
                    "The original shift is no longer available for swapping".into(),
                ));
            }
        }
        sqlx::query(
            "UPDATE guard_shift_swaps SET status = $1, responded_at = NOW(), updated_at = NOW() WHERE id = $2",
        )
        .bind(&status)
        .bind(&swap_id)
        .execute(&mut *tx)
        .await
        .map_err(swap_error)?;
        write_audit(
            &mut tx,
            &actor.sub,
            &swap_id,
            "SHIFT_SWAP_RESPONDED",
            &status,
        )
        .await?;
    } else if current != status {
        return Err(AppError::Conflict(
            "This swap request already has a response".into(),
        ));
    }
    tx.commit().await.map_err(swap_error)?;

    Ok(Json(
        json!({ "message": "Swap request updated", "status": status }),
    ))
}
