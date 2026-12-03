use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Transaction};
use std::sync::Arc;

use crate::{
    error::{AppError, AppResult},
    models::{CreateIncidentRequest, Incident, UpdateIncidentStatusRequest},
    utils,
};

fn normalize_priority(priority: &str) -> AppResult<String> {
    let normalized = priority.trim().to_lowercase();
    match normalized.as_str() {
        "low" | "medium" | "high" | "critical" => Ok(normalized),
        _ => Err(AppError::BadRequest(
            "Invalid priority. Use low, medium, high, or critical".to_string(),
        )),
    }
}

fn normalize_status(status: &str) -> AppResult<String> {
    let normalized = status.trim().to_lowercase();
    match normalized.as_str() {
        "open" | "investigating" | "resolved" => Ok(normalized),
        _ => Err(AppError::BadRequest(
            "Invalid status. Use open, investigating, or resolved".to_string(),
        )),
    }
}

async fn record_incident_audit(
    tx: &mut Transaction<'_, Postgres>,
    headers: &HeaderMap,
    actor: &str,
    incident: &str,
    action: &str,
    metadata: Value,
) -> AppResult<()> {
    let user_agent = headers
        .get("user-agent")
        .and_then(|value| value.to_str().ok());
    let reason = metadata["status"]
        .as_u64()
        .map(|status| format!("HTTP {status}"));
    sqlx::query(
        r#"INSERT INTO audit_logs
               (id, actor_user_id, action_key, entity_type, entity_id, result, reason, source_ip, user_agent, metadata)
           VALUES ($1, $2, $3, 'incidents', $4, 'success', $5, $6, $7, $8)"#,
    )
    .bind(utils::generate_id())
    .bind(actor)
    .bind(action)
    .bind(incident)
    .bind(reason)
    .bind(utils::extract_requester(headers))
    .bind(user_agent)
    .bind(metadata)
    .execute(&mut **tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to audit incident write: {e}")))?;
    Ok(())
}

pub async fn create_incident(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<CreateIncidentRequest>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let claims = utils::require_min_role(&headers, "guard")?;

    if payload.title.trim().is_empty() {
        return Err(AppError::BadRequest("Title is required".to_string()));
    }
    if payload.description.trim().is_empty() {
        return Err(AppError::BadRequest("Description is required".to_string()));
    }
    if payload.location.trim().is_empty() {
        return Err(AppError::BadRequest("Location is required".to_string()));
    }

    let priority = normalize_priority(&payload.priority)?;
    let site_name = payload
        .site_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let incident_id = utils::generate_id();
    let mut tx = db
        .begin()
        .await
        .map_err(|e| AppError::DatabaseError(e.to_string()))?;

    sqlx::query(
        r#"INSERT INTO incidents (
               id, title, description, location, site_name, reported_by, status, priority
           ) VALUES ($1, $2, $3, $4, $5, $6, 'open', $7)"#,
    )
    .bind(&incident_id)
    .bind(payload.title.trim())
    .bind(payload.description.trim())
    .bind(payload.location.trim())
    .bind(site_name)
    .bind(&claims.sub)
    .bind(&priority)
    .execute(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create incident: {}", e)))?;

    record_incident_audit(
        &mut tx,
        &headers,
        &claims.sub,
        &incident_id,
        "POST /api/incidents",
        json!({"status": 201, "priority": priority}),
    )
    .await?;
    tx.commit()
        .await
        .map_err(|e| AppError::DatabaseError(e.to_string()))?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "message": "Incident reported successfully",
            "incidentId": incident_id
        })),
    ))
}

pub async fn get_incidents(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Query(pagination): Query<utils::PaginationQuery>,
) -> AppResult<Json<serde_json::Value>> {
    let token = utils::extract_bearer_token(&headers)?;
    let claims = utils::verify_token(&token)?;
    let actor_role = utils::normalize_role(&claims.role);

    let (page, page_size, offset) = utils::resolve_pagination(pagination, 50, 200);

    let (total, incidents) = if actor_role == "guard" {
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM incidents WHERE reported_by = $1")
                .bind(&claims.sub)
                .fetch_one(db.as_ref())
                .await
                .map_err(|e| {
                    AppError::DatabaseError(format!("Failed to fetch incidents count: {}", e))
                })?;

        let incidents = sqlx::query_as::<_, Incident>(
            r#"SELECT
                   i.id,
                   i.title,
                   i.description,
                   i.location,
                   i.site_name,
                   i.reported_by,
                   COALESCE(NULLIF(u.full_name, ''), u.username) AS reported_by_name,
                   i.status,
                   i.priority,
                   i.created_at,
                   i.updated_at
               FROM incidents i
               LEFT JOIN users u ON u.id = i.reported_by
               WHERE reported_by = $1
               ORDER BY i.created_at DESC
               LIMIT $2 OFFSET $3"#,
        )
        .bind(&claims.sub)
        .bind(page_size)
        .bind(offset)
        .fetch_all(db.as_ref())
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to fetch incidents: {}", e)))?;

        (total, incidents)
    } else {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM incidents")
            .fetch_one(db.as_ref())
            .await
            .map_err(|e| {
                AppError::DatabaseError(format!("Failed to fetch incidents count: {}", e))
            })?;

        let incidents = sqlx::query_as::<_, Incident>(
            r#"SELECT
                   i.id,
                   i.title,
                   i.description,
                   i.location,
                   i.site_name,
                   i.reported_by,
                   COALESCE(NULLIF(u.full_name, ''), u.username) AS reported_by_name,
                   i.status,
                   i.priority,
                   i.created_at,
                   i.updated_at
               FROM incidents i
               LEFT JOIN users u ON u.id = i.reported_by
               ORDER BY i.created_at DESC
               LIMIT $1 OFFSET $2"#,
        )
        .bind(page_size)
        .bind(offset)
        .fetch_all(db.as_ref())
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to fetch incidents: {}", e)))?;

        (total, incidents)
    };

    Ok(Json(json!({
        "total": total,
        "page": page,
        "pageSize": page_size,
        "incidents": incidents
    })))
}

pub async fn get_active_incidents(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Query(pagination): Query<utils::PaginationQuery>,
) -> AppResult<Json<serde_json::Value>> {
    let token = utils::extract_bearer_token(&headers)?;
    let claims = utils::verify_token(&token)?;
    let actor_role = utils::normalize_role(&claims.role);

    let (page, page_size, offset) = utils::resolve_pagination(pagination, 50, 200);

    let (total, incidents) = if actor_role == "guard" {
        let total: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*) FROM incidents WHERE status IN ('open', 'investigating') AND reported_by = $1",
                )
                .bind(&claims.sub)
                .fetch_one(db.as_ref())
                .await
                .map_err(|e| {
                        AppError::DatabaseError(format!("Failed to fetch active incidents count: {}", e))
                })?;

        let incidents = sqlx::query_as::<_, Incident>(
            r#"SELECT
                               i.id,
                               i.title,
                               i.description,
                               i.location,
                               i.site_name,
                               i.reported_by,
                               COALESCE(NULLIF(u.full_name, ''), u.username) AS reported_by_name,
                               i.status,
                               i.priority,
                               i.created_at,
                               i.updated_at
                             FROM incidents i
                             LEFT JOIN users u ON u.id = i.reported_by
                             WHERE i.status IN ('open', 'investigating')
                                 AND i.reported_by = $1
                             ORDER BY
                                 CASE i.priority
                                     WHEN 'critical' THEN 4
                                     WHEN 'high' THEN 3
                                     WHEN 'medium' THEN 2
                                     ELSE 1
                                 END DESC,
                                 i.created_at DESC
                             LIMIT $2 OFFSET $3"#,
        )
        .bind(&claims.sub)
        .bind(page_size)
        .bind(offset)
        .fetch_all(db.as_ref())
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to fetch active incidents: {}", e)))?;

        (total, incidents)
    } else {
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM incidents WHERE status IN ('open', 'investigating')",
        )
        .fetch_one(db.as_ref())
        .await
        .map_err(|e| {
            AppError::DatabaseError(format!("Failed to fetch active incidents count: {}", e))
        })?;

        let incidents = sqlx::query_as::<_, Incident>(
            r#"SELECT
                               i.id,
                               i.title,
                               i.description,
                               i.location,
                               i.site_name,
                               i.reported_by,
                               COALESCE(NULLIF(u.full_name, ''), u.username) AS reported_by_name,
                               i.status,
                               i.priority,
                               i.created_at,
                               i.updated_at
                             FROM incidents i
                             LEFT JOIN users u ON u.id = i.reported_by
                             WHERE i.status IN ('open', 'investigating')
                             ORDER BY
                                 CASE i.priority
                                     WHEN 'critical' THEN 4
                                     WHEN 'high' THEN 3
                                     WHEN 'medium' THEN 2
                                     ELSE 1
                                 END DESC,
                                 i.created_at DESC
                             LIMIT $1 OFFSET $2"#,
        )
        .bind(page_size)
        .bind(offset)
        .fetch_all(db.as_ref())
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to fetch active incidents: {}", e)))?;

        (total, incidents)
    };

    Ok(Json(json!({
        "total": total,
        "page": page,
        "pageSize": page_size,
        "incidents": incidents
    })))
}

pub async fn update_incident_status(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(incident_id): Path<String>,
    Json(payload): Json<UpdateIncidentStatusRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let claims = utils::require_min_role(&headers, "supervisor")?;
    let status = normalize_status(&payload.status)?;
    let mut tx = db
        .begin()
        .await
        .map_err(|e| AppError::DatabaseError(e.to_string()))?;
    let previous_status =
        sqlx::query_scalar::<_, String>("SELECT status FROM incidents WHERE id = $1 FOR UPDATE")
            .bind(&incident_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| AppError::DatabaseError(e.to_string()))?
            .ok_or_else(|| AppError::NotFound("Incident not found".to_string()))?;

    sqlx::query(
        r#"UPDATE incidents
           SET status = $1, updated_at = CURRENT_TIMESTAMP
           WHERE id = $2"#,
    )
    .bind(&status)
    .bind(&incident_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to update incident status: {}", e)))?;

    record_incident_audit(
        &mut tx,
        &headers,
        &claims.sub,
        &incident_id,
        &format!("PATCH /api/incidents/{incident_id}/status"),
        json!({"status": 200, "previousStatus": previous_status, "incidentStatus": status}),
    )
    .await?;
    tx.commit()
        .await
        .map_err(|e| AppError::DatabaseError(e.to_string()))?;

    Ok(Json(json!({
        "message": "Incident status updated",
        "incidentId": incident_id
    })))
}
