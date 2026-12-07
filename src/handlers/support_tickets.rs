use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    http::StatusCode,
    Json,
};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;

use crate::{
    error::{AppError, AppResult},
    models::{CreateSupportTicketRequest, SupportTicket},
    services::support_tickets,
    utils,
};

#[derive(Deserialize)]
pub struct QueueQuery {
    page: Option<i64>,
    page_size: Option<i64>,
    owner_id: Option<String>,
    status: Option<String>,
}

pub async fn list_tickets(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Query(query): Query<QueueQuery>,
) -> AppResult<Json<serde_json::Value>> {
    utils::require_min_role(&headers, "supervisor")?;
    let status = match query.status.as_deref() {
        status @ (None | Some("open" | "in_progress" | "resolved" | "closed")) => status,
        _ => return Err(AppError::BadRequest("Unknown ticket status filter".into())),
    };
    let (page, page_size, offset) = utils::resolve_pagination(
        utils::PaginationQuery {
            page: query.page,
            page_size: query.page_size,
        },
        10,
        100,
    );
    let (total, items) =
        support_tickets::list(&db, query.owner_id.as_deref(), status, page_size, offset).await?;

    Ok(Json(
        json!({ "total": total, "page": page, "pageSize": page_size, "items": items }),
    ))
}

#[derive(Deserialize)]
pub struct UpdateTicketRequest {
    status: support_tickets::TicketStatusUpdate,
}

pub async fn update_ticket(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<UpdateTicketRequest>,
) -> AppResult<Json<SupportTicket>> {
    utils::require_min_role(&headers, "supervisor")?;
    Ok(Json(
        support_tickets::update_status(&db, &id, payload.status).await?,
    ))
}

pub async fn get_guard_tickets(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(guard_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_self_or_min_role(&headers, &guard_id, "supervisor")?;

    let tickets = sqlx::query_as::<_, SupportTicket>(
        "SELECT id, guard_id, subject, message, status, created_at, updated_at FROM support_tickets WHERE guard_id = $1 ORDER BY created_at DESC",
    )
    .bind(&guard_id)
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?;

    Ok(Json(json!({
        "total": tickets.len(),
        "tickets": tickets
    })))
}

pub async fn create_ticket(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<CreateSupportTicketRequest>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    if payload.guard_id.trim().is_empty()
        || payload.subject.trim().is_empty()
        || payload.message.trim().is_empty()
    {
        return Err(AppError::BadRequest(
            "Guard ID, subject, and message are required".to_string(),
        ));
    }
    if payload.subject.chars().count() > 255 {
        return Err(AppError::BadRequest(
            "Ticket subject must be at most 255 characters".into(),
        ));
    }

    let _claims = utils::require_self_or_min_role(&headers, &payload.guard_id, "supervisor")?;

    let id = utils::generate_id();

    sqlx::query(
        "INSERT INTO support_tickets (id, guard_id, subject, message, status) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&id)
    .bind(&payload.guard_id)
    .bind(&payload.subject)
    .bind(&payload.message)
    .bind("open")
    .execute(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create ticket: {}", e)))?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "message": "Ticket created successfully",
            "ticketId": id
        })),
    ))
}
