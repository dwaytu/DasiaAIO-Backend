use serde::{Deserialize, Serialize};
use sqlx::PgPool;

use crate::{
    error::{AppError, AppResult},
    models::SupportTicket,
};

#[derive(Serialize, sqlx::FromRow)]
pub struct QueueTicket {
    #[serde(flatten)]
    #[sqlx(flatten)]
    ticket: SupportTicket,
    requester_name: String,
}

pub async fn list(
    db: &PgPool,
    requester: Option<&str>,
    status: Option<&str>,
    limit: i64,
    offset: i64,
) -> AppResult<(i64, Vec<QueueTicket>)> {
    // Use one snapshot so the page and its count agree during concurrent updates.
    let mut tx = db.begin().await.map_err(database_error)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;

    let total = sqlx::query_scalar(
        "SELECT COUNT(*) FROM support_tickets
         WHERE ($1::text IS NULL OR guard_id = $1)
           AND ($2::text IS NULL OR status = $2 OR ($2 = 'open' AND status = 'submitted'))",
    )
    .bind(requester)
    .bind(status)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_error)?;

    let items = sqlx::query_as::<_, QueueTicket>(
        "SELECT t.id, COALESCE(t.guard_id, '') AS guard_id,
                t.subject, t.message, t.status, t.created_at, t.updated_at,
                COALESCE(NULLIF(BTRIM(u.full_name), ''), u.username, t.guard_id, 'Unknown requester') AS requester_name
         FROM support_tickets t
         LEFT JOIN users u ON u.id = t.guard_id
         WHERE ($1::text IS NULL OR t.guard_id = $1)
           AND ($2::text IS NULL OR t.status = $2 OR ($2 = 'open' AND t.status = 'submitted'))
         ORDER BY CASE WHEN t.status IN ('open', 'submitted', 'in_progress') THEN 0 ELSE 1 END,
                  t.created_at DESC, t.id DESC
         LIMIT $3 OFFSET $4",
    )
    .bind(requester)
    .bind(status)
    .bind(limit)
    .bind(offset)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_error)?;

    tx.commit().await.map_err(database_error)?;
    Ok((total, items))
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketStatusUpdate {
    InProgress,
    Resolved,
}

pub async fn update_status(
    db: &PgPool,
    id: &str,
    update: TicketStatusUpdate,
) -> AppResult<SupportTicket> {
    let mut tx = db.begin().await.map_err(database_error)?;
    let current = sqlx::query_as::<_, SupportTicket>(
        "SELECT id, COALESCE(guard_id, '') AS guard_id, subject, message, status, created_at, updated_at
         FROM support_tickets WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_error)?
    .ok_or_else(|| AppError::NotFound("Support ticket not found".into()))?;

    let next = match update {
        TicketStatusUpdate::InProgress => "in_progress",
        TicketStatusUpdate::Resolved => "resolved",
    };
    let ticket = match (current.status.as_str(), next) {
        (status, next) if status == next => current,
        ("open" | "submitted", _) | ("in_progress", "resolved") => {
            sqlx::query_as::<_, SupportTicket>(
                "UPDATE support_tickets
                 SET status = $2, updated_at = CURRENT_TIMESTAMP
                 WHERE id = $1
                 RETURNING id, COALESCE(guard_id, '') AS guard_id,
                           subject, message, status, created_at, updated_at",
            )
            .bind(id)
            .bind(next)
            .fetch_one(&mut *tx)
            .await
            .map_err(database_error)?
        }
        _ => {
            return Err(AppError::Conflict(
                "This ticket cannot move to that status".into(),
            ))
        }
    };
    tx.commit().await.map_err(database_error)?;
    Ok(ticket)
}

fn database_error(error: sqlx::Error) -> AppError {
    AppError::DatabaseError(error.to_string())
}
