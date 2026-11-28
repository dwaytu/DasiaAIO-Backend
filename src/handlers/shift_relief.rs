use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    middleware::from_fn,
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    error::{AppError, AppResult},
    middleware::authz::require_authenticated,
    services::shift_relief::{self, Candidate, ReliefRequest, RequestInput},
    utils::{self, TokenClaims},
};

type Pool = State<Arc<PgPool>>;

pub fn router() -> Router<Arc<PgPool>> {
    Router::new()
        .route("/api/shift-relief/mine", get(mine))
        .route("/api/shift-relief/queue", get(queue))
        .route("/api/shift-relief/requests", post(request))
        .route("/api/shift-relief/requests/:id/candidates", get(candidates))
        .route("/api/shift-relief/requests/:id/assign", post(assign))
        .route_layer(from_fn(require_authenticated))
}

pub(super) async fn actor(db: &PgPool, headers: &HeaderMap, role: &str) -> AppResult<TokenClaims> {
    let claims = utils::require_min_role(headers, role)?;
    let actor_role = utils::normalize_role(&claims.role);
    if role == "guard" && actor_role != "guard" {
        return Err(AppError::Forbidden(
            "This action is for the checked-in guard.".into(),
        ));
    }
    let active: bool = sqlx::query_scalar(
        r#"SELECT EXISTS (
               SELECT 1 FROM users
               WHERE id = $1 AND LOWER(BTRIM(role)) = $2 AND verified = true
                 AND COALESCE(status, 'active') = 'active'
                 AND COALESCE(approval_status, 'approved') = 'approved'
           )"#,
    )
    .bind(&claims.sub)
    .bind(actor_role)
    .fetch_one(db)
    .await
    .map_err(|error| AppError::DatabaseError(format!("Failed to verify relief user: {error}")))?;
    if !active {
        return Err(AppError::Forbidden("An active account is required.".into()));
    }
    Ok(claims)
}

#[derive(Serialize)]
struct Requests {
    requests: Vec<ReliefRequest>,
}

async fn mine(State(db): Pool, headers: HeaderMap) -> AppResult<Json<Requests>> {
    let claims = actor(&db, &headers, "guard").await?;
    Ok(Json(Requests {
        requests: shift_relief::list(&db, Some(&claims.sub)).await?,
    }))
}

async fn queue(State(db): Pool, headers: HeaderMap) -> AppResult<Json<Requests>> {
    actor(&db, &headers, "supervisor").await?;
    Ok(Json(Requests {
        requests: shift_relief::list(&db, None).await?,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RequestPayload {
    shift_id: String,
    reason: String,
    immediate_departure: bool,
    reported_departure_at: Option<DateTime<Utc>>,
    request_id: Uuid,
}

async fn request(
    State(db): Pool,
    headers: HeaderMap,
    Json(payload): Json<RequestPayload>,
) -> AppResult<Json<ReliefRequest>> {
    let claims = actor(&db, &headers, "guard").await?;
    if payload.immediate_departure != payload.reported_departure_at.is_some() {
        return Err(AppError::BadRequest(
            "Provide the reported time for an immediate departure.".into(),
        ));
    }
    let input = RequestInput {
        shift_id: payload.shift_id,
        reason: payload.reason,
        reported_departure_at: payload.reported_departure_at,
        request_id: payload.request_id.to_string(),
    };
    Ok(Json(shift_relief::request(&db, &claims.sub, input).await?))
}

#[derive(Serialize)]
struct Candidates {
    guards: Vec<Candidate>,
}

async fn candidates(
    State(db): Pool,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult<Json<Candidates>> {
    actor(&db, &headers, "supervisor").await?;
    Ok(Json(Candidates {
        guards: shift_relief::candidates(&db, &id).await?,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AssignPayload {
    guard_id: String,
}

async fn assign(
    State(db): Pool,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<AssignPayload>,
) -> AppResult<Json<ReliefRequest>> {
    let claims = actor(&db, &headers, "supervisor").await?;
    Ok(Json(
        shift_relief::assign(&db, &claims.sub, &id, &payload.guard_id).await?,
    ))
}
