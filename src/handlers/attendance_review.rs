use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    middleware::from_fn,
    routing::get,
    Json, Router,
};
use sqlx::PgPool;

use crate::{
    error::AppResult,
    middleware::authz::require_authenticated,
    services::attendance_review::{self, Evidence, ReviewInput},
};

pub fn router() -> Router<Arc<PgPool>> {
    Router::new()
        .route(
            "/api/attendance/reviews/:shift_id",
            get(get_evidence).post(save_review),
        )
        .route_layer(from_fn(require_authenticated))
}

async fn get_evidence(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(shift_id): Path<String>,
) -> AppResult<Json<Evidence>> {
    super::shift_relief::actor(&db, &headers, "supervisor").await?;
    Ok(Json(attendance_review::get(&db, &shift_id).await?))
}

async fn save_review(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(shift_id): Path<String>,
    Json(input): Json<ReviewInput>,
) -> AppResult<Json<Evidence>> {
    let reviewer = super::shift_relief::actor(&db, &headers, "supervisor").await?;
    Ok(Json(
        attendance_review::save(&db, &shift_id, &reviewer.sub, input).await?,
    ))
}
