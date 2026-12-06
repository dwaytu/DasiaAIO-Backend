use axum::{extract::State, http::StatusCode, Json};
use serde_json::json;
use sqlx::PgPool;
use std::{
    sync::atomic::{AtomicBool, Ordering},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

const PROBE_TIMEOUT: Duration = Duration::from_secs(1);

static STARTED_AT: OnceLock<Instant> = OnceLock::new();
static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

pub fn mark_started() {
    let _ = STARTED_AT.set(Instant::now());
}

pub fn mark_shutting_down() {
    SHUTTING_DOWN.store(true, Ordering::Relaxed);
}

fn uptime_seconds() -> u64 {
    STARTED_AT
        .get()
        .map(|started| started.elapsed().as_secs())
        .unwrap_or(0)
}

async fn database_available(db: &PgPool) -> bool {
    matches!(
        tokio::time::timeout(PROBE_TIMEOUT, sqlx::query("SELECT 1").execute(db)).await,
        Ok(Ok(_))
    )
}

pub async fn health_check(State(db): State<Arc<PgPool>>) -> Json<serde_json::Value> {
    let db_status = if database_available(&db).await {
        "up"
    } else {
        "down"
    };
    let ws_connections = crate::handlers::tracking::active_websocket_connections();

    let status = if db_status == "up" { "ok" } else { "degraded" };

    Json(json!({
        "status": status,
        "services": {
            "database": db_status,
            "api": "up",
            "websocket": {
                "status": "up",
                "activeConnections": ws_connections
            }
        },
        "uptimeSeconds": uptime_seconds(),
        "timestamp": chrono::Utc::now().to_rfc3339(),
    }))
}

pub async fn readiness(State(db): State<Arc<PgPool>>) -> (StatusCode, Json<serde_json::Value>) {
    let ready = !SHUTTING_DOWN.load(Ordering::Relaxed)
        && database_available(&db).await
        && !SHUTTING_DOWN.load(Ordering::Relaxed);
    if ready {
        (StatusCode::OK, Json(json!({ "status": "ready" })))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "unavailable" })),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{health_check, readiness};
    use axum::{extract::State, http::StatusCode};
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use std::sync::Arc;

    #[tokio::test]
    async fn readiness_reports_unavailability_and_legacy_health_keeps_its_envelope() {
        let db = Arc::new(PgPoolOptions::new().connect_lazy_with(PgConnectOptions::new()));
        db.close().await;

        let (status, body) = readiness(State(Arc::clone(&db))).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["status"], "unavailable");

        let body = health_check(State(db)).await;
        assert_eq!(body["status"], "degraded");
        assert_eq!(body["services"]["database"], "down");
        assert_eq!(body["services"]["api"], "up");
        assert!(body["services"]["websocket"]["activeConnections"].is_u64());
    }
}
