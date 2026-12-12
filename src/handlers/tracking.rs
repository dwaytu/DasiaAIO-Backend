use axum::{
    extract::ws::{Message, WebSocket},
    extract::State,
    extract::{Path, Query, WebSocketUpgrade},
    http::{HeaderMap, StatusCode},
    response::Response,
    Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::broadcast;

use crate::{
    error::{AppError, AppResult},
    handlers::guard_replacement,
    location::{
        haversine_km, parse_polygon_points, point_in_polygon, required_accuracy_meters,
        tracking_accuracy_mode, GeofenceVertex,
    },
    middleware::authz,
    utils,
};

const CLIENT_PROXIMITY_RADIUS_KM: f64 = 1.0;
const PRE_SHIFT_ALERT_WINDOW_MINUTES: i64 = 60;
const PROXIMITY_ALERT_DEDUPE_MINUTES: i64 = 45;
const GEOFENCE_EVENT_DEDUPE_MINUTES: i64 = 5;
const ACTIVE_GUARD_WINDOW_MINUTES: i64 = 15;
const DEFAULT_STALE_GUARD_WINDOW_MINUTES: i64 = 120;
const DEFAULT_GUARD_RETENTION_WINDOW_MINUTES: i64 = 1440;
const MOVING_SPEED_THRESHOLD_KPH: f64 = 2.0;
const MAX_GEOFENCE_RADIUS_KM: f64 = 25.0;

fn parse_env_i64(key: &str) -> Option<i64> {
    std::env::var(key).ok().and_then(|v| v.parse::<i64>().ok())
}

fn person_recency_minutes() -> i64 {
    if let Some(value) = parse_env_i64("TRACKING_PERSON_RECENCY_MINUTES") {
        return value;
    }

    if tracking_accuracy_mode() == "balanced" {
        8
    } else {
        3
    }
}

fn vehicle_recency_minutes() -> i64 {
    if let Some(value) = parse_env_i64("TRACKING_VEHICLE_RECENCY_MINUTES") {
        return value;
    }

    if tracking_accuracy_mode() == "balanced" {
        20
    } else {
        10
    }
}

fn stale_guard_window_minutes(active_window_minutes: i64) -> i64 {
    let configured = parse_env_i64("TRACKING_STALE_GUARD_WINDOW_MINUTES")
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_STALE_GUARD_WINDOW_MINUTES);

    configured.max(active_window_minutes + 1)
}

fn guard_retention_window_minutes(stale_window_minutes: i64) -> i64 {
    parse_env_i64("TRACKING_GUARD_RETENTION_MINUTES")
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_GUARD_RETENTION_WINDOW_MINUTES)
        .max(stale_window_minutes)
}

fn classify_guard_presence_at(
    now: DateTime<Utc>,
    recorded_at: DateTime<Utc>,
    active_window_minutes: i64,
    stale_window_minutes: i64,
) -> &'static str {
    let safe_stale_window = stale_window_minutes.max(active_window_minutes + 1);
    let age_minutes = (now - recorded_at).num_minutes().max(0);

    if age_minutes <= active_window_minutes {
        "active"
    } else if age_minutes <= safe_stale_window {
        "stale"
    } else {
        "offline"
    }
}

fn derive_tracking_source(status: Option<&str>, accuracy_meters: Option<f64>) -> String {
    let normalized_status = status.unwrap_or_default().trim().to_lowercase();

    if matches!(
        normalized_status.as_str(),
        "approximate" | "gps" | "network"
    ) {
        return normalized_status;
    }

    if accuracy_meters.is_some_and(|accuracy| accuracy > 5000.0) {
        return "approximate".to_string();
    }

    if accuracy_meters.is_some() {
        "gps".to_string()
    } else {
        "unknown".to_string()
    }
}

fn derive_schedule_status(raw_status: Option<&str>) -> String {
    raw_status
        .map(str::trim)
        .filter(|status| !status.is_empty())
        .map(|status| status.to_lowercase())
        .unwrap_or_else(|| "unscheduled".to_string())
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct LocationTrackingConsentState {
    granted: bool,
    granted_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    updated_at: Option<DateTime<Utc>>,
}

fn extract_user_agent(headers: &HeaderMap) -> Option<String> {
    headers
        .get("user-agent")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn tracking_consent_required_payload(legal_consent_accepted: bool) -> serde_json::Value {
    json!({
        "error": "Location tracking consent is required before sending heartbeat data.",
        "code": "tracking_consent_required",
        "status": 403,
        "legalConsentAccepted": legal_consent_accepted,
        "locationTrackingConsent": false,
    })
}

async fn get_location_tracking_consent_state(
    db: &PgPool,
    user_id: &str,
) -> AppResult<LocationTrackingConsentState> {
    let row = sqlx::query(
        r#"SELECT
               COALESCE(location_tracking_consent, false) AS location_tracking_consent,
               location_tracking_consent_granted_at,
               location_tracking_consent_revoked_at,
               location_tracking_consent_updated_at
           FROM users
           WHERE id = $1"#,
    )
    .bind(user_id)
    .fetch_optional(db)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to fetch tracking consent state: {}", e))
    })?;

    let row = row.ok_or_else(|| AppError::NotFound("User not found".to_string()))?;

    let granted: bool = row.try_get("location_tracking_consent").map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to parse location_tracking_consent value: {}",
            e
        ))
    })?;

    let granted_at = row
        .try_get("location_tracking_consent_granted_at")
        .map_err(|e| {
            AppError::DatabaseError(format!(
                "Failed to parse location_tracking_consent_granted_at value: {}",
                e
            ))
        })?;

    let revoked_at = row
        .try_get("location_tracking_consent_revoked_at")
        .map_err(|e| {
            AppError::DatabaseError(format!(
                "Failed to parse location_tracking_consent_revoked_at value: {}",
                e
            ))
        })?;

    let updated_at = row
        .try_get("location_tracking_consent_updated_at")
        .map_err(|e| {
            AppError::DatabaseError(format!(
                "Failed to parse location_tracking_consent_updated_at value: {}",
                e
            ))
        })?;

    Ok(LocationTrackingConsentState {
        granted,
        granted_at,
        revoked_at,
        updated_at,
    })
}

fn tracking_consent_db_error(error: sqlx::Error) -> AppError {
    AppError::DatabaseError(format!("Tracking consent transaction failed: {error}"))
}

async fn lock_tracking_consent_state(
    transaction: &mut Transaction<'_, Postgres>,
    user_id: &str,
) -> AppResult<LocationTrackingConsentState> {
    sqlx::query_as(
        r#"SELECT COALESCE(location_tracking_consent, false) AS granted,
                  location_tracking_consent_granted_at AS granted_at,
                  location_tracking_consent_revoked_at AS revoked_at,
                  location_tracking_consent_updated_at AS updated_at
           FROM users WHERE id = $1 FOR UPDATE"#,
    )
    .bind(user_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(tracking_consent_db_error)?
    .ok_or_else(|| AppError::NotFound("User not found".to_string()))
}

async fn record_tracking_consent_audit<'a>(
    executor: impl sqlx::PgExecutor<'a>,
    actor_user_id: &str,
    action_key: &str,
    source_ip: &str,
    user_agent: Option<&str>,
    metadata: serde_json::Value,
) -> AppResult<()> {
    sqlx::query(
        r#"INSERT INTO audit_logs (
               id,
               actor_user_id,
               action_key,
               entity_type,
               entity_id,
               result,
               reason,
               source_ip,
               user_agent,
               metadata,
               created_at
           ) VALUES ($1, $2, $3, 'tracking_consent', $4, 'success', $5, $6, $7, $8, clock_timestamp())"#,
    )
    .bind(utils::generate_id())
    .bind(actor_user_id)
    .bind(action_key)
    .bind(actor_user_id)
    .bind("User updated own location tracking consent")
    .bind(source_ip)
    .bind(user_agent)
    .bind(metadata)
    .execute(executor)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to create tracking consent audit log entry: {}",
            e
        ))
    })?;

    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackingWsAuthQuery {
    pub token: Option<String>,
}

fn extract_ws_token_from_query(query: &TrackingWsAuthQuery) -> Option<String> {
    query
        .token
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.to_string())
}

fn reject_query_string_ws_token(query: &TrackingWsAuthQuery) -> AppResult<()> {
    if extract_ws_token_from_query(query).is_some() {
        tracing::warn!(
            "Rejected tracking websocket upgrade due to query-string token auth attempt"
        );
        return Err(AppError::Unauthorized(
            "Query-string websocket tokens are not allowed. Use Sec-WebSocket-Protocol with bearer.<token>.".to_string(),
        ));
    }

    Ok(())
}

fn extract_ws_token_from_protocols(headers: &HeaderMap) -> Option<String> {
    let protocols = headers
        .get("sec-websocket-protocol")
        .and_then(|value| value.to_str().ok())?;

    for protocol in protocols.split(',').map(|value| value.trim()) {
        if let Some(token) = protocol.strip_prefix("bearer.") {
            if !token.trim().is_empty() {
                return Some(token.trim().to_string());
            }
        }
    }

    None
}

fn has_requested_ws_protocol(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get("sec-websocket-protocol")
        .and_then(|value| value.to_str().ok())
        .map(|protocols| {
            protocols
                .split(',')
                .map(|value| value.trim())
                .any(|value| value.eq_ignore_ascii_case(expected))
        })
        .unwrap_or(false)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub struct UpsertClientSiteRequest {
    pub name: String,
    pub address: Option<String>,
    pub latitude: f64,
    pub longitude: f64,
    pub is_active: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub struct ClientSiteWithGeofenceRequest {
    pub name: String,
    pub address: Option<String>,
    pub latitude: f64,
    pub longitude: f64,
    pub is_active: Option<bool>,
    pub geofence_radius_km: f64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub struct UpsertGeofenceZoneRequest {
    pub zone_type: String,
    pub radius_km: Option<f64>,
    pub polygon_points: Option<Vec<GeofenceVertex>>,
    pub is_active: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub struct TrackPointRequest {
    pub entity_type: String,
    pub entity_id: String,
    pub label: Option<String>,
    pub status: Option<String>,
    pub latitude: f64,
    pub longitude: f64,
    pub heading: Option<f64>,
    pub speed_kph: Option<f64>,
    pub accuracy_meters: Option<f64>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub struct GuardHistoryQuery {
    pub limit: Option<i64>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub road_match: Option<bool>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub struct ActiveGuardsQuery {
    pub window_minutes: Option<i64>,
}

fn active_ws_connections() -> &'static AtomicUsize {
    static ACTIVE_WS_CONNECTIONS: OnceLock<AtomicUsize> = OnceLock::new();
    ACTIVE_WS_CONNECTIONS.get_or_init(|| AtomicUsize::new(0))
}

pub fn active_websocket_connections() -> usize {
    active_ws_connections().load(Ordering::Relaxed)
}

fn tracking_bus() -> &'static broadcast::Sender<String> {
    static BUS: OnceLock<broadcast::Sender<String>> = OnceLock::new();
    BUS.get_or_init(|| {
        let (tx, _) = broadcast::channel(256);
        tx
    })
}

fn publish_tracking_event(event_key: &str) {
    let _ = tracking_bus().send(event_key.to_string());
}

fn validate_coordinates(latitude: f64, longitude: f64) -> AppResult<()> {
    if !(-90.0..=90.0).contains(&latitude) || !(-180.0..=180.0).contains(&longitude) {
        return Err(AppError::BadRequest(
            "Invalid latitude or longitude".to_string(),
        ));
    }
    Ok(())
}

fn parse_optional_rfc3339(
    value: Option<&str>,
    field_name: &str,
) -> AppResult<Option<DateTime<Utc>>> {
    let Some(raw) = value else {
        return Ok(None);
    };

    if raw.trim().is_empty() {
        return Ok(None);
    }

    DateTime::parse_from_rfc3339(raw.trim())
        .map(|value| value.with_timezone(&Utc))
        .map(Some)
        .map_err(|_| {
            AppError::BadRequest(format!(
                "Invalid {} value. Expected RFC3339 timestamp.",
                field_name
            ))
        })
}

fn is_guard_entity(entity_type: &str) -> bool {
    matches!(entity_type, "guard" | "user")
}

fn enforce_person_tracking_producer_scope(
    actor_role: &str,
    actor_user_id: &str,
    entity_type: &str,
    entity_id: &str,
) -> AppResult<()> {
    if actor_role != "guard"
        && actor_role != "supervisor"
        && actor_role != "admin"
        && actor_role != "superadmin"
    {
        return Err(AppError::Forbidden(
            "Only operational roles may submit guard/user tracking points.".to_string(),
        ));
    }

    if actor_role == "guard" {
        if entity_type != "guard" || entity_id != actor_user_id {
            return Err(AppError::Forbidden(
                "Guards can only submit their own guard tracking points".to_string(),
            ));
        }
        return Ok(());
    }

    if entity_type != "user" || entity_id != actor_user_id {
        return Err(AppError::Forbidden(
            "Operational roles can only submit their own user tracking points".to_string(),
        ));
    }

    Ok(())
}

fn enforce_vehicle_tracking_producer_scope(actor_role: &str) -> AppResult<()> {
    if actor_role == "guard" {
        return Err(AppError::Forbidden(
            "Guards are not allowed to submit vehicle tracking points".to_string(),
        ));
    }

    Ok(())
}

fn derive_movement_status(
    status: Option<&str>,
    speed_kph: Option<f64>,
    recorded_at: DateTime<Utc>,
) -> &'static str {
    let age_minutes = (Utc::now() - recorded_at).num_minutes();
    if age_minutes > person_recency_minutes() {
        return "offline";
    }

    let normalized_status = status.unwrap_or_default().trim().to_lowercase();
    if matches!(
        normalized_status.as_str(),
        "moving" | "in_transit" | "patrolling"
    ) {
        return "moving";
    }

    if speed_kph.unwrap_or(0.0) >= MOVING_SPEED_THRESHOLD_KPH {
        "moving"
    } else {
        "idle"
    }
}

fn validate_geofence_payload(
    payload: &UpsertGeofenceZoneRequest,
) -> AppResult<(String, Option<f64>, Option<serde_json::Value>, bool)> {
    let zone_type = payload.zone_type.trim().to_lowercase();
    let is_active = payload.is_active.unwrap_or(true);

    if zone_type == "radius" {
        let radius_km = payload.radius_km.unwrap_or(CLIENT_PROXIMITY_RADIUS_KM);
        if !(radius_km > 0.0 && radius_km <= MAX_GEOFENCE_RADIUS_KM) {
            return Err(AppError::BadRequest(format!(
                "radiusKm must be > 0 and <= {}",
                MAX_GEOFENCE_RADIUS_KM
            )));
        }

        return Ok((zone_type, Some(radius_km), None, is_active));
    }

    if zone_type == "polygon" {
        let Some(points) = payload.polygon_points.as_ref() else {
            return Err(AppError::BadRequest(
                "polygonPoints are required for polygon zones".to_string(),
            ));
        };

        if points.len() < 3 {
            return Err(AppError::BadRequest(
                "polygonPoints must include at least 3 coordinates".to_string(),
            ));
        }

        for point in points {
            validate_coordinates(point.latitude, point.longitude)?;
        }

        let polygon_json = serde_json::to_value(points).map_err(|e| {
            AppError::BadRequest(format!("Failed to serialize polygon points: {}", e))
        })?;

        return Ok((zone_type, None, Some(polygon_json), is_active));
    }

    Err(AppError::BadRequest(
        "zoneType must be either 'radius' or 'polygon'".to_string(),
    ))
}

#[derive(sqlx::FromRow)]
struct ShiftProximityCandidate {
    shift_id: String,
    guard_name: Option<String>,
    client_site: String,
    client_latitude: f64,
    client_longitude: f64,
    guard_latitude: Option<f64>,
    guard_longitude: Option<f64>,
}

#[derive(sqlx::FromRow)]
struct LeadershipRecipient {
    id: String,
}

#[derive(sqlx::FromRow)]
struct GeofenceEvaluationZone {
    site_id: String,
    site_name: String,
    site_latitude: f64,
    site_longitude: f64,
    geofence_id: Option<String>,
    zone_type: Option<String>,
    radius_km: Option<f64>,
    polygon_points: Option<serde_json::Value>,
}

#[derive(sqlx::FromRow)]
struct RecentTrackPoint {
    id: String,
    latitude: f64,
    longitude: f64,
    recorded_at: DateTime<Utc>,
}

#[derive(Default)]
struct GeofenceEvaluationResult {
    transitions: Vec<serde_json::Value>,
    automatic_check_ins: Vec<serde_json::Value>,
}

async fn evaluate_recorded_point(
    db: &PgPool,
    entity_type: &str,
    entity_id: &str,
    label: Option<&str>,
    precise_heartbeat_id: Option<&str>,
) -> GeofenceEvaluationResult {
    match evaluate_geofence_transitions(db, entity_type, entity_id, label, precise_heartbeat_id)
        .await
    {
        Ok(result) => {
            if !result.transitions.is_empty() {
                publish_tracking_event("geofence_transition");
            }
            result
        }
        Err(error) => {
            tracing::warn!(%error, "Location recorded but geofence evaluation failed");
            GeofenceEvaluationResult::default()
        }
    }
}

async fn auto_check_in_for_site(
    db: &PgPool,
    guard_id: &str,
    site_id: &str,
    site_name: &str,
) -> AppResult<Vec<serde_json::Value>> {
    let shifts = sqlx::query(
        r#"SELECT s.id
           FROM shifts s
           WHERE s.guard_id = $1
             AND s.status IN ('scheduled', 'in_progress')
             AND s.start_time - INTERVAL '1 hour' <= CURRENT_TIMESTAMP
             AND s.end_time > CURRENT_TIMESTAMP
             AND (
                 LOWER(TRIM(s.client_site)) = LOWER(TRIM($2))
                 OR LOWER(TRIM(s.client_site)) = LOWER(TRIM($3))
             )
           ORDER BY s.start_time ASC"#,
    )
    .bind(guard_id)
    .bind(site_name)
    .bind(site_id)
    .fetch_all(db)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to find active geofenced shifts: {}", e))
    })?;

    let mut automatic_check_ins = Vec::new();

    for shift in shifts {
        let shift_id: String = shift.try_get("id").map_err(|e| {
            AppError::DatabaseError(format!("Failed to parse geofenced shift: {}", e))
        })?;

        let result =
            match guard_replacement::record_check_in(db, guard_id, &shift_id, "geofence").await {
                Ok(result) => result,
                Err(
                    AppError::Conflict(_)
                    | AppError::Forbidden(_)
                    | AppError::BadRequest(_)
                    | AppError::NotFound(_),
                ) => continue,
                Err(error) => {
                    tracing::warn!(%error, "Automatic check-in evaluation failed");
                    continue;
                }
            };
        if result.already_recorded {
            continue;
        }

        let message = format!(
            "Automatic check-in recorded for your shift at '{}' after entering its geofence.",
            site_name
        );
        let notification_id = utils::generate_id();
        sqlx::query(
            r#"INSERT INTO notifications (id, user_id, title, message, type, read)
               VALUES ($1, $2, 'Automatic Check-In', $3, 'attendance', false)"#,
        )
        .bind(&notification_id)
        .bind(guard_id)
        .bind(&message)
        .execute(db)
        .await
        .map_err(|e| {
            AppError::DatabaseError(format!("Failed to notify automatic check-in: {}", e))
        })?;

        automatic_check_ins.push(json!({
            "attendanceId": result.attendance_id,
            "shiftId": shift_id,
            "siteId": site_id,
            "siteName": site_name,
            "source": "geofence",
            "message": message,
        }));
    }

    Ok(automatic_check_ins)
}

async fn evaluate_geofence_transitions(
    db: &PgPool,
    entity_type: &str,
    entity_id: &str,
    label: Option<&str>,
    precise_heartbeat_id: Option<&str>,
) -> AppResult<GeofenceEvaluationResult> {
    if !is_guard_entity(entity_type) {
        return Ok(GeofenceEvaluationResult {
            transitions: Vec::new(),
            automatic_check_ins: Vec::new(),
        });
    }

    let recent_points = sqlx::query_as::<_, RecentTrackPoint>(
        r#"SELECT id, latitude, longitude, recorded_at
           FROM tracking_points
           WHERE entity_type = $1
             AND entity_id = $2
           ORDER BY recorded_at DESC
           LIMIT 2"#,
    )
    .bind(entity_type)
    .bind(entity_id)
    .fetch_all(db)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to fetch geofence comparison points: {}", e))
    })?;

    if recent_points.is_empty() {
        return Ok(GeofenceEvaluationResult {
            transitions: Vec::new(),
            automatic_check_ins: Vec::new(),
        });
    }

    let current = &recent_points[0];
    let previous = recent_points.get(1);

    let zones = sqlx::query_as::<_, GeofenceEvaluationZone>(
        r#"SELECT
               cs.id AS site_id,
               cs.name AS site_name,
               cs.latitude AS site_latitude,
               cs.longitude AS site_longitude,
               sg.id AS geofence_id,
               sg.zone_type,
               sg.radius_km,
               sg.polygon_points
           FROM client_sites cs
           LEFT JOIN site_geofences sg
             ON sg.client_site_id = cs.id
            AND sg.is_active = true
           WHERE cs.is_active = true
           ORDER BY cs.created_at DESC"#,
    )
    .fetch_all(db)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to fetch geofence zones: {}", e)))?;

    if zones.is_empty() {
        return Ok(GeofenceEvaluationResult {
            transitions: Vec::new(),
            automatic_check_ins: Vec::new(),
        });
    }

    let leadership = sqlx::query_as::<_, LeadershipRecipient>(
        r#"SELECT id
           FROM users
           WHERE LOWER(role) IN ('superadmin', 'admin', 'supervisor')
             AND verified = true"#,
    )
    .fetch_all(db)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to fetch geofence recipients: {}", e)))?;

    let mut transitions = Vec::new();
    let mut automatic_check_ins = Vec::new();
    let mut observed_site_ids = Vec::new();
    let record_post_observation = precise_heartbeat_id == Some(current.id.as_str());
    let guard_label = label.unwrap_or(entity_id);

    for zone in zones {
        let zone_type = zone
            .zone_type
            .as_deref()
            .unwrap_or("radius")
            .trim()
            .to_lowercase();

        let current_distance = haversine_km(
            current.latitude,
            current.longitude,
            zone.site_latitude,
            zone.site_longitude,
        );

        let (current_inside, zone_radius, previous_inside) = if zone_type == "polygon" {
            let Some(vertices) = parse_polygon_points(zone.polygon_points.clone()) else {
                continue;
            };

            (
                point_in_polygon(current.latitude, current.longitude, &vertices),
                None,
                previous.map(|point| point_in_polygon(point.latitude, point.longitude, &vertices)),
            )
        } else {
            let radius_km = zone.radius_km.unwrap_or(CLIENT_PROXIMITY_RADIUS_KM);
            let previous_inside = previous.map(|point| {
                haversine_km(
                    point.latitude,
                    point.longitude,
                    zone.site_latitude,
                    zone.site_longitude,
                ) <= radius_km
            });
            (
                current_distance <= radius_km,
                Some(radius_km),
                previous_inside,
            )
        };

        if current_inside && zone.geofence_id.is_some() && record_post_observation {
            observed_site_ids.push(zone.site_id.clone());
            automatic_check_ins.extend(
                auto_check_in_for_site(db, entity_id, &zone.site_id, &zone.site_name).await?,
            );
        }

        let Some(previous_inside) = previous_inside else {
            continue;
        };

        if current_inside == previous_inside {
            continue;
        }

        let event_type = if current_inside { "enter" } else { "exit" };

        let duplicate_count = sqlx::query_scalar::<_, i64>(
            r#"SELECT COUNT(*)
               FROM geofence_events
               WHERE guard_id = $1
                 AND client_site_id = $2
                 AND event_type = $3
                 AND created_at >= (CURRENT_TIMESTAMP - ($4 || ' minutes')::interval)"#,
        )
        .bind(entity_id)
        .bind(&zone.site_id)
        .bind(event_type)
        .bind(GEOFENCE_EVENT_DEDUPE_MINUTES.to_string())
        .fetch_one(db)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to dedupe geofence events: {}", e)))?;

        if duplicate_count > 0 {
            continue;
        }

        let event_id = utils::generate_id();
        let zone_descriptor = if zone_type == "polygon" {
            "polygon zone".to_string()
        } else {
            format!(
                "{:.2} km radius zone",
                zone_radius.unwrap_or(CLIENT_PROXIMITY_RADIUS_KM)
            )
        };

        let message = if event_type == "enter" {
            format!(
                "{} entered geofence '{}' ({}). Distance {:.2} km.",
                guard_label, zone.site_name, zone_descriptor, current_distance
            )
        } else {
            format!(
                "{} exited geofence '{}' ({}). Distance {:.2} km.",
                guard_label, zone.site_name, zone_descriptor, current_distance
            )
        };

        sqlx::query(
            r#"INSERT INTO geofence_events (
                    id,
                    guard_id,
                    client_site_id,
                    event_type,
                    latitude,
                    longitude,
                    distance_km,
                    message
               ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"#,
        )
        .bind(&event_id)
        .bind(entity_id)
        .bind(&zone.site_id)
        .bind(event_type)
        .bind(current.latitude)
        .bind(current.longitude)
        .bind(current_distance)
        .bind(&message)
        .execute(db)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to store geofence event: {}", e)))?;

        for recipient in &leadership {
            let notification_id = utils::generate_id();
            sqlx::query(
                r#"INSERT INTO notifications (id, user_id, title, message, type, read)
                   VALUES ($1, $2, $3, $4, 'geofence_alert', false)"#,
            )
            .bind(&notification_id)
            .bind(&recipient.id)
            .bind("Geofence Transition")
            .bind(&message)
            .execute(db)
            .await
            .map_err(|e| {
                AppError::DatabaseError(format!("Failed to notify geofence transition: {}", e))
            })?;
        }

        transitions.push(json!({
            "eventId": event_id,
            "eventType": event_type,
            "guardId": entity_id,
            "guardLabel": guard_label,
            "siteId": zone.site_id,
            "siteName": zone.site_name,
            "geofenceId": zone.geofence_id,
            "zoneType": zone_type,
            "radiusKm": zone_radius,
            "distanceKm": current_distance,
            "message": message,
        }));
    }

    if !observed_site_ids.is_empty() {
        if let Err(error) = sqlx::query(
            r#"INSERT INTO post_check_site_observations (shift_id, guard_id, site_id, recorded_at)
               SELECT shift_id, guard_id, site_id, $3 FROM post_check_assignments
               WHERE guard_id = $1 AND site_id = ANY($2::text[])
                 AND start_time <= $3 AND end_time > $3
               ON CONFLICT (shift_id, guard_id, site_id) DO UPDATE
               SET recorded_at = EXCLUDED.recorded_at
               WHERE post_check_site_observations.recorded_at < EXCLUDED.recorded_at"#,
        )
        .bind(entity_id)
        .bind(&observed_site_ids)
        .bind(current.recorded_at)
        .execute(db)
        .await
        {
            tracing::warn!(%error, "Could not update phone last seen at pilot post");
        }
    }

    Ok(GeofenceEvaluationResult {
        transitions,
        automatic_check_ins,
    })
}

async fn evaluate_and_send_proximity_alerts(db: &PgPool) -> AppResult<(usize, usize)> {
    let candidates = sqlx::query_as::<_, ShiftProximityCandidate>(
        r#"SELECT
               s.id AS shift_id,
               COALESCE(NULLIF(u.full_name, ''), u.username) AS guard_name,
               s.client_site,
               cs.latitude AS client_latitude,
               cs.longitude AS client_longitude,
               last_tp.latitude AS guard_latitude,
               last_tp.longitude AS guard_longitude
           FROM shifts s
           JOIN users u ON u.id = s.guard_id
           JOIN client_sites cs
             ON LOWER(TRIM(cs.name)) = LOWER(TRIM(s.client_site))
            AND cs.is_active = true
           LEFT JOIN LATERAL (
               SELECT tp.latitude, tp.longitude, tp.recorded_at
               FROM tracking_points tp
               WHERE tp.entity_id = s.guard_id
                 AND tp.entity_type IN ('guard')
               ORDER BY tp.recorded_at DESC
               LIMIT 1
           ) last_tp ON true
           WHERE s.status = 'scheduled'
             AND s.start_time > CURRENT_TIMESTAMP
                         AND s.start_time <= (CURRENT_TIMESTAMP + ($1 || ' minutes')::interval)"#,
    )
    .bind(PRE_SHIFT_ALERT_WINDOW_MINUTES.to_string())
    .fetch_all(db)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to evaluate shift proximity candidates: {}",
            e
        ))
    })?;

    if candidates.is_empty() {
        return Ok((0, 0));
    }

    let leadership = sqlx::query_as::<_, LeadershipRecipient>(
        r#"SELECT id
           FROM users
           WHERE LOWER(role) IN ('superadmin', 'admin', 'supervisor')
             AND verified = true"#,
    )
    .fetch_all(db)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to fetch leadership recipients: {}", e))
    })?;

    if leadership.is_empty() {
        return Ok((0, 0));
    }

    let mut risky_shifts = 0usize;
    let mut notifications_created = 0usize;

    for candidate in candidates {
        let guard_distance_km = match (candidate.guard_latitude, candidate.guard_longitude) {
            (Some(guard_lat), Some(guard_lon)) => haversine_km(
                guard_lat,
                guard_lon,
                candidate.client_latitude,
                candidate.client_longitude,
            ),
            _ => f64::INFINITY,
        };

        if guard_distance_km <= CLIENT_PROXIMITY_RADIUS_KM {
            continue;
        }

        risky_shifts += 1;

        let guard_label = candidate
            .guard_name
            .clone()
            .unwrap_or_else(|| "Assigned guard".to_string());

        let distance_text = if guard_distance_km.is_finite() {
            format!("{:.2} km", guard_distance_km)
        } else {
            "unknown distance (no recent location)".to_string()
        };

        for recipient in &leadership {
            let already_notified = sqlx::query_scalar::<_, i64>(
                r#"SELECT COUNT(*)
                   FROM notifications
                   WHERE user_id = $1
                     AND type = 'proximity_alert'
                     AND related_shift_id = $2
                     AND created_at >= (CURRENT_TIMESTAMP - ($3 || ' minutes')::interval)"#,
            )
            .bind(&recipient.id)
            .bind(&candidate.shift_id)
            .bind(PROXIMITY_ALERT_DEDUPE_MINUTES.to_string())
            .fetch_one(db)
            .await
            .map_err(|e| {
                AppError::DatabaseError(format!(
                    "Failed to check duplicate proximity alerts: {}",
                    e
                ))
            })?;

            if already_notified > 0 {
                continue;
            }

            let notification_id = utils::generate_id();
            sqlx::query(
                r#"INSERT INTO notifications (id, user_id, title, message, type, related_shift_id, read)
                   VALUES ($1, $2, $3, $4, 'proximity_alert', $5, false)"#,
            )
            .bind(&notification_id)
            .bind(&recipient.id)
            .bind("Guard Arrival Risk")
            .bind(format!(
                "{} is not yet within 1 km of client site '{}' one hour before shift start. Current distance: {}.",
                guard_label,
                candidate.client_site,
                distance_text
            ))
            .bind(&candidate.shift_id)
            .execute(db)
            .await
            .map_err(|e| AppError::DatabaseError(format!("Failed to create proximity alert notification: {}", e)))?;

            notifications_created += 1;
        }
    }

    Ok((risky_shifts, notifications_created))
}

async fn fetch_map_snapshot(
    db: &PgPool,
    claims: &utils::TokenClaims,
) -> AppResult<serde_json::Value> {
    let role = utils::normalize_role(&claims.role);
    let active_guard_window_minutes = ACTIVE_GUARD_WINDOW_MINUTES;
    let stale_guard_window_minutes = stale_guard_window_minutes(active_guard_window_minutes);
    let guard_retention_minutes = guard_retention_window_minutes(stale_guard_window_minutes);
    let vehicle_recency = vehicle_recency_minutes();
    let snapshot_time = Utc::now();

    let client_sites = sqlx::query(
        r#"SELECT id, name, address, latitude, longitude, is_active
           FROM client_sites
           WHERE is_active = true
           ORDER BY created_at DESC"#,
    )
    .fetch_all(db)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to fetch client sites: {}", e)))?;

    let tracking_points = if role == "guard" {
        sqlx::query(
            r#"WITH latest AS (
                   SELECT
                       tp.id,
                       tp.entity_type,
                       tp.entity_id,
                       tp.user_id,
                       tp.label,
                       tp.status,
                       tp.latitude,
                       tp.longitude,
                       tp.heading,
                       tp.speed_kph,
                       tp.accuracy_meters,
                       tp.recorded_at,
                       ROW_NUMBER() OVER (PARTITION BY tp.entity_id ORDER BY tp.recorded_at DESC) AS rn
                   FROM tracking_points tp
                   JOIN users tracked_guard ON tracked_guard.id = tp.entity_id
                   WHERE tp.entity_type IN ('guard')
                     AND tp.entity_id = $1
                     AND LOWER(BTRIM(tracked_guard.role)) = 'guard'
                     AND COALESCE(LOWER(BTRIM(tracked_guard.status)), 'active') = 'active'
                     AND tp.recorded_at >= (CURRENT_TIMESTAMP - ($2 || ' minutes')::interval)
               ),
               selected AS (
                   SELECT
                       id,
                       entity_type,
                       entity_id,
                       user_id,
                       label,
                       status,
                       latitude,
                       longitude,
                       heading,
                       speed_kph,
                       accuracy_meters,
                       recorded_at
                   FROM latest
                   WHERE rn = 1
               )
               SELECT
                   selected.id,
                   selected.entity_type,
                   selected.entity_id,
                   selected.user_id,
                   selected.label,
                   selected.status,
                   selected.latitude,
                   selected.longitude,
                   selected.heading,
                   selected.speed_kph,
                   selected.accuracy_meters,
                    selected.recorded_at,
                    driver_assignment.car_id AS assigned_vehicle_id,
                    driver_assignment.guard_id AS assigned_guard_id,
                    driver_assignment.vehicle_number AS assigned_vehicle_number,
                    shift_ctx.shift_id,
                   shift_ctx.shift_status,
                   shift_ctx.shift_start_time,
                   shift_ctx.shift_end_time,
                   shift_ctx.shift_client_site
                FROM selected
                LEFT JOIN LATERAL (
                    SELECT da.car_id, da.guard_id, ac.license_plate AS vehicle_number
                    FROM driver_assignments da
                    JOIN armored_cars ac ON ac.id = da.car_id
                    WHERE selected.entity_type = 'guard'
                      AND da.guard_id = selected.entity_id
                      AND da.status = 'active'
                      AND da.end_date IS NULL
                      AND ac.status NOT IN ('maintenance', 'inactive')
                    ORDER BY da.assignment_date DESC
                    LIMIT 1
                ) driver_assignment ON true
                LEFT JOIN LATERAL (
                   SELECT
                       s.id AS shift_id,
                       s.status AS shift_status,
                       s.start_time AS shift_start_time,
                       s.end_time AS shift_end_time,
                       s.client_site AS shift_client_site
                   FROM shifts s
                   WHERE s.guard_id = selected.entity_id
                     AND s.end_time >= (CURRENT_TIMESTAMP - INTERVAL '12 hours')
                   ORDER BY
                       CASE
                           WHEN CURRENT_TIMESTAMP BETWEEN s.start_time AND s.end_time THEN 0
                           WHEN s.start_time > CURRENT_TIMESTAMP THEN 1
                           ELSE 2
                       END,
                       ABS(EXTRACT(EPOCH FROM (s.start_time - CURRENT_TIMESTAMP))) ASC
                   LIMIT 1
               ) shift_ctx ON true"#,
        )
        .bind(&claims.sub)
        .bind(guard_retention_minutes.to_string())
        .fetch_all(db)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to fetch guard tracking points: {}", e)))?
    } else {
        sqlx::query(
            r#"WITH ranked_points AS (
                   SELECT
                       tp.id,
                       tp.entity_type,
                       tp.entity_id,
                       tp.user_id,
                       tp.label,
                       tp.status,
                       tp.latitude,
                       tp.longitude,
                       tp.heading,
                       tp.speed_kph,
                       tp.accuracy_meters,
                       tp.recorded_at,
                       ROW_NUMBER() OVER (
                           PARTITION BY tp.entity_type, tp.entity_id
                           ORDER BY tp.recorded_at DESC
                       ) AS rn
                   FROM tracking_points tp
                   LEFT JOIN users tracked_guard
                     ON tracked_guard.id = tp.entity_id
                    AND tp.entity_type = 'guard'
                   WHERE (
                       tp.entity_type IN ('guard')
                       AND LOWER(BTRIM(tracked_guard.role)) = 'guard'
                       AND COALESCE(LOWER(BTRIM(tracked_guard.status)), 'active') = 'active'
                       AND tp.recorded_at >= (CURRENT_TIMESTAMP - ($1 || ' minutes')::interval)
                   )
                   OR (
                       tp.entity_type = 'vehicle'
                       AND tp.recorded_at >= (CURRENT_TIMESTAMP - ($2 || ' minutes')::interval)
                   )
               ),
               selected AS (
                   SELECT
                       id,
                       entity_type,
                       entity_id,
                       user_id,
                       label,
                       status,
                       latitude,
                       longitude,
                       heading,
                       speed_kph,
                       accuracy_meters,
                       recorded_at
                   FROM ranked_points
                   WHERE rn = 1
               )
               SELECT
                   selected.id,
                   selected.entity_type,
                   selected.entity_id,
                   selected.user_id,
                   selected.label,
                   selected.status,
                   selected.latitude,
                   selected.longitude,
                   selected.heading,
                   selected.speed_kph,
                   selected.accuracy_meters,
                    selected.recorded_at,
                    driver_assignment.car_id AS assigned_vehicle_id,
                    driver_assignment.guard_id AS assigned_guard_id,
                    driver_assignment.vehicle_number AS assigned_vehicle_number,
                    shift_ctx.shift_id,
                   shift_ctx.shift_status,
                   shift_ctx.shift_start_time,
                   shift_ctx.shift_end_time,
                   shift_ctx.shift_client_site
                FROM selected
                LEFT JOIN LATERAL (
                    SELECT da.car_id, da.guard_id, ac.license_plate AS vehicle_number
                    FROM driver_assignments da
                    JOIN armored_cars ac ON ac.id = da.car_id
                    WHERE selected.entity_type = 'guard'
                      AND da.guard_id = selected.entity_id
                      AND da.status = 'active'
                      AND da.end_date IS NULL
                      AND ac.status NOT IN ('maintenance', 'inactive')
                    ORDER BY da.assignment_date DESC
                    LIMIT 1
                ) driver_assignment ON true
                LEFT JOIN LATERAL (
                   SELECT
                       s.id AS shift_id,
                       s.status AS shift_status,
                       s.start_time AS shift_start_time,
                       s.end_time AS shift_end_time,
                       s.client_site AS shift_client_site
                   FROM shifts s
                   WHERE selected.entity_type = 'guard'
                     AND s.guard_id = selected.entity_id
                     AND s.end_time >= (CURRENT_TIMESTAMP - INTERVAL '12 hours')
                   ORDER BY
                       CASE
                           WHEN CURRENT_TIMESTAMP BETWEEN s.start_time AND s.end_time THEN 0
                           WHEN s.start_time > CURRENT_TIMESTAMP THEN 1
                           ELSE 2
                       END,
                       ABS(EXTRACT(EPOCH FROM (s.start_time - CURRENT_TIMESTAMP))) ASC
                   LIMIT 1
               ) shift_ctx ON true
               ORDER BY selected.entity_type, selected.entity_id
               LIMIT 300"#,
        )
        .bind(guard_retention_minutes.to_string())
        .bind(vehicle_recency.to_string())
        .fetch_all(db)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to fetch tracking points: {}", e)))?
    };

    let sites_payload: Vec<serde_json::Value> = client_sites
        .into_iter()
        .map(|row| {
            json!({
                "id": row.try_get::<String, _>("id").unwrap_or_default(),
                "name": row.try_get::<String, _>("name").unwrap_or_default(),
                "address": row.try_get::<Option<String>, _>("address").unwrap_or(None),
                "latitude": row.try_get::<f64, _>("latitude").unwrap_or(0.0),
                "longitude": row.try_get::<f64, _>("longitude").unwrap_or(0.0),
                "isActive": row.try_get::<bool, _>("is_active").unwrap_or(true),
            })
        })
        .collect();

    let geofence_zones = sqlx::query(
        r#"SELECT
               sg.id,
               sg.client_site_id,
               cs.name AS site_name,
               sg.zone_type,
               sg.radius_km,
               sg.polygon_points,
               sg.is_active,
               sg.created_at,
               sg.updated_at
           FROM site_geofences sg
           JOIN client_sites cs ON cs.id = sg.client_site_id
           WHERE sg.is_active = true
             AND cs.is_active = true
           ORDER BY sg.created_at DESC
           LIMIT 500"#,
    )
    .fetch_all(db)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to fetch geofence zones for map: {}", e))
    })?;

    let geofence_zone_payload: Vec<serde_json::Value> = geofence_zones
        .into_iter()
        .map(|row| {
            json!({
                "id": row.try_get::<String, _>("id").unwrap_or_default(),
                "siteId": row.try_get::<String, _>("client_site_id").unwrap_or_default(),
                "siteName": row.try_get::<String, _>("site_name").unwrap_or_default(),
                "zoneType": row.try_get::<String, _>("zone_type").unwrap_or_default(),
                "radiusKm": row.try_get::<Option<f64>, _>("radius_km").unwrap_or(None),
                "polygonPoints": row.try_get::<Option<serde_json::Value>, _>("polygon_points").unwrap_or(None),
                "isActive": row.try_get::<bool, _>("is_active").unwrap_or(true),
                "createdAt": row
                    .try_get::<chrono::DateTime<chrono::Utc>, _>("created_at")
                    .map(|d| d.to_rfc3339())
                    .unwrap_or_default(),
                "updatedAt": row
                    .try_get::<chrono::DateTime<chrono::Utc>, _>("updated_at")
                    .map(|d| d.to_rfc3339())
                    .unwrap_or_default(),
            })
        })
        .collect();

    let points_payload: Vec<serde_json::Value> = tracking_points
        .into_iter()
        .map(|row| {
            let entity_type = row
                .try_get::<String, _>("entity_type")
                .unwrap_or_default();
            let raw_entity_id = row
                .try_get::<String, _>("entity_id")
                .unwrap_or_default();
            let assigned_vehicle_id = row
                .try_get::<Option<String>, _>("assigned_vehicle_id")
                .unwrap_or(None);
            let assigned_guard_id = row
                .try_get::<Option<String>, _>("assigned_guard_id")
                .unwrap_or(None);
            let assigned_vehicle_number = row
                .try_get::<Option<String>, _>("assigned_vehicle_number")
                .unwrap_or(None);
            let display_entity_type = if entity_type == "guard" && assigned_vehicle_id.is_some() {
                "vehicle"
            } else {
                entity_type.as_str()
            };
            let display_entity_id = assigned_vehicle_id
                .clone()
                .unwrap_or_else(|| raw_entity_id.clone());
            let display_user_id = assigned_guard_id.or_else(|| {
                row.try_get::<Option<String>, _>("user_id").unwrap_or(None)
            });
            let display_label = assigned_vehicle_number.or_else(|| {
                row.try_get::<Option<String>, _>("label").unwrap_or(None)
            });
            let recorded_at = row
                .try_get::<chrono::DateTime<chrono::Utc>, _>("recorded_at")
                .ok();
            let status = row
                .try_get::<Option<String>, _>("status")
                .unwrap_or(None);
            let speed_kph = row.try_get::<Option<f64>, _>("speed_kph").unwrap_or(None);
            let accuracy_meters = row
                .try_get::<Option<f64>, _>("accuracy_meters")
                .unwrap_or(None);
            let raw_shift_status = row
                .try_get::<Option<String>, _>("shift_status")
                .unwrap_or(None);
            let schedule_start_time = row
                .try_get::<Option<chrono::DateTime<chrono::Utc>>, _>("shift_start_time")
                .unwrap_or(None)
                .map(|value| value.to_rfc3339());
            let schedule_end_time = row
                .try_get::<Option<chrono::DateTime<chrono::Utc>>, _>("shift_end_time")
                .unwrap_or(None)
                .map(|value| value.to_rfc3339());
            let source = derive_tracking_source(status.as_deref(), accuracy_meters);
            let approximate = source == "approximate";

            let heartbeat_status = recorded_at
                .map(|recorded| {
                    if display_entity_type == "guard" {
                        classify_guard_presence_at(
                            snapshot_time,
                            recorded,
                            active_guard_window_minutes,
                            stale_guard_window_minutes,
                        )
                        .to_string()
                    } else if (snapshot_time - recorded).num_minutes().max(0) > vehicle_recency {
                        "offline".to_string()
                    } else {
                        "active".to_string()
                    }
                })
                .unwrap_or_else(|| "offline".to_string());

            json!({
                "id": row.try_get::<String, _>("id").unwrap_or_default(),
                "entityType": display_entity_type,
                "entityId": display_entity_id,
                "userId": display_user_id,
                "label": display_label,
                "status": status,
                "latitude": row.try_get::<f64, _>("latitude").unwrap_or(0.0),
                "longitude": row.try_get::<f64, _>("longitude").unwrap_or(0.0),
                "heading": row.try_get::<Option<f64>, _>("heading").unwrap_or(None),
                "speedKph": speed_kph,
                "accuracyMeters": accuracy_meters,
                "source": source,
                "approximate": approximate,
                "movementStatus": recorded_at
                    .map(|recorded| derive_movement_status(status.as_deref(), speed_kph, recorded).to_string())
                    .unwrap_or_else(|| "offline".to_string()),
                "heartbeatStatus": heartbeat_status,
                "scheduleStatus": derive_schedule_status(raw_shift_status.as_deref()),
                "scheduleShiftId": row.try_get::<Option<String>, _>("shift_id").unwrap_or(None),
                "scheduleClientSite": row.try_get::<Option<String>, _>("shift_client_site").unwrap_or(None),
                "scheduleStartTime": schedule_start_time,
                "scheduleEndTime": schedule_end_time,
                "recordedAt": recorded_at
                    .map(|d| d.to_rfc3339())
                    .unwrap_or_default(),
                "ageSeconds": recorded_at
                    .map(|recorded| (snapshot_time - recorded).num_seconds().max(0))
                    .unwrap_or(0),
            })
        })
        .collect();

    let geofence_events = if role == "guard" {
        sqlx::query(
            r#"SELECT ge.id, ge.guard_id, ge.event_type, ge.distance_km, ge.message, ge.created_at,
                      cs.id AS site_id, cs.name AS site_name,
                      COALESCE(NULLIF(u.full_name, ''), u.username) AS guard_name
               FROM geofence_events ge
               JOIN client_sites cs ON cs.id = ge.client_site_id
               LEFT JOIN users u ON u.id = ge.guard_id
               WHERE ge.guard_id = $1
                 AND ge.created_at >= (CURRENT_TIMESTAMP - INTERVAL '8 hours')
               ORDER BY ge.created_at DESC
               LIMIT 30"#,
        )
        .bind(&claims.sub)
        .fetch_all(db)
        .await
        .map_err(|e| {
            AppError::DatabaseError(format!("Failed to fetch guard geofence alerts: {}", e))
        })?
    } else {
        sqlx::query(
            r#"SELECT ge.id, ge.guard_id, ge.event_type, ge.distance_km, ge.message, ge.created_at,
                      cs.id AS site_id, cs.name AS site_name,
                      COALESCE(NULLIF(u.full_name, ''), u.username) AS guard_name
               FROM geofence_events ge
               JOIN client_sites cs ON cs.id = ge.client_site_id
               LEFT JOIN users u ON u.id = ge.guard_id
               WHERE ge.created_at >= (CURRENT_TIMESTAMP - INTERVAL '8 hours')
               ORDER BY ge.created_at DESC
               LIMIT 80"#,
        )
        .fetch_all(db)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to fetch geofence alerts: {}", e)))?
    };

    let geofence_payload: Vec<serde_json::Value> = geofence_events
        .into_iter()
        .map(|row| {
            json!({
                "id": row.try_get::<String, _>("id").unwrap_or_default(),
                "guardId": row.try_get::<String, _>("guard_id").unwrap_or_default(),
                "guardName": row.try_get::<Option<String>, _>("guard_name").unwrap_or(None),
                "eventType": row.try_get::<String, _>("event_type").unwrap_or_default(),
                "siteId": row.try_get::<String, _>("site_id").unwrap_or_default(),
                "siteName": row.try_get::<String, _>("site_name").unwrap_or_default(),
                "distanceKm": row.try_get::<Option<f64>, _>("distance_km").unwrap_or(None),
                "message": row.try_get::<Option<String>, _>("message").unwrap_or(None),
                "createdAt": row
                    .try_get::<chrono::DateTime<chrono::Utc>, _>("created_at")
                    .map(|d| d.to_rfc3339())
                    .unwrap_or_default(),
            })
        })
        .collect();

    Ok(json!({
        "clientSites": sites_payload,
        "geofenceZones": geofence_zone_payload,
        "trackingPoints": points_payload,
        "geofenceAlerts": geofence_payload,
        "trackingWindows": {
            "activeGuardMinutes": active_guard_window_minutes,
            "staleGuardMinutes": stale_guard_window_minutes,
            "guardRetentionMinutes": guard_retention_minutes,
            "vehicleRecencyMinutes": vehicle_recency,
        },
    }))
}

async fn send_ws_snapshot(
    socket: &mut WebSocket,
    db: &PgPool,
    claims: &utils::TokenClaims,
) -> Result<(), ()> {
    if claims.exp <= Utc::now().timestamp()
        || authz::validate_current_account(db, "/api/tracking/ws", claims)
            .await
            .is_err()
    {
        return Err(());
    }

    let snapshot = match fetch_map_snapshot(db, claims).await {
        Ok(snapshot) => snapshot,
        Err(error) => {
            tracing::warn!(
                user_id = %claims.sub,
                role = %claims.role,
                error = %error,
                "Failed to build tracking websocket snapshot"
            );
            return Err(());
        }
    };

    let payload = json!({ "type": "snapshot", "data": snapshot }).to_string();

    if claims.exp <= Utc::now().timestamp() {
        return Err(());
    }

    if let Err(error) = socket.send(Message::Text(payload)).await {
        tracing::debug!(
            user_id = %claims.sub,
            error = %error,
            "Failed to send tracking websocket snapshot"
        );
        return Err(());
    }

    Ok(())
}

async fn handle_tracking_ws(mut socket: WebSocket, db: Arc<PgPool>, claims: utils::TokenClaims) {
    let active_connections = active_ws_connections().fetch_add(1, Ordering::Relaxed) + 1;
    tracing::info!(user_id = %claims.sub, role = %claims.role, active_connections, "Tracking websocket connected");

    if send_ws_snapshot(&mut socket, db.as_ref(), &claims)
        .await
        .is_err()
    {
        tracing::warn!(
            user_id = %claims.sub,
            "Closing tracking websocket after initial snapshot failure"
        );
        active_ws_connections().fetch_sub(1, Ordering::Relaxed);
        return;
    }

    let mut rx = tracking_bus().subscribe();
    let remaining_seconds = claims.exp.saturating_sub(Utc::now().timestamp()).max(0) as u64;
    let expiry = tokio::time::sleep(Duration::from_secs(remaining_seconds));
    tokio::pin!(expiry);

    loop {
        tokio::select! {
            _ = &mut expiry => break,
            recv_result = socket.recv() => {
                match recv_result {
                    Some(Ok(Message::Close(_))) | None => {
                        tracing::info!(user_id = %claims.sub, "Tracking websocket closed by client");
                        break;
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            tracing::debug!(user_id = %claims.sub, "Tracking websocket pong send failed");
                            break;
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(error)) => {
                        tracing::warn!(user_id = %claims.sub, error = %error, "Tracking websocket receive error");
                        break;
                    }
                }
            }
            bus_result = rx.recv() => {
                match bus_result {
                    Ok(_) => {
                        if send_ws_snapshot(&mut socket, db.as_ref(), &claims).await.is_err() {
                            tracing::debug!(user_id = %claims.sub, "Tracking websocket snapshot push failed");
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        tracing::warn!(user_id = %claims.sub, "Tracking event bus closed for websocket");
                        break;
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::debug!(user_id = %claims.sub, skipped, "Tracking websocket lagged on event bus");
                    }
                }
            }
        }
    }

    let active_remaining = active_ws_connections().fetch_sub(1, Ordering::Relaxed) - 1;
    tracing::info!(user_id = %claims.sub, active_connections = active_remaining, "Tracking websocket disconnected");
}

pub async fn get_guard_history(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(guard_id): Path<String>,
    Query(params): Query<GuardHistoryQuery>,
) -> AppResult<Json<serde_json::Value>> {
    let token = utils::extract_bearer_token(&headers)?;
    let claims = utils::verify_token(&token)?;
    let role = utils::normalize_role(&claims.role);

    if role == "guard" && claims.sub != guard_id {
        return Err(AppError::Forbidden(
            "Guards can only view their own movement history".to_string(),
        ));
    }

    let limit = params.limit.unwrap_or(300).clamp(20, 1500);
    let from = parse_optional_rfc3339(params.from.as_deref(), "from")?;
    let to = parse_optional_rfc3339(params.to.as_deref(), "to")?;

    let rows = sqlx::query(
        r#"SELECT id, entity_type, entity_id, user_id, label, status, latitude, longitude,
                  heading, speed_kph, accuracy_meters, recorded_at
           FROM (
               SELECT id, entity_type, entity_id, user_id, label, status, latitude, longitude,
                      heading, speed_kph, accuracy_meters, recorded_at
               FROM tracking_points
               WHERE entity_type IN ('guard')
                 AND entity_id = $1
                 AND ($2::timestamptz IS NULL OR recorded_at >= $2)
                 AND ($3::timestamptz IS NULL OR recorded_at <= $3)
               ORDER BY recorded_at DESC
               LIMIT $4
           ) history
           ORDER BY recorded_at ASC"#,
    )
    .bind(&guard_id)
    .bind(from)
    .bind(to)
    .bind(limit)
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to fetch guard history: {}", e)))?;

    let points: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|row| {
            let recorded_at = row
                .try_get::<chrono::DateTime<chrono::Utc>, _>("recorded_at")
                .unwrap_or_else(|_| Utc::now());
            let status = row.try_get::<Option<String>, _>("status").unwrap_or(None);
            let speed_kph = row.try_get::<Option<f64>, _>("speed_kph").unwrap_or(None);

            json!({
                "id": row.try_get::<String, _>("id").unwrap_or_default(),
                "entityType": row.try_get::<String, _>("entity_type").unwrap_or_default(),
                "entityId": row.try_get::<String, _>("entity_id").unwrap_or_default(),
                "userId": row.try_get::<Option<String>, _>("user_id").unwrap_or(None),
                "label": row.try_get::<Option<String>, _>("label").unwrap_or(None),
                "status": status,
                "movementStatus": derive_movement_status(status.as_deref(), speed_kph, recorded_at),
                "latitude": row.try_get::<f64, _>("latitude").unwrap_or(0.0),
                "longitude": row.try_get::<f64, _>("longitude").unwrap_or(0.0),
                "heading": row.try_get::<Option<f64>, _>("heading").unwrap_or(None),
                "speedKph": speed_kph,
                "accuracyMeters": row.try_get::<Option<f64>, _>("accuracy_meters").unwrap_or(None),
                "recordedAt": recorded_at.to_rfc3339(),
                "ageSeconds": (Utc::now() - recorded_at).num_seconds().max(0),
            })
        })
        .collect();

    let mut history = json!({
        "guardId": guard_id,
        "points": points,
    });
    if params.road_match == Some(true) {
        history["roadSegments"] =
            json!(crate::services::road_matching::match_guard_history(&points).await);
    }
    Ok(Json(history))
}

pub async fn get_guard_path(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(guard_id): Path<String>,
    Query(params): Query<GuardHistoryQuery>,
) -> AppResult<Json<serde_json::Value>> {
    let token = utils::extract_bearer_token(&headers)?;
    let claims = utils::verify_token(&token)?;
    let role = utils::normalize_role(&claims.role);

    if role == "guard" && claims.sub != guard_id {
        return Err(AppError::Forbidden(
            "Guards can only view their own route path".to_string(),
        ));
    }

    let limit = params.limit.unwrap_or(600).clamp(30, 2000);
    let from = parse_optional_rfc3339(params.from.as_deref(), "from")?;
    let to = parse_optional_rfc3339(params.to.as_deref(), "to")?;

    let rows = sqlx::query(
        r#"SELECT latitude, longitude, speed_kph, status, recorded_at
           FROM (
               SELECT latitude, longitude, speed_kph, status, recorded_at
               FROM tracking_points
               WHERE entity_type IN ('guard')
                 AND entity_id = $1
                 AND ($2::timestamptz IS NULL OR recorded_at >= $2)
                 AND ($3::timestamptz IS NULL OR recorded_at <= $3)
               ORDER BY recorded_at DESC
               LIMIT $4
           ) route
           ORDER BY recorded_at ASC"#,
    )
    .bind(&guard_id)
    .bind(from)
    .bind(to)
    .bind(limit)
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to fetch guard path: {}", e)))?;

    let mut total_distance_km = 0.0_f64;
    let mut last_point: Option<(f64, f64)> = None;

    let coordinates: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|row| {
            let latitude = row.try_get::<f64, _>("latitude").unwrap_or(0.0);
            let longitude = row.try_get::<f64, _>("longitude").unwrap_or(0.0);
            let recorded_at = row
                .try_get::<chrono::DateTime<chrono::Utc>, _>("recorded_at")
                .unwrap_or_else(|_| Utc::now());
            let status = row.try_get::<Option<String>, _>("status").unwrap_or(None);
            let speed_kph = row.try_get::<Option<f64>, _>("speed_kph").unwrap_or(None);

            if let Some((last_lat, last_lon)) = last_point {
                total_distance_km += haversine_km(last_lat, last_lon, latitude, longitude);
            }
            last_point = Some((latitude, longitude));

            json!({
                "latitude": latitude,
                "longitude": longitude,
                "recordedAt": recorded_at.to_rfc3339(),
                "movementStatus": derive_movement_status(status.as_deref(), speed_kph, recorded_at),
                "speedKph": speed_kph,
            })
        })
        .collect();

    Ok(Json(json!({
        "guardId": guard_id,
        "pointCount": coordinates.len(),
        "distanceKm": total_distance_km,
        "coordinates": coordinates,
    })))
}

pub async fn get_active_guards(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Query(params): Query<ActiveGuardsQuery>,
) -> AppResult<Json<serde_json::Value>> {
    let token = utils::extract_bearer_token(&headers)?;
    let claims = utils::verify_token(&token)?;
    let role = utils::normalize_role(&claims.role);

    let window_minutes = params
        .window_minutes
        .unwrap_or(ACTIVE_GUARD_WINDOW_MINUTES)
        .clamp(3, 120);

    let stale_window_minutes = stale_guard_window_minutes(window_minutes);
    let retention_window_minutes = guard_retention_window_minutes(stale_window_minutes);
    let snapshot_time = Utc::now();

    let rows = if role == "guard" {
        sqlx::query(
            r#"WITH latest AS (
                   SELECT
                       tp.id,
                       tp.entity_id,
                       tp.user_id,
                       tp.label,
                       tp.status,
                       tp.latitude,
                       tp.longitude,
                       tp.heading,
                       tp.speed_kph,
                       tp.accuracy_meters,
                       tp.recorded_at,
                       ROW_NUMBER() OVER (PARTITION BY tp.entity_id ORDER BY tp.recorded_at DESC) AS rn
                   FROM tracking_points tp
                   JOIN users tracked_guard ON tracked_guard.id = tp.entity_id
                   WHERE tp.entity_type IN ('guard')
                     AND tp.entity_id = $1
                     AND LOWER(BTRIM(tracked_guard.role)) = 'guard'
                     AND COALESCE(LOWER(BTRIM(tracked_guard.status)), 'active') = 'active'
                     AND tp.recorded_at >= (CURRENT_TIMESTAMP - ($2 || ' minutes')::interval)
               ),
               selected AS (
                   SELECT
                       id,
                       entity_id,
                       user_id,
                       label,
                       status,
                       latitude,
                       longitude,
                       heading,
                       speed_kph,
                       accuracy_meters,
                       recorded_at
                   FROM latest
                   WHERE rn = 1
               )
               SELECT
                   selected.id,
                   selected.entity_id,
                   selected.user_id,
                   selected.label,
                   selected.status,
                   selected.latitude,
                   selected.longitude,
                   selected.heading,
                   selected.speed_kph,
                   selected.accuracy_meters,
                   selected.recorded_at,
                   COALESCE(NULLIF(u.full_name, ''), u.username) AS guard_name,
                   u.role AS guard_role,
                   shift_ctx.shift_id,
                   shift_ctx.shift_status,
                   shift_ctx.shift_start_time,
                   shift_ctx.shift_end_time,
                   shift_ctx.shift_client_site
               FROM selected
               LEFT JOIN users u ON u.id = selected.entity_id
               LEFT JOIN LATERAL (
                   SELECT
                       s.id AS shift_id,
                       s.status AS shift_status,
                       s.start_time AS shift_start_time,
                       s.end_time AS shift_end_time,
                       s.client_site AS shift_client_site
                   FROM shifts s
                   WHERE s.guard_id = selected.entity_id
                     AND s.end_time >= (CURRENT_TIMESTAMP - INTERVAL '12 hours')
                   ORDER BY
                       CASE
                           WHEN CURRENT_TIMESTAMP BETWEEN s.start_time AND s.end_time THEN 0
                           WHEN s.start_time > CURRENT_TIMESTAMP THEN 1
                           ELSE 2
                       END,
                       ABS(EXTRACT(EPOCH FROM (s.start_time - CURRENT_TIMESTAMP))) ASC
                   LIMIT 1
               ) shift_ctx ON true
               ORDER BY selected.recorded_at DESC"#,
        )
        .bind(&claims.sub)
        .bind(retention_window_minutes.to_string())
        .fetch_all(db.as_ref())
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to fetch active guard: {}", e)))?
    } else {
        sqlx::query(
            r#"WITH latest AS (
                   SELECT
                       tp.id,
                       tp.entity_id,
                       tp.user_id,
                       tp.label,
                       tp.status,
                       tp.latitude,
                       tp.longitude,
                       tp.heading,
                       tp.speed_kph,
                       tp.accuracy_meters,
                       tp.recorded_at,
                       ROW_NUMBER() OVER (PARTITION BY tp.entity_id ORDER BY tp.recorded_at DESC) AS rn
                   FROM tracking_points tp
                   JOIN users tracked_guard ON tracked_guard.id = tp.entity_id
                   WHERE tp.entity_type IN ('guard')
                     AND LOWER(BTRIM(tracked_guard.role)) = 'guard'
                     AND COALESCE(LOWER(BTRIM(tracked_guard.status)), 'active') = 'active'
                     AND tp.recorded_at >= (CURRENT_TIMESTAMP - ($1 || ' minutes')::interval)
               ),
               selected AS (
                   SELECT
                       id,
                       entity_id,
                       user_id,
                       label,
                       status,
                       latitude,
                       longitude,
                       heading,
                       speed_kph,
                       accuracy_meters,
                       recorded_at
                   FROM latest
                   WHERE rn = 1
               )
               SELECT
                   selected.id,
                   selected.entity_id,
                   selected.user_id,
                   selected.label,
                   selected.status,
                   selected.latitude,
                   selected.longitude,
                   selected.heading,
                   selected.speed_kph,
                   selected.accuracy_meters,
                   selected.recorded_at,
                   COALESCE(NULLIF(u.full_name, ''), u.username) AS guard_name,
                   u.role AS guard_role,
                   shift_ctx.shift_id,
                   shift_ctx.shift_status,
                   shift_ctx.shift_start_time,
                   shift_ctx.shift_end_time,
                   shift_ctx.shift_client_site
               FROM selected
               LEFT JOIN users u ON u.id = selected.entity_id
               LEFT JOIN LATERAL (
                   SELECT
                       s.id AS shift_id,
                       s.status AS shift_status,
                       s.start_time AS shift_start_time,
                       s.end_time AS shift_end_time,
                       s.client_site AS shift_client_site
                   FROM shifts s
                   WHERE s.guard_id = selected.entity_id
                     AND s.end_time >= (CURRENT_TIMESTAMP - INTERVAL '12 hours')
                   ORDER BY
                       CASE
                           WHEN CURRENT_TIMESTAMP BETWEEN s.start_time AND s.end_time THEN 0
                           WHEN s.start_time > CURRENT_TIMESTAMP THEN 1
                           ELSE 2
                       END,
                       ABS(EXTRACT(EPOCH FROM (s.start_time - CURRENT_TIMESTAMP))) ASC
                   LIMIT 1
               ) shift_ctx ON true
               ORDER BY selected.recorded_at DESC"#,
        )
        .bind(retention_window_minutes.to_string())
        .fetch_all(db.as_ref())
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to fetch active guards: {}", e)))?
    };

    let mut active_count = 0usize;
    let mut stale_count = 0usize;
    let mut offline_count = 0usize;

    let guards: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|row| {
            let recorded_at = row
                .try_get::<chrono::DateTime<chrono::Utc>, _>("recorded_at")
                .unwrap_or(snapshot_time);
            let status = row.try_get::<Option<String>, _>("status").unwrap_or(None);
            let speed_kph = row.try_get::<Option<f64>, _>("speed_kph").unwrap_or(None);
            let accuracy_meters = row
                .try_get::<Option<f64>, _>("accuracy_meters")
                .unwrap_or(None);
            let source = derive_tracking_source(status.as_deref(), accuracy_meters);
            let approximate = source == "approximate";
            let heartbeat_status = classify_guard_presence_at(
                snapshot_time,
                recorded_at,
                window_minutes,
                stale_window_minutes,
            );

            match heartbeat_status {
                "active" => active_count += 1,
                "stale" => stale_count += 1,
                _ => offline_count += 1,
            }

            let raw_shift_status = row
                .try_get::<Option<String>, _>("shift_status")
                .unwrap_or(None);

            let shift_start_time = row
                .try_get::<Option<chrono::DateTime<chrono::Utc>>, _>("shift_start_time")
                .unwrap_or(None)
                .map(|value| value.to_rfc3339());
            let shift_end_time = row
                .try_get::<Option<chrono::DateTime<chrono::Utc>>, _>("shift_end_time")
                .unwrap_or(None)
                .map(|value| value.to_rfc3339());

            json!({
                "id": row.try_get::<String, _>("id").unwrap_or_default(),
                "guardId": row.try_get::<String, _>("entity_id").unwrap_or_default(),
                "userId": row.try_get::<Option<String>, _>("user_id").unwrap_or(None),
                "guardName": row.try_get::<Option<String>, _>("guard_name").unwrap_or(None),
                "guardRole": row.try_get::<Option<String>, _>("guard_role").unwrap_or(None),
                "label": row.try_get::<Option<String>, _>("label").unwrap_or(None),
                "status": status,
                "movementStatus": derive_movement_status(status.as_deref(), speed_kph, recorded_at),
                "latitude": row.try_get::<f64, _>("latitude").unwrap_or(0.0),
                "longitude": row.try_get::<f64, _>("longitude").unwrap_or(0.0),
                "heading": row.try_get::<Option<f64>, _>("heading").unwrap_or(None),
                "speedKph": speed_kph,
                "accuracyMeters": accuracy_meters,
                "source": source,
                "approximate": approximate,
                "recordedAt": recorded_at.to_rfc3339(),
                "ageSeconds": (snapshot_time - recorded_at).num_seconds().max(0),
                "heartbeatStatus": heartbeat_status,
                "scheduleStatus": derive_schedule_status(raw_shift_status.as_deref()),
                "scheduleShiftId": row.try_get::<Option<String>, _>("shift_id").unwrap_or(None),
                "scheduleClientSite": row
                    .try_get::<Option<String>, _>("shift_client_site")
                    .unwrap_or(None),
                "scheduleStartTime": shift_start_time,
                "scheduleEndTime": shift_end_time,
            })
        })
        .collect();

    Ok(Json(json!({
        "windowMinutes": window_minutes,
        "staleWindowMinutes": stale_window_minutes,
        "retentionWindowMinutes": retention_window_minutes,
        "activeCount": active_count,
        "staleCount": stale_count,
        "offlineCount": offline_count,
        "totalCount": guards.len(),
        "guards": guards,
    })))
}

pub async fn get_map_data(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let token = utils::extract_bearer_token(&headers)?;
    let claims = utils::verify_token(&token)?;

    if utils::normalize_role(&claims.role) != "guard" {
        if let Err(err) = evaluate_and_send_proximity_alerts(db.as_ref()).await {
            tracing::warn!("Failed to evaluate proximity alerts: {}", err);
        }
    }

    let snapshot = fetch_map_snapshot(db.as_ref(), &claims).await?;

    Ok(Json(snapshot))
}

pub async fn get_tracking_consent_status(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let token = utils::extract_bearer_token(&headers)?;
    let claims = utils::verify_token(&token)?;

    let consent_state = get_location_tracking_consent_state(db.as_ref(), &claims.sub).await?;

    Ok(Json(json!({
        "legalConsentAccepted": claims.legal_consent_accepted,
        "locationTrackingConsent": consent_state.granted,
        "locationTrackingConsentGrantedAt": consent_state.granted_at,
        "locationTrackingConsentRevokedAt": consent_state.revoked_at,
        "locationTrackingConsentUpdatedAt": consent_state.updated_at,
    })))
}

pub async fn grant_tracking_consent(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let token = utils::extract_bearer_token(&headers)?;
    let claims = utils::verify_token(&token)?;

    if !claims.legal_consent_accepted {
        return Err(AppError::Forbidden(
            "Legal consent required. Please accept Terms of Agreement to continue.".to_string(),
        ));
    }

    let mut transaction = db.begin().await.map_err(tracking_consent_db_error)?;
    let previous_state = lock_tracking_consent_state(&mut transaction, &claims.sub).await?;
    let source_ip = utils::extract_requester(&headers);
    let user_agent = extract_user_agent(&headers);

    let updated_row = sqlx::query(
        r#"UPDATE users
           SET location_tracking_consent = true,
               location_tracking_consent_granted_at = statement_timestamp(),
               location_tracking_consent_revoked_at = NULL,
               location_tracking_consent_updated_at = statement_timestamp(),
               updated_at = statement_timestamp()
           WHERE id = $1
           RETURNING
               location_tracking_consent,
               location_tracking_consent_granted_at,
               location_tracking_consent_revoked_at,
               location_tracking_consent_updated_at"#,
    )
    .bind(&claims.sub)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to grant tracking consent: {}", e)))?;

    let updated_row =
        updated_row.ok_or_else(|| AppError::NotFound("User not found".to_string()))?;

    let granted_at: Option<chrono::DateTime<chrono::Utc>> = updated_row
        .try_get("location_tracking_consent_granted_at")
        .map_err(|e| {
            AppError::DatabaseError(format!(
                "Failed to parse location_tracking_consent_granted_at value: {}",
                e
            ))
        })?;
    let updated_at: Option<chrono::DateTime<chrono::Utc>> = updated_row
        .try_get("location_tracking_consent_updated_at")
        .map_err(|e| {
            AppError::DatabaseError(format!(
                "Failed to parse location_tracking_consent_updated_at value: {}",
                e
            ))
        })?;

    record_tracking_consent_audit(
        &mut *transaction,
        &claims.sub,
        "TRACKING_CONSENT_GRANTED",
        &source_ip,
        user_agent.as_deref(),
        json!({
            "previous": {
                "granted": previous_state.granted,
                "grantedAt": previous_state.granted_at,
                "revokedAt": previous_state.revoked_at,
                "updatedAt": previous_state.updated_at,
            },
            "current": {
                "granted": true,
                "grantedAt": granted_at,
                "revokedAt": serde_json::Value::Null,
                "updatedAt": updated_at,
            }
        }),
    )
    .await?;
    transaction
        .commit()
        .await
        .map_err(tracking_consent_db_error)?;

    Ok(Json(json!({
        "message": "Location tracking consent granted",
        "legalConsentAccepted": true,
        "locationTrackingConsent": true,
        "locationTrackingConsentGrantedAt": granted_at,
        "locationTrackingConsentUpdatedAt": updated_at,
    })))
}

pub async fn revoke_tracking_consent(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let token = utils::extract_bearer_token(&headers)?;
    let claims = utils::verify_token(&token)?;

    if !claims.legal_consent_accepted {
        return Err(AppError::Forbidden(
            "Legal consent required. Please accept Terms of Agreement to continue.".to_string(),
        ));
    }

    let mut transaction = db.begin().await.map_err(tracking_consent_db_error)?;
    let previous_state = lock_tracking_consent_state(&mut transaction, &claims.sub).await?;
    let source_ip = utils::extract_requester(&headers);
    let user_agent = extract_user_agent(&headers);

    let updated_row = sqlx::query(
        r#"UPDATE users
           SET location_tracking_consent = false,
               location_tracking_consent_revoked_at = statement_timestamp(),
               location_tracking_consent_updated_at = statement_timestamp(),
               updated_at = statement_timestamp()
           WHERE id = $1
           RETURNING
               location_tracking_consent,
               location_tracking_consent_granted_at,
               location_tracking_consent_revoked_at,
               location_tracking_consent_updated_at"#,
    )
    .bind(&claims.sub)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to revoke tracking consent: {}", e)))?;

    let updated_row =
        updated_row.ok_or_else(|| AppError::NotFound("User not found".to_string()))?;

    let granted_at: Option<chrono::DateTime<chrono::Utc>> = updated_row
        .try_get("location_tracking_consent_granted_at")
        .map_err(|e| {
            AppError::DatabaseError(format!(
                "Failed to parse location_tracking_consent_granted_at value: {}",
                e
            ))
        })?;
    let revoked_at: Option<chrono::DateTime<chrono::Utc>> = updated_row
        .try_get("location_tracking_consent_revoked_at")
        .map_err(|e| {
            AppError::DatabaseError(format!(
                "Failed to parse location_tracking_consent_revoked_at value: {}",
                e
            ))
        })?;
    let updated_at: Option<chrono::DateTime<chrono::Utc>> = updated_row
        .try_get("location_tracking_consent_updated_at")
        .map_err(|e| {
            AppError::DatabaseError(format!(
                "Failed to parse location_tracking_consent_updated_at value: {}",
                e
            ))
        })?;

    // Queue the audit in the same transaction without waiting for the audit sink.
    sqlx::query(
        r#"INSERT INTO tracking_revocation_audit_outbox (
            id, actor_user_id, subject_user_id, occurred_at, source_ip, user_agent, metadata
        ) VALUES ($1, $2, $2, $3, $4, $5, $6)"#,
    )
    .bind(utils::generate_id())
    .bind(&claims.sub)
    .bind(revoked_at)
    .bind(source_ip)
    .bind(user_agent)
    .bind(json!({
            "previous": {
                "granted": previous_state.granted,
                "grantedAt": previous_state.granted_at,
                "revokedAt": previous_state.revoked_at,
                "updatedAt": previous_state.updated_at,
            },
            "current": {
                "granted": false,
                "grantedAt": granted_at,
                "revokedAt": revoked_at,
                "updatedAt": updated_at,
            }
    }))
    .execute(&mut *transaction)
    .await
    .map_err(tracking_consent_db_error)?;
    transaction
        .commit()
        .await
        .map_err(tracking_consent_db_error)?;

    Ok(Json(json!({
        "message": "Location tracking consent revoked",
        "legalConsentAccepted": true,
        "locationTrackingConsent": false,
        "locationTrackingConsentGrantedAt": granted_at,
        "locationTrackingConsentRevokedAt": revoked_at,
        "locationTrackingConsentUpdatedAt": updated_at,
    })))
}

pub async fn check_shift_proximity_alerts(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    let (risky_shifts, notifications_created) =
        evaluate_and_send_proximity_alerts(db.as_ref()).await?;

    Ok(Json(json!({
        "message": "Proximity alert evaluation complete",
        "riskyShifts": risky_shifts,
        "notificationsCreated": notifications_created,
        "radiusKm": CLIENT_PROXIMITY_RADIUS_KM,
        "windowMinutes": PRE_SHIFT_ALERT_WINDOW_MINUTES,
    })))
}

pub async fn get_client_sites(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    let sites = sqlx::query(
        r#"SELECT id, name, address, latitude, longitude, is_active, created_at, updated_at
           FROM client_sites
           ORDER BY created_at DESC"#,
    )
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to fetch client sites: {}", e)))?;

    let payload: Vec<serde_json::Value> = sites
        .into_iter()
        .map(|row| {
            json!({
                "id": row.try_get::<String, _>("id").unwrap_or_default(),
                "name": row.try_get::<String, _>("name").unwrap_or_default(),
                "address": row.try_get::<Option<String>, _>("address").unwrap_or(None),
                "latitude": row.try_get::<f64, _>("latitude").unwrap_or(0.0),
                "longitude": row.try_get::<f64, _>("longitude").unwrap_or(0.0),
                "isActive": row.try_get::<bool, _>("is_active").unwrap_or(true),
                "createdAt": row.try_get::<chrono::DateTime<chrono::Utc>, _>("created_at").map(|d| d.to_rfc3339()).unwrap_or_default(),
                "updatedAt": row.try_get::<chrono::DateTime<chrono::Utc>, _>("updated_at").map(|d| d.to_rfc3339()).unwrap_or_default(),
            })
        })
        .collect();

    Ok(Json(json!({ "sites": payload })))
}

fn tracking_settings_write_error(error: sqlx::Error) -> AppError {
    AppError::DatabaseError(format!("Tracking settings write failed: {error}"))
}

async fn audit_tracking_settings_write(
    transaction: &mut Transaction<'_, Postgres>,
    headers: &HeaderMap,
    actor_id: &str,
    (entity_type, entity_id): (&str, &str),
    method: &str,
    path: &str,
    status: StatusCode,
) -> AppResult<()> {
    let user_agent = headers
        .get("user-agent")
        .and_then(|value| value.to_str().ok());
    sqlx::query(
        r#"INSERT INTO audit_logs (
               id, actor_user_id, action_key, entity_type, entity_id, result,
               reason, source_ip, user_agent, metadata, created_at
           ) VALUES ($1, $2, $3, $4, $5, 'success', $6, $7, $8, $9, clock_timestamp())"#,
    )
    .bind(utils::generate_id())
    .bind(actor_id)
    .bind(format!("{method} {path}"))
    .bind(entity_type)
    .bind(entity_id)
    .bind(format!("HTTP {}", status.as_u16()))
    .bind(utils::extract_requester(headers))
    .bind(user_agent)
    .bind(json!({ "status": status.as_u16(), "path": path, "method": method }))
    .execute(&mut **transaction)
    .await
    .map_err(tracking_settings_write_error)?;
    Ok(())
}

pub async fn create_client_site(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<UpsertClientSiteRequest>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let claims = utils::require_min_role(&headers, "supervisor")?;

    if payload.name.trim().is_empty() {
        return Err(AppError::BadRequest("Site name is required".to_string()));
    }

    validate_coordinates(payload.latitude, payload.longitude)?;

    let site_id = utils::generate_id();
    let mut transaction = db.begin().await.map_err(tracking_settings_write_error)?;

    sqlx::query(
        r#"INSERT INTO client_sites (id, name, address, latitude, longitude, is_active, created_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
    )
    .bind(&site_id)
    .bind(payload.name.trim())
    .bind(payload.address.as_deref())
    .bind(payload.latitude)
    .bind(payload.longitude)
    .bind(payload.is_active.unwrap_or(true))
    .bind(&claims.sub)
    .execute(&mut *transaction)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create client site: {}", e)))?;

    audit_tracking_settings_write(
        &mut transaction,
        &headers,
        &claims.sub,
        ("client_site", &site_id),
        "POST",
        "/api/tracking/client-sites",
        StatusCode::CREATED,
    )
    .await?;
    transaction
        .commit()
        .await
        .map_err(tracking_settings_write_error)?;

    publish_tracking_event("client_site_created");

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "message": "Client site created",
            "siteId": site_id,
        })),
    ))
}

pub async fn create_client_site_with_geofence(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<ClientSiteWithGeofenceRequest>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let claims = utils::require_min_role(&headers, "supervisor")?;

    if payload.name.trim().is_empty() {
        return Err(AppError::BadRequest("Site name is required".to_string()));
    }

    validate_coordinates(payload.latitude, payload.longitude)?;

    let geofence_payload = UpsertGeofenceZoneRequest {
        zone_type: "radius".to_string(),
        radius_km: Some(payload.geofence_radius_km),
        polygon_points: None,
        is_active: Some(true),
    };
    let (zone_type, radius_km, polygon_points, is_active) =
        validate_geofence_payload(&geofence_payload)?;

    let site_id = utils::generate_id();
    let zone_id = utils::generate_id();
    let mut transaction = db
        .begin()
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to start site setup: {}", e)))?;

    sqlx::query(
        r#"INSERT INTO client_sites (id, name, address, latitude, longitude, is_active, created_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
    )
    .bind(&site_id)
    .bind(payload.name.trim())
    .bind(payload.address.as_deref())
    .bind(payload.latitude)
    .bind(payload.longitude)
    .bind(payload.is_active.unwrap_or(true))
    .bind(&claims.sub)
    .execute(&mut *transaction)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create client site: {}", e)))?;

    sqlx::query(
        r#"INSERT INTO site_geofences (
               id,
               client_site_id,
               zone_type,
               radius_km,
               polygon_points,
               is_active,
               created_by
           ) VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
    )
    .bind(&zone_id)
    .bind(&site_id)
    .bind(zone_type)
    .bind(radius_km)
    .bind(polygon_points)
    .bind(is_active)
    .bind(&claims.sub)
    .execute(&mut *transaction)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create site check-in area: {}", e)))?;

    audit_tracking_settings_write(
        &mut transaction,
        &headers,
        &claims.sub,
        ("client_site", &site_id),
        "POST",
        "/api/tracking/client-sites/with-geofence",
        StatusCode::CREATED,
    )
    .await?;
    transaction
        .commit()
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to complete site setup: {}", e)))?;

    publish_tracking_event("client_site_created");
    publish_tracking_event("geofence_zone_created");

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "message": "Client site and check-in area created",
            "siteId": site_id,
            "zoneId": zone_id,
        })),
    ))
}

pub async fn update_client_site(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(site_id): Path<String>,
    Json(payload): Json<UpsertClientSiteRequest>,
) -> AppResult<Json<serde_json::Value>> {
    save_client_site_settings(&db, &headers, &site_id, payload, None).await
}

pub async fn update_client_site_with_geofence(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(site_id): Path<String>,
    Json(payload): Json<ClientSiteWithGeofenceRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let site = UpsertClientSiteRequest {
        name: payload.name,
        address: payload.address,
        latitude: payload.latitude,
        longitude: payload.longitude,
        is_active: payload.is_active,
    };
    save_client_site_settings(
        &db,
        &headers,
        &site_id,
        site,
        Some(payload.geofence_radius_km),
    )
    .await
}

async fn save_client_site_settings(
    db: &PgPool,
    headers: &HeaderMap,
    site_id: &str,
    payload: UpsertClientSiteRequest,
    radius: Option<f64>,
) -> AppResult<Json<serde_json::Value>> {
    let claims = utils::require_min_role(headers, "supervisor")?;

    if payload.name.trim().is_empty() {
        return Err(AppError::BadRequest("Site name is required".to_string()));
    }

    validate_coordinates(payload.latitude, payload.longitude)?;
    if let Some(radius_km) = radius {
        validate_geofence_payload(&UpsertGeofenceZoneRequest {
            zone_type: "radius".to_string(),
            radius_km: Some(radius_km),
            polygon_points: None,
            is_active: Some(true),
        })?;
    }

    let mut transaction = db.begin().await.map_err(tracking_settings_write_error)?;
    let updated = sqlx::query(
        r#"UPDATE client_sites
           SET name = $1,
               address = $2,
               latitude = $3,
               longitude = $4,
               is_active = $5,
               updated_at = CURRENT_TIMESTAMP
           WHERE id = $6"#,
    )
    .bind(payload.name.trim())
    .bind(payload.address.as_deref())
    .bind(payload.latitude)
    .bind(payload.longitude)
    .bind(payload.is_active.unwrap_or(true))
    .bind(site_id)
    .execute(&mut *transaction)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to update client site: {}", e)))?;

    if updated.rows_affected() == 0 {
        return Err(AppError::NotFound("Client site not found".to_string()));
    }

    let path = if radius.is_some() {
        format!("/api/tracking/client-sites/{site_id}/with-geofence")
    } else {
        format!("/api/tracking/client-sites/{site_id}")
    };
    let zone_event = if let Some(radius_km) = radius {
        // Concurrent map edits serialize on the site UPDATE before looking up the radius.
        let existing = sqlx::query_scalar::<_, String>(
            r#"UPDATE site_geofences SET radius_km = $2, is_active = true, updated_at = CURRENT_TIMESTAMP
               WHERE id = (
                   SELECT id FROM site_geofences WHERE client_site_id = $1 AND zone_type = 'radius'
                   ORDER BY created_at DESC, id DESC LIMIT 1
               )
               RETURNING id"#,
        )
        .bind(site_id)
        .bind(radius_km)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(tracking_settings_write_error)?;
        let (zone_id, event) = if let Some(existing_id) = existing {
            (existing_id, "geofence_zone_updated")
        } else {
            let new_id = utils::generate_id();
            sqlx::query(
                r#"INSERT INTO site_geofences (id, client_site_id, zone_type, radius_km, is_active, created_by)
                   VALUES ($1, $2, 'radius', $3, true, $4)"#,
            )
            .bind(&new_id)
            .bind(site_id)
            .bind(radius_km)
            .bind(&claims.sub)
            .execute(&mut *transaction)
            .await
            .map_err(tracking_settings_write_error)?;
            (new_id, "geofence_zone_created")
        };
        audit_tracking_settings_write(
            &mut transaction,
            headers,
            &claims.sub,
            ("site_geofence", &zone_id),
            "PUT",
            &path,
            StatusCode::OK,
        )
        .await?;
        Some(event)
    } else {
        None
    };

    audit_tracking_settings_write(
        &mut transaction,
        headers,
        &claims.sub,
        ("client_site", site_id),
        "PUT",
        &path,
        StatusCode::OK,
    )
    .await?;
    transaction
        .commit()
        .await
        .map_err(tracking_settings_write_error)?;

    publish_tracking_event("client_site_updated");
    if let Some(event) = zone_event {
        publish_tracking_event(event);
    }

    Ok(Json(json!({
        "message": "Client site updated",
        "siteId": site_id,
    })))
}

pub async fn delete_client_site(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(site_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let claims = utils::require_min_role(&headers, "supervisor")?;
    let mut transaction = db.begin().await.map_err(tracking_settings_write_error)?;

    let deleted = sqlx::query("DELETE FROM client_sites WHERE id = $1")
        .bind(&site_id)
        .execute(&mut *transaction)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to delete client site: {}", e)))?;

    if deleted.rows_affected() == 0 {
        return Err(AppError::NotFound("Client site not found".to_string()));
    }

    audit_tracking_settings_write(
        &mut transaction,
        &headers,
        &claims.sub,
        ("client_site", &site_id),
        "DELETE",
        &format!("/api/tracking/client-sites/{site_id}"),
        StatusCode::OK,
    )
    .await?;
    transaction
        .commit()
        .await
        .map_err(tracking_settings_write_error)?;

    publish_tracking_event("client_site_deleted");

    Ok(Json(json!({
        "message": "Client site deleted",
        "siteId": site_id,
    })))
}

pub async fn get_geofence_zones(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    let rows = sqlx::query(
        r#"SELECT
               sg.id,
               sg.client_site_id,
               cs.name AS site_name,
               sg.zone_type,
               sg.radius_km,
               sg.polygon_points,
               sg.is_active,
               sg.created_at,
               sg.updated_at
           FROM site_geofences sg
           JOIN client_sites cs ON cs.id = sg.client_site_id
           ORDER BY sg.created_at DESC"#,
    )
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to fetch geofence zones: {}", e)))?;

    let zones: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|row| {
            json!({
                "id": row.try_get::<String, _>("id").unwrap_or_default(),
                "siteId": row.try_get::<String, _>("client_site_id").unwrap_or_default(),
                "siteName": row.try_get::<String, _>("site_name").unwrap_or_default(),
                "zoneType": row.try_get::<String, _>("zone_type").unwrap_or_default(),
                "radiusKm": row.try_get::<Option<f64>, _>("radius_km").unwrap_or(None),
                "polygonPoints": row.try_get::<Option<serde_json::Value>, _>("polygon_points").unwrap_or(None),
                "isActive": row.try_get::<bool, _>("is_active").unwrap_or(true),
                "createdAt": row
                    .try_get::<chrono::DateTime<chrono::Utc>, _>("created_at")
                    .map(|d| d.to_rfc3339())
                    .unwrap_or_default(),
                "updatedAt": row
                    .try_get::<chrono::DateTime<chrono::Utc>, _>("updated_at")
                    .map(|d| d.to_rfc3339())
                    .unwrap_or_default(),
            })
        })
        .collect();

    Ok(Json(json!({ "zones": zones })))
}

pub async fn get_site_geofences(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(site_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    let rows = sqlx::query(
        r#"SELECT
               sg.id,
               sg.client_site_id,
               cs.name AS site_name,
               sg.zone_type,
               sg.radius_km,
               sg.polygon_points,
               sg.is_active,
               sg.created_at,
               sg.updated_at
           FROM site_geofences sg
           JOIN client_sites cs ON cs.id = sg.client_site_id
           WHERE sg.client_site_id = $1
           ORDER BY sg.created_at DESC"#,
    )
    .bind(&site_id)
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to fetch site geofences: {}", e)))?;

    let zones: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|row| {
            json!({
                "id": row.try_get::<String, _>("id").unwrap_or_default(),
                "siteId": row.try_get::<String, _>("client_site_id").unwrap_or_default(),
                "siteName": row.try_get::<String, _>("site_name").unwrap_or_default(),
                "zoneType": row.try_get::<String, _>("zone_type").unwrap_or_default(),
                "radiusKm": row.try_get::<Option<f64>, _>("radius_km").unwrap_or(None),
                "polygonPoints": row.try_get::<Option<serde_json::Value>, _>("polygon_points").unwrap_or(None),
                "isActive": row.try_get::<bool, _>("is_active").unwrap_or(true),
                "createdAt": row
                    .try_get::<chrono::DateTime<chrono::Utc>, _>("created_at")
                    .map(|d| d.to_rfc3339())
                    .unwrap_or_default(),
                "updatedAt": row
                    .try_get::<chrono::DateTime<chrono::Utc>, _>("updated_at")
                    .map(|d| d.to_rfc3339())
                    .unwrap_or_default(),
            })
        })
        .collect();

    Ok(Json(json!({
        "siteId": site_id,
        "zones": zones,
    })))
}

pub async fn create_site_geofence(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(site_id): Path<String>,
    Json(payload): Json<UpsertGeofenceZoneRequest>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let claims = utils::require_min_role(&headers, "supervisor")?;
    let (zone_type, radius_km, polygon_points, is_active) = validate_geofence_payload(&payload)?;

    let zone_id = utils::generate_id();
    let mut transaction = db.begin().await.map_err(tracking_settings_write_error)?;

    let created = sqlx::query(
        r#"INSERT INTO site_geofences (
               id,
               client_site_id,
               zone_type,
               radius_km,
               polygon_points,
               is_active,
               created_by
           )
           SELECT $1, id, $3, $4, $5, $6, $7
           FROM client_sites WHERE id = $2
           FOR KEY SHARE"#,
    )
    .bind(&zone_id)
    .bind(&site_id)
    .bind(zone_type)
    .bind(radius_km)
    .bind(polygon_points)
    .bind(is_active)
    .bind(&claims.sub)
    .execute(&mut *transaction)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create geofence zone: {}", e)))?;

    if created.rows_affected() == 0 {
        return Err(AppError::NotFound("Client site not found".to_string()));
    }
    audit_tracking_settings_write(
        &mut transaction,
        &headers,
        &claims.sub,
        ("site_geofence", &zone_id),
        "POST",
        &format!("/api/tracking/client-sites/{site_id}/geofences"),
        StatusCode::CREATED,
    )
    .await?;
    transaction
        .commit()
        .await
        .map_err(tracking_settings_write_error)?;

    publish_tracking_event("geofence_zone_created");

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "message": "Geofence zone created",
            "zoneId": zone_id,
            "siteId": site_id,
        })),
    ))
}

pub async fn update_geofence_zone(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(zone_id): Path<String>,
    Json(payload): Json<UpsertGeofenceZoneRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let claims = utils::require_min_role(&headers, "supervisor")?;
    let (zone_type, radius_km, polygon_points, is_active) = validate_geofence_payload(&payload)?;
    let mut transaction = db.begin().await.map_err(tracking_settings_write_error)?;

    let updated = sqlx::query(
        r#"UPDATE site_geofences
           SET zone_type = $1,
               radius_km = $2,
               polygon_points = $3,
               is_active = $4,
               updated_at = CURRENT_TIMESTAMP
           WHERE id = $5"#,
    )
    .bind(zone_type)
    .bind(radius_km)
    .bind(polygon_points)
    .bind(is_active)
    .bind(&zone_id)
    .execute(&mut *transaction)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to update geofence zone: {}", e)))?;

    if updated.rows_affected() == 0 {
        return Err(AppError::NotFound("Geofence zone not found".to_string()));
    }

    audit_tracking_settings_write(
        &mut transaction,
        &headers,
        &claims.sub,
        ("site_geofence", &zone_id),
        "PUT",
        &format!("/api/tracking/geofences/{zone_id}"),
        StatusCode::OK,
    )
    .await?;
    transaction
        .commit()
        .await
        .map_err(tracking_settings_write_error)?;

    publish_tracking_event("geofence_zone_updated");

    Ok(Json(json!({
        "message": "Geofence zone updated",
        "zoneId": zone_id,
    })))
}

pub async fn delete_geofence_zone(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(zone_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let claims = utils::require_min_role(&headers, "supervisor")?;
    let mut transaction = db.begin().await.map_err(tracking_settings_write_error)?;

    let deleted = sqlx::query("DELETE FROM site_geofences WHERE id = $1")
        .bind(&zone_id)
        .execute(&mut *transaction)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to delete geofence zone: {}", e)))?;

    if deleted.rows_affected() == 0 {
        return Err(AppError::NotFound("Geofence zone not found".to_string()));
    }

    audit_tracking_settings_write(
        &mut transaction,
        &headers,
        &claims.sub,
        ("site_geofence", &zone_id),
        "DELETE",
        &format!("/api/tracking/geofences/{zone_id}"),
        StatusCode::OK,
    )
    .await?;
    transaction
        .commit()
        .await
        .map_err(tracking_settings_write_error)?;

    publish_tracking_event("geofence_zone_deleted");

    Ok(Json(json!({
        "message": "Geofence zone deleted",
        "zoneId": zone_id,
    })))
}

pub async fn guard_heartbeat(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<TrackPointRequest>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let token = utils::extract_bearer_token(&headers)?;
    let claims = utils::verify_token(&token)?;

    if !claims.legal_consent_accepted {
        return Err(AppError::Forbidden(
            "Legal consent required. Please accept Terms of Agreement to continue.".to_string(),
        ));
    }

    // Grant and revocation take the same lock. Keep it until the point commits.
    let mut transaction = db.begin().await.map_err(tracking_consent_db_error)?;
    if !lock_tracking_consent_state(&mut transaction, &claims.sub)
        .await?
        .granted
    {
        return Ok((
            StatusCode::FORBIDDEN,
            Json(tracking_consent_required_payload(true)),
        ));
    }

    let actor_role = utils::normalize_role(&claims.role);

    // Operational roles are allowed to send self-scoped heartbeats.
    if actor_role != "guard"
        && actor_role != "supervisor"
        && actor_role != "admin"
        && actor_role != "superadmin"
    {
        return Err(AppError::Forbidden(
            "Only operational roles may send location heartbeats.".to_string(),
        ));
    }

    // Keep guard telemetry scoped to guard-only surfaces while allowing
    // elevated roles to send self-scoped user heartbeat samples.
    let entity_type = if actor_role == "guard" {
        "guard"
    } else {
        "user"
    };

    validate_coordinates(payload.latitude, payload.longitude)?;

    let sample_accuracy = payload.accuracy_meters.unwrap_or(f64::INFINITY);
    let required_accuracy = required_accuracy_meters();
    let is_ip_based_approximate = payload.accuracy_meters.is_some() && sample_accuracy > 5000.0;

    if !sample_accuracy.is_finite()
        || sample_accuracy <= 0.0
        || (!is_ip_based_approximate && sample_accuracy > required_accuracy)
    {
        return Ok((
            StatusCode::ACCEPTED,
            Json(json!({
                "message": "Location sample ignored due to low precision",
                "accepted": false,
                "requiredAccuracyMeters": required_accuracy,
                "receivedAccuracyMeters": payload.accuracy_meters,
            })),
        ));
    }

    let tracking_id = utils::generate_id();
    let guard_label = if let Some(label) = payload.label.as_ref() {
        Some(label.as_str())
    } else {
        Some(claims.email.as_str())
    };
    let heartbeat_status = if is_ip_based_approximate {
        Some("approximate")
    } else {
        payload.status.as_deref().or(Some("active"))
    };

    let recorded_at: DateTime<Utc> = sqlx::query_scalar(
        r#"INSERT INTO tracking_points (
            id, entity_type, entity_id, user_id, label, status, latitude, longitude, heading, speed_kph,
            accuracy_meters, created_by, received_via_heartbeat, recorded_at, created_at
           ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, true,
                     statement_timestamp(), statement_timestamp())
           RETURNING recorded_at"#,
    )
    .bind(&tracking_id)
    .bind(entity_type)
    .bind(&claims.sub)
    .bind(&claims.sub)
    .bind(guard_label)
    .bind(heartbeat_status)
    .bind(payload.latitude)
    .bind(payload.longitude)
    .bind(payload.heading)
    .bind(payload.speed_kph)
    .bind(payload.accuracy_meters)
    .bind(&claims.sub)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to record location heartbeat: {}", e)))?;
    transaction
        .commit()
        .await
        .map_err(tracking_consent_db_error)?;

    let precise_heartbeat_id = (sample_accuracy.is_finite()
        && sample_accuracy > 0.0
        && sample_accuracy <= required_accuracy
        && !matches!(
            heartbeat_status
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "approximate" | "network" | "presentation_checkpoint"
        ))
    .then_some(tracking_id.as_str());
    publish_tracking_event("guard_heartbeat");
    // The position is already committed. Attendance and notifications must not hide it
    // from the map or turn a successful location update into a client delivery failure.
    let evaluation = if precise_heartbeat_id.is_some() && is_guard_entity(entity_type) {
        evaluate_recorded_point(
            db.as_ref(),
            entity_type,
            &claims.sub,
            guard_label,
            precise_heartbeat_id,
        )
        .await
    } else {
        GeofenceEvaluationResult::default()
    };

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "message": "Location heartbeat recorded",
            "accepted": true,
            "approximate": is_ip_based_approximate,
            "trackingId": tracking_id,
            "recordedAt": recorded_at,
            "geofenceEvents": evaluation.transitions,
            "automaticCheckIns": evaluation.automatic_check_ins,
        })),
    ))
}

pub async fn create_tracking_point(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<TrackPointRequest>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let token = utils::extract_bearer_token(&headers)?;
    let claims = utils::verify_token(&token)?;
    let actor_role = utils::normalize_role(&claims.role);
    let entity_type = payload.entity_type.trim().to_lowercase();
    let entity_id = payload.entity_id.trim();

    if !matches!(entity_type.as_str(), "guard" | "vehicle" | "user") {
        return Err(AppError::BadRequest(
            "entityType must be 'guard', 'vehicle', or 'user'".to_string(),
        ));
    }

    if entity_id.is_empty() {
        return Err(AppError::BadRequest("entityId is required".to_string()));
    }

    if entity_type == "vehicle" {
        enforce_vehicle_tracking_producer_scope(&actor_role)?;
    }

    let mut consent_transaction = if is_guard_entity(&entity_type) {
        if !claims.legal_consent_accepted {
            return Err(AppError::Forbidden(
                "Legal consent required. Please accept Terms of Agreement to continue.".to_string(),
            ));
        }

        let mut transaction = db.begin().await.map_err(tracking_consent_db_error)?;
        if !lock_tracking_consent_state(&mut transaction, &claims.sub)
            .await?
            .granted
        {
            return Ok((
                StatusCode::FORBIDDEN,
                Json(tracking_consent_required_payload(
                    claims.legal_consent_accepted,
                )),
            ));
        }

        enforce_person_tracking_producer_scope(&actor_role, &claims.sub, &entity_type, entity_id)?;

        let sample_accuracy = payload.accuracy_meters.unwrap_or(f64::INFINITY);
        let required_accuracy = required_accuracy_meters();
        if sample_accuracy > required_accuracy {
            return Ok((
                StatusCode::ACCEPTED,
                Json(json!({
                    "message": "Tracking sample ignored due to low precision",
                    "accepted": false,
                    "requiredAccuracyMeters": required_accuracy,
                    "receivedAccuracyMeters": payload.accuracy_meters,
                })),
            ));
        }
        Some(transaction)
    } else {
        None
    };

    validate_coordinates(payload.latitude, payload.longitude)?;

    let tracking_id = utils::generate_id();
    let tracked_user_id = if is_guard_entity(&entity_type) {
        Some(entity_id)
    } else {
        None
    };

    let insert_point = sqlx::query(
        r#"INSERT INTO tracking_points (
            id, entity_type, entity_id, user_id, label, status, latitude, longitude, heading,
            speed_kph, accuracy_meters, created_by, recorded_at, created_at
           ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
                     statement_timestamp(), statement_timestamp())"#,
    )
    .bind(&tracking_id)
    .bind(&entity_type)
    .bind(entity_id)
    .bind(tracked_user_id)
    .bind(payload.label.as_deref())
    .bind(payload.status.as_deref())
    .bind(payload.latitude)
    .bind(payload.longitude)
    .bind(payload.heading)
    .bind(payload.speed_kph)
    .bind(payload.accuracy_meters)
    .bind(&claims.sub);
    match consent_transaction.as_mut() {
        Some(transaction) => insert_point.execute(&mut **transaction).await,
        None => insert_point.execute(db.as_ref()).await,
    }
    .map_err(|e| AppError::DatabaseError(format!("Failed to create tracking point: {e}")))?;
    if let Some(transaction) = consent_transaction {
        transaction
            .commit()
            .await
            .map_err(tracking_consent_db_error)?;
    }

    publish_tracking_event("tracking_point_created");
    let geofence_evaluation = evaluate_recorded_point(
        db.as_ref(),
        &entity_type,
        entity_id,
        payload.label.as_deref(),
        None,
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "message": "Tracking point recorded",
            "trackingId": tracking_id,
            "geofenceEvents": geofence_evaluation.transitions,
            "automaticCheckIns": geofence_evaluation.automatic_check_ins,
        })),
    ))
}

pub async fn tracking_ws(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Query(query): Query<TrackingWsAuthQuery>,
    ws: WebSocketUpgrade,
) -> AppResult<Response> {
    reject_query_string_ws_token(&query)?;

    let protocol_token = extract_ws_token_from_protocols(&headers);

    let token = protocol_token.ok_or_else(|| {
        tracing::warn!("Rejected tracking websocket upgrade due to missing token");
        AppError::Unauthorized(
            "Missing websocket token in Sec-WebSocket-Protocol header".to_string(),
        )
    })?;

    let claims = match utils::verify_token(token.trim()) {
        Ok(claims) => claims,
        Err(error) => {
            tracing::warn!(error = %error, "Rejected tracking websocket upgrade due to invalid token");
            return Err(error);
        }
    };

    authz::validate_current_account(db.as_ref(), "/api/tracking/ws", &claims).await?;

    let role = utils::normalize_role(&claims.role);
    if !authz::has_tracking_access_role(&role) {
        tracing::warn!(
            user_id = %claims.sub,
            role = %role,
            "Rejected tracking websocket upgrade due to unauthorized role"
        );
        return Err(AppError::Forbidden(
            "Tracking endpoints are limited to authenticated operational roles".to_string(),
        ));
    }

    tracing::debug!(user_id = %claims.sub, role = %claims.role, "Tracking websocket upgrade accepted");

    let ws_upgrade = if has_requested_ws_protocol(&headers, "sentinel-tracking-v1") {
        ws.protocols(["sentinel-tracking-v1"])
    } else {
        ws
    };

    Ok(ws_upgrade.on_upgrade(move |socket| handle_tracking_ws(socket, db, claims)))
}

#[cfg(test)]
mod tests {
    use super::{
        classify_guard_presence_at, derive_schedule_status, derive_tracking_source,
        enforce_person_tracking_producer_scope, enforce_vehicle_tracking_producer_scope,
        reject_query_string_ws_token, TrackingWsAuthQuery,
    };
    use chrono::{Duration, Utc};

    use crate::error::AppError;

    #[sqlx::test(migrations = false)]
    #[ignore = "requires isolated PostgreSQL and a fixture JWT secret"]
    async fn create_tracking_point_keeps_committed_point_when_geofence_query_fails(
        pool: sqlx::PgPool,
    ) -> crate::error::AppResult<()> {
        use super::{create_tracking_point, TrackPointRequest};
        use axum::{extract::State, http, Json};
        use std::sync::Arc;

        // Limit this fixture to the write tables. The subsequent geofence lookup
        // fails because the fixture has no client_sites table.
        sqlx::raw_sql(
            r#"CREATE TABLE users (
                   id text PRIMARY KEY, location_tracking_consent boolean NOT NULL,
                   location_tracking_consent_granted_at timestamptz,
                   location_tracking_consent_revoked_at timestamptz,
                   location_tracking_consent_updated_at timestamptz
               );
               INSERT INTO users (id, location_tracking_consent) VALUES ('fixture-guard', true);
               CREATE TABLE tracking_points (
                   id text PRIMARY KEY, entity_type text NOT NULL, entity_id text NOT NULL,
                   user_id text REFERENCES users(id), label text, status text,
                   latitude double precision NOT NULL, longitude double precision NOT NULL,
                   heading double precision, speed_kph double precision,
                   accuracy_meters double precision, created_by text, recorded_at timestamptz NOT NULL,
                   created_at timestamptz
               );"#,
        )
        .execute(&pool)
        .await
        .map_err(super::tracking_consent_db_error)?;

        let token = crate::utils::generate_access_token(
            "fixture-guard",
            "fixture-guard@example.test",
            "guard",
            true,
        )?;
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().expect("valid header"),
        );
        let (status, Json(body)) = create_tracking_point(
            State(Arc::new(pool.clone())),
            headers,
            Json(TrackPointRequest {
                entity_type: "guard".into(),
                entity_id: "fixture-guard".into(),
                label: None,
                status: Some("active".into()),
                latitude: 7.0,
                longitude: 125.0,
                heading: None,
                speed_kph: None,
                accuracy_meters: Some(8.0),
            }),
        )
        .await?;

        assert_eq!(status, http::StatusCode::CREATED);
        assert_eq!(body["geofenceEvents"], serde_json::json!([]));
        assert_eq!(body["automaticCheckIns"], serde_json::json!([]));
        let stored_id: String =
            sqlx::query_scalar("SELECT id FROM tracking_points WHERE user_id = 'fixture-guard'")
                .fetch_one(&pool)
                .await
                .map_err(super::tracking_consent_db_error)?;
        assert_eq!(body["trackingId"], stored_id);
        Ok(())
    }

    #[test]
    fn classify_guard_presence_distinguishes_active_stale_and_offline() {
        let now = Utc::now();

        let active = classify_guard_presence_at(now, now - Duration::minutes(3), 15, 120);
        let stale = classify_guard_presence_at(now, now - Duration::minutes(30), 15, 120);
        let offline = classify_guard_presence_at(now, now - Duration::minutes(180), 15, 120);

        assert_eq!(active, "active");
        assert_eq!(stale, "stale");
        assert_eq!(offline, "offline");
    }

    #[test]
    fn derive_tracking_source_flags_approximate_and_gps() {
        assert_eq!(
            derive_tracking_source(Some("approximate"), Some(8000.0)),
            "approximate"
        );
        assert_eq!(derive_tracking_source(Some("active"), Some(15.0)), "gps");
        assert_eq!(
            derive_tracking_source(Some("active"), Some(9000.0)),
            "approximate"
        );
        assert_eq!(derive_tracking_source(None, None), "unknown");
    }

    #[test]
    fn derive_schedule_status_defaults_when_unavailable() {
        assert_eq!(derive_schedule_status(None), "unscheduled");
        assert_eq!(derive_schedule_status(Some("  ")), "unscheduled");
        assert_eq!(derive_schedule_status(Some("in_progress")), "in_progress");
    }

    #[test]
    fn websocket_query_token_auth_is_explicitly_rejected() {
        let query = TrackingWsAuthQuery {
            token: Some("query-token".to_string()),
        };

        let result = reject_query_string_ws_token(&query);
        assert!(matches!(result, Err(AppError::Unauthorized(_))));
    }

    #[test]
    fn websocket_query_token_check_allows_missing_token() {
        let query = TrackingWsAuthQuery { token: None };
        assert!(reject_query_string_ws_token(&query).is_ok());
    }

    #[test]
    fn person_tracking_producer_scope_rejects_admin_for_guard_entities() {
        let result = enforce_person_tracking_producer_scope("admin", "admin-1", "guard", "admin-1");
        assert!(matches!(result, Err(AppError::Forbidden(_))));
    }

    #[test]
    fn person_tracking_producer_scope_allows_admin_and_superadmin_self_user_entity() {
        assert!(
            enforce_person_tracking_producer_scope("admin", "admin-1", "user", "admin-1").is_ok()
        );
        assert!(
            enforce_person_tracking_producer_scope("superadmin", "sa-1", "user", "sa-1").is_ok()
        );
    }

    #[test]
    fn person_tracking_producer_scope_enforces_guard_self_guard_entity() {
        assert!(
            enforce_person_tracking_producer_scope("guard", "guard-1", "guard", "guard-1").is_ok()
        );

        let wrong_entity_type =
            enforce_person_tracking_producer_scope("guard", "guard-1", "user", "guard-1");
        assert!(matches!(wrong_entity_type, Err(AppError::Forbidden(_))));

        let wrong_entity_id =
            enforce_person_tracking_producer_scope("guard", "guard-1", "guard", "guard-2");
        assert!(matches!(wrong_entity_id, Err(AppError::Forbidden(_))));
    }

    #[test]
    fn person_tracking_producer_scope_enforces_supervisor_self_user_entity() {
        assert!(enforce_person_tracking_producer_scope(
            "supervisor",
            "supervisor-1",
            "user",
            "supervisor-1"
        )
        .is_ok());

        let wrong_entity_type = enforce_person_tracking_producer_scope(
            "supervisor",
            "supervisor-1",
            "guard",
            "supervisor-1",
        );
        assert!(matches!(wrong_entity_type, Err(AppError::Forbidden(_))));

        let wrong_entity_id = enforce_person_tracking_producer_scope(
            "supervisor",
            "supervisor-1",
            "user",
            "supervisor-2",
        );
        assert!(matches!(wrong_entity_id, Err(AppError::Forbidden(_))));
    }

    #[test]
    fn vehicle_tracking_producer_scope_rejects_guard_role() {
        let result = enforce_vehicle_tracking_producer_scope("guard");
        assert!(matches!(result, Err(AppError::Forbidden(_))));
    }

    #[test]
    fn vehicle_tracking_producer_scope_allows_non_guard_operational_roles() {
        assert!(enforce_vehicle_tracking_producer_scope("supervisor").is_ok());
        assert!(enforce_vehicle_tracking_producer_scope("admin").is_ok());
        assert!(enforce_vehicle_tracking_producer_scope("superadmin").is_ok());
    }
}
