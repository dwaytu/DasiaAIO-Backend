use chrono::{DateTime, Duration, Utc};
use sqlx::{PgPool, Postgres, Transaction};

use crate::{
    error::{AppError, AppResult},
    handlers::tracking::{
        haversine_km, parse_polygon_points, point_in_polygon, required_accuracy_meters,
    },
};

const LOCATION_MAX_AGE_SECONDS: i64 = 90;

pub(crate) async fn migrate(pool: &PgPool) -> AppResult<()> {
    sqlx::raw_sql(
        r#"
        ALTER TABLE tracking_points
            ADD COLUMN IF NOT EXISTS received_via_heartbeat BOOLEAN NOT NULL DEFAULT false;
        CREATE INDEX IF NOT EXISTS idx_tracking_points_attendance_heartbeat
            ON tracking_points (entity_id, recorded_at DESC, id DESC)
            WHERE received_via_heartbeat AND entity_type = 'guard';
        ALTER TABLE attendance
            ADD COLUMN IF NOT EXISTS checkout_intent_id VARCHAR(36),
            ADD COLUMN IF NOT EXISTS checkout_intent_expires_at TIMESTAMPTZ;

        CREATE OR REPLACE VIEW shift_attendance_states AS
        SELECT s.id AS shift_id,
               a.checked_in,
               CASE
                   WHEN s.status IN ('cancelled', 'canceled', 'authorized_early_release', 'emergency_departure')
                       THEN s.status
                   WHEN a.emergency_departure THEN 'emergency_departure'
                   WHEN a.authorized_early_release THEN 'authorized_early_release'
                   WHEN a.checkout_at >= s.end_time THEN 'completed'
                   WHEN a.checkout_at IS NOT NULL OR a.checkout_status_recorded THEN 'early_checkout_review'
                   WHEN s.status NOT IN ('scheduled', 'in_progress', 'active') THEN s.status
                   WHEN a.checked_in THEN 'in_progress'
                   ELSE s.status
               END AS status
        FROM shifts s
        CROSS JOIN LATERAL (
            SELECT COUNT(a.check_in_time) > 0 AS checked_in,
                   MAX(a.check_out_time) AS checkout_at,
                   COALESCE(BOOL_OR(a.status = 'checked_out'), false) AS checkout_status_recorded,
                   COALESCE(BOOL_OR(a.status = 'authorized_early_release'), false) AS authorized_early_release,
                   COALESCE(BOOL_OR(a.status = 'emergency_departure'), false) AS emergency_departure
            FROM attendance a
            WHERE a.shift_id = s.id AND a.guard_id = s.guard_id
        ) a;
        "#,
    )
    .execute(pool)
    .await
    .map_err(database_error)?;
    Ok(())
}

pub(crate) fn database_error(error: sqlx::Error) -> AppError {
    AppError::DatabaseError(format!("Attendance policy: {error}"))
}

pub(crate) async fn server_time(tx: &mut Transaction<'_, Postgres>) -> AppResult<DateTime<Utc>> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await
        .map_err(database_error)
}

pub(crate) async fn resolve_active_site(
    tx: &mut Transaction<'_, Postgres>,
    assigned_site: &str,
) -> AppResult<Option<String>> {
    let matches: Vec<String> = sqlx::query_scalar(
        r#"SELECT id FROM client_sites
           WHERE is_active
             AND LOWER(BTRIM($1)) NOT IN ('', 'n/a', 'na', 'none', 'unassigned', '-', '—')
             AND (id = BTRIM($1) OR LOWER(BTRIM(name)) = LOWER(BTRIM($1)))
           ORDER BY (id = BTRIM($1)) DESC, id LIMIT 2 FOR SHARE"#,
    )
    .bind(assigned_site)
    .fetch_all(&mut **tx)
    .await
    .map_err(database_error)?;
    Ok(match matches.as_slice() {
        [id] => Some(id.clone()),
        [id, ..] if id == assigned_site.trim() => Some(id.clone()),
        _ => None,
    })
}

#[derive(sqlx::FromRow)]
struct SiteZone {
    zone_type: String,
    latitude: f64,
    longitude: f64,
    radius_km: Option<f64>,
    polygon_points: Option<serde_json::Value>,
}

impl SiteZone {
    fn contains(self, latitude: f64, longitude: f64) -> bool {
        match self.zone_type.as_str() {
            "radius" => self.radius_km.is_some_and(|radius| {
                radius.is_finite()
                    && radius > 0.0
                    && haversine_km(latitude, longitude, self.latitude, self.longitude) <= radius
            }),
            "polygon" => parse_polygon_points(self.polygon_points)
                .is_some_and(|vertices| point_in_polygon(latitude, longitude, &vertices)),
            _ => false,
        }
    }
}

#[derive(sqlx::FromRow)]
struct Heartbeat {
    latitude: f64,
    longitude: f64,
    accuracy_meters: Option<f64>,
    status: Option<String>,
    recorded_at: DateTime<Utc>,
}

pub(crate) async fn require_onsite_heartbeat(
    tx: &mut Transaction<'_, Postgres>,
    guard_id: &str,
    assigned_site: &str,
    now: DateTime<Utc>,
) -> AppResult<()> {
    let site_id = resolve_active_site(tx, assigned_site)
        .await?
        .ok_or_else(|| {
            AppError::Conflict(
                "Ask your supervisor to set an active site on this shift before checking in."
                    .into(),
            )
        })?;
    let zones = sqlx::query_as::<_, SiteZone>(
        r#"SELECT z.zone_type, z.radius_km, z.polygon_points, s.latitude, s.longitude
           FROM site_geofences z JOIN client_sites s ON s.id = z.client_site_id
           WHERE z.client_site_id = $1 AND z.is_active
           FOR SHARE OF z"#,
    )
    .bind(site_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(database_error)?;
    if zones.is_empty() {
        return Err(AppError::Conflict(
            "This site has no active geofence. Ask your supervisor to set one up.".into(),
        ));
    }

    let (consent, consent_updated_at): (bool, Option<DateTime<Utc>>) = sqlx::query_as(
        r#"SELECT location_tracking_consent, location_tracking_consent_updated_at
           FROM users WHERE id = $1 AND LOWER(BTRIM(role)) = 'guard'
             AND verified AND COALESCE(status, 'active') = 'active'
             AND COALESCE(approval_status, 'approved') = 'approved'"#,
    )
    .bind(guard_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(database_error)?
    .ok_or_else(|| {
        AppError::Forbidden("An active approved guard account is required for check-in.".into())
    })?;
    if !consent {
        return Err(AppError::Conflict(
            "Enable location tracking and grant precise location access before checking in.".into(),
        ));
    }

    let last = sqlx::query_as::<_, Heartbeat>(
        r#"SELECT latitude, longitude, accuracy_meters, status, recorded_at
           FROM tracking_points
           WHERE received_via_heartbeat AND entity_type = 'guard'
             AND entity_id = $1 AND user_id = $1 AND created_by = $1
           ORDER BY recorded_at DESC, id DESC LIMIT 1"#,
    )
    .bind(guard_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(database_error)?;
    let fresh = last.filter(|heartbeat| {
        now >= heartbeat.recorded_at
            && heartbeat.recorded_at >= now - Duration::seconds(LOCATION_MAX_AGE_SECONDS)
            && consent_updated_at.is_none_or(|updated| heartbeat.recorded_at >= updated)
    });
    let heartbeat = fresh.ok_or_else(|| {
        AppError::Conflict("Check-in needs a current location update. Open the guard app at the post and wait for GPS to sync.".into())
    })?;
    let accuracy_limit = required_accuracy_meters();
    let precise = heartbeat.accuracy_meters.is_some_and(|accuracy| {
        accuracy.is_finite() && accuracy > 0.0 && accuracy <= accuracy_limit
    }) && !matches!(
        heartbeat
            .status
            .as_deref()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "approximate" | "network" | "presentation_checkpoint"
    ) && (-90.0..=90.0).contains(&heartbeat.latitude)
        && (-180.0..=180.0).contains(&heartbeat.longitude);
    if !precise {
        return Err(AppError::Conflict("Check-in needs precise GPS. Enable precise location, get a clearer signal at the assigned post, and retry.".into()));
    }
    if !zones
        .into_iter()
        .any(|zone| zone.contains(heartbeat.latitude, heartbeat.longitude))
    {
        return Err(AppError::Conflict(
            "Check-in is only available inside the geofence for your assigned site.".into(),
        ));
    }
    Ok(())
}

pub(crate) fn require_checkout_due(now: DateTime<Utc>, shift_end: DateTime<Utc>) -> AppResult<()> {
    if now < shift_end {
        let local_end = shift_end + Duration::hours(8);
        return Err(AppError::Conflict(format!(
            "Regular checkout opens at {} Philippine time. Use Request reliever if you need to leave early.",
            local_end.format("%b %-d, %Y at %-I:%M %p")
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkout_uses_the_full_end_instant_across_midnight() {
        let end = "2026-11-28T05:00:00+08:00"
            .parse::<DateTime<Utc>>()
            .unwrap();
        let during_shift = "2026-11-27T23:45:00+08:00"
            .parse::<DateTime<Utc>>()
            .unwrap();
        assert!(matches!(
            require_checkout_due(during_shift, end),
            Err(AppError::Conflict(message))
                if message.contains("Nov 28, 2026 at 5:00 AM Philippine time")
        ));
        assert!(require_checkout_due(end, end).is_ok());
    }
}
