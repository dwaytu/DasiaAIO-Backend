use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::json;
use sqlx::{FromRow, PgPool};

use crate::error::{AppError, AppResult};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VehicleMaintenanceRiskResult {
    pub vehicle_id: String,
    pub license_plate: String,
    pub risk_score: f64,
    pub risk_level: String,
    pub mileage_since_service: f64,
    pub days_since_service: i64,
    pub maintenance_history_count: i64,
    pub recommended_action: String,
    pub formula: String,
    pub calculated_at: DateTime<Utc>,
}

#[derive(Debug, FromRow)]
struct VehicleMetricsRow {
    id: String,
    license_plate: String,
    mileage: Option<i32>,
    created_at: DateTime<Utc>,
    last_maintenance_date: Option<DateTime<Utc>>,
    maintenance_history_count: i64,
    distance_since_service_km: f64,
}

fn derive_risk_level(score: f64) -> &'static str {
    if score < 0.34 {
        "LOW"
    } else if score < 0.67 {
        "MEDIUM"
    } else {
        "HIGH"
    }
}

fn derive_recommended_action(level: &str) -> &'static str {
    match level {
        "HIGH" => "Schedule immediate vehicle inspection and maintenance within 24 hours.",
        "MEDIUM" => "Schedule preventive maintenance within 14 days and monitor daily mileage.",
        _ => "Continue routine monitoring and keep next scheduled maintenance date.",
    }
}

async fn load_fleet_metrics(pool: &PgPool) -> AppResult<Vec<VehicleMetricsRow>> {
    sqlx::query_as::<_, VehicleMetricsRow>(
        r#"
        WITH completed_maintenance AS (
            SELECT car_id, COUNT(*) AS record_count
            FROM car_maintenance
            WHERE status = 'completed'
            GROUP BY car_id
        ), trip_distances AS (
            SELECT t.car_id, SUM(t.distance_km)::FLOAT8 AS distance_km
            FROM trips t
            JOIN armored_cars car ON car.id = t.car_id
            WHERE t.end_time >= COALESCE(car.last_maintenance_date, car.created_at)
            GROUP BY t.car_id
        )
        SELECT
            ac.id,
            ac.license_plate,
            ac.mileage,
            ac.created_at,
            ac.last_maintenance_date,
            COALESCE(cm.record_count, 0) AS maintenance_history_count,
            COALESCE(td.distance_km, 0) AS distance_since_service_km
        FROM armored_cars ac
        LEFT JOIN completed_maintenance cm ON cm.car_id = ac.id
        LEFT JOIN trip_distances td ON td.car_id = ac.id
        ORDER BY ac.created_at DESC
        "#,
    )
    .fetch_all(pool)
    .await
    .map_err(|error| AppError::DatabaseError(format!("Failed to load fleet metrics: {error}")))
}

async fn persist_vehicle_prediction(
    pool: &PgPool,
    prediction: &VehicleMaintenanceRiskResult,
) -> AppResult<()> {
    let lower_level = prediction.risk_level.to_lowercase();

    sqlx::query(
        r#"
        INSERT INTO predictive_vehicle_maintenance (
            id,
            car_id,
            risk_score,
            risk_level,
            days_to_service,
            predicted_failure_window_days,
            recommended_action,
            rationale,
            signal_snapshot,
            maintenance_type_suggestion,
            generated_at,
            valid_until,
            feature_version,
            created_at,
            updated_at
        ) VALUES (
            $1,
            $2,
            $3,
            $4,
            NULL,
            $5,
            $6,
            $7,
            $8,
            'preventive',
            NOW(),
            NOW() + INTERVAL '30 days',
            'vehicle-maintenance-heuristic-v1',
            NOW(),
            NOW()
        )
        "#,
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&prediction.vehicle_id)
    .bind(prediction.risk_score)
    .bind(lower_level)
    .bind(if prediction.risk_level == "HIGH" {
        7_i32
    } else if prediction.risk_level == "MEDIUM" {
        14_i32
    } else {
        30_i32
    })
    .bind(&prediction.recommended_action)
    .bind(prediction.formula.clone())
    .bind(json!({
        "licensePlate": prediction.license_plate,
        "mileageSinceService": prediction.mileage_since_service,
        "daysSinceService": prediction.days_since_service,
        "maintenanceHistoryCount": prediction.maintenance_history_count,
        "calculatedAt": prediction.calculated_at,
    }))
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to persist vehicle maintenance prediction: {}",
            e
        ))
    })?;

    Ok(())
}

fn calculate_vehicle_risk(
    metrics: VehicleMetricsRow,
    calculated_at: DateTime<Utc>,
) -> VehicleMaintenanceRiskResult {
    let reference_date = metrics.last_maintenance_date.unwrap_or(metrics.created_at);
    let days_since_service = (calculated_at - reference_date).num_days().max(0);

    let mileage_from_trips = metrics.distance_since_service_km.max(0.0);
    let fallback_mileage = f64::from(metrics.mileage.unwrap_or(0).max(0));
    let mileage_since_service = if mileage_from_trips > 0.0 {
        mileage_from_trips
    } else {
        fallback_mileage
    };

    let mileage_component = (mileage_since_service / 10_000.0).clamp(0.0, 1.0);
    let days_component = ((days_since_service as f64) / 180.0).clamp(0.0, 1.0);

    let risk_score = ((mileage_component * 0.5) + (days_component * 0.5)).clamp(0.0, 1.0);
    let risk_level = derive_risk_level(risk_score).to_string();
    let recommended_action = derive_recommended_action(&risk_level).to_string();

    VehicleMaintenanceRiskResult {
        vehicle_id: metrics.id,
        license_plate: metrics.license_plate,
        risk_score: (risk_score * 1000.0).round() / 1000.0,
        risk_level,
        mileage_since_service: (mileage_since_service * 100.0).round() / 100.0,
        days_since_service,
        maintenance_history_count: metrics.maintenance_history_count,
        recommended_action,
        formula: "MaintenanceRisk = (mileage_since_service * 0.5) + (days_since_service * 0.5) [normalized by 10,000 mileage and 180 days]".to_string(),
        calculated_at,
    }
}

pub async fn predict_fleet_vehicle_risk(
    pool: &PgPool,
) -> AppResult<Vec<VehicleMaintenanceRiskResult>> {
    let metrics = load_fleet_metrics(pool).await?;
    let mut predictions = Vec::with_capacity(metrics.len());
    for row in metrics {
        let prediction = calculate_vehicle_risk(row, Utc::now());
        persist_vehicle_prediction(pool, &prediction).await?;
        predictions.push(prediction);
    }

    predictions.sort_by(|a, b| {
        b.risk_score
            .partial_cmp(&a.risk_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.license_plate.cmp(&b.license_plate))
    });

    Ok(predictions)
}

#[cfg(test)]
mod tests {
    use super::{calculate_vehicle_risk, predict_fleet_vehicle_risk, VehicleMetricsRow};
    use chrono::{Duration, TimeZone, Utc};
    use sqlx::PgPool;

    #[test]
    fn vehicle_risk_keeps_fallback_mileage_and_fixed_clock_formula() {
        let now = Utc.with_ymd_and_hms(2030, 4, 1, 0, 0, 0).unwrap();
        let prediction = calculate_vehicle_risk(
            VehicleMetricsRow {
                id: "fixture-car".to_string(),
                license_plate: "FIXTURE".to_string(),
                mileage: Some(2_000),
                created_at: now - Duration::days(90),
                last_maintenance_date: None,
                maintenance_history_count: 0,
                distance_since_service_km: 0.0,
            },
            now,
        );
        assert_eq!(prediction.calculated_at, now);
        assert_eq!(prediction.days_since_service, 90);
        assert!((prediction.mileage_since_service - 2_000.0).abs() < f64::EPSILON);
        assert!((prediction.risk_score - 0.35).abs() < f64::EPSILON);
        assert_eq!(prediction.risk_level, "MEDIUM");
        assert_eq!(
            prediction.recommended_action,
            "Schedule preventive maintenance within 14 days and monitor daily mileage."
        );
    }

    #[sqlx::test(migrations = false)]
    #[ignore = "requires an isolated PostgreSQL instance"]
    async fn vehicle_risk_fleet_batch_preserves_aggregates_and_history(pool: PgPool) {
        crate::db::run_migrations(&pool).await.unwrap();
        assert!(predict_fleet_vehicle_risk(&pool).await.unwrap().is_empty());

        sqlx::raw_sql(
            r#"INSERT INTO users (id, email, username, password, role, full_name, phone_number)
               VALUES ('fixture-driver', 'driver@example.test', 'driver', 'fixture',
                       'guard', 'Fixture Driver', '0000000000');
               INSERT INTO armored_cars
                   (id, license_plate, vin, model, manufacturer, capacity_kg, mileage, last_maintenance_date)
               VALUES ('with-trips', 'FIXTURE-A', 'VIN-A', 'Test', 'Fixture', 100, 9000,
                       CURRENT_TIMESTAMP - INTERVAL '90 days 12 hours'),
                      ('fallback', 'FIXTURE-B', 'VIN-B', 'Test', 'Fixture', 100, 1000, NULL);
               INSERT INTO car_maintenance (id, car_id, maintenance_type, description, status)
               VALUES ('service-record', 'with-trips', 'fixture', 'Fixture', 'completed'),
                      ('planned-record', 'with-trips', 'fixture', 'Fixture', 'scheduled');
               INSERT INTO trips (id, car_id, driver_id, start_time, end_time, distance_km)
               SELECT input.id, car.id, 'fixture-driver', car.last_maintenance_date - INTERVAL '1 day',
                      car.last_maintenance_date + input.elapsed, input.distance
                 FROM armored_cars car
                 CROSS JOIN (VALUES ('recent', INTERVAL '1 day', 1999.51),
                                    ('boundary', INTERVAL '0 days', 0.49),
                                    ('earlier', INTERVAL '-1 day', 50.00),
                                    ('open', NULL, 100.00)) AS input(id, elapsed, distance)
                WHERE car.id = 'with-trips';"#,
        )
        .execute(&pool)
        .await
        .unwrap();

        let predictions = predict_fleet_vehicle_risk(&pool).await.unwrap();
        assert_eq!(predictions.len(), 2);
        let (with_trips, fallback) = (&predictions[0], &predictions[1]);
        assert_eq!(with_trips.vehicle_id, "with-trips");
        assert_eq!(with_trips.maintenance_history_count, 1);
        assert_eq!(with_trips.days_since_service, 90);
        assert!((with_trips.mileage_since_service - 2_000.0).abs() < f64::EPSILON);
        assert!((with_trips.risk_score - 0.35).abs() < f64::EPSILON);
        assert_eq!(fallback.vehicle_id, "fallback");
        assert_eq!(fallback.maintenance_history_count, 0);
        assert!((fallback.mileage_since_service - 1_000.0).abs() < f64::EPSILON);

        predict_fleet_vehicle_risk(&pool).await.unwrap();
        let history: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT car_id, risk_level, COUNT(*) FROM predictive_vehicle_maintenance
             GROUP BY car_id, risk_level ORDER BY car_id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            history,
            [
                ("fallback".to_string(), "low".to_string(), 2),
                ("with-trips".to_string(), "medium".to_string(), 2),
            ]
        );
    }
}
