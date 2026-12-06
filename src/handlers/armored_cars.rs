use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;

use crate::{
    error::{AppError, AppResult},
    models::{
        ArmoredCar, AssignDriverRequest, CarAllocation, CarMaintenance, CreateArmoredCarRequest,
        CreateMaintenanceRequest, CreateTripRequest, EndTripRequest, IssueCarRequest,
        ReturnCarRequest, Trip, UpdateArmoredCarRequest,
    },
    utils,
};

fn validate_armored_car_status(status: &str) -> AppResult<&'static str> {
    let normalized = status.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "available" => Ok("available"),
        "allocated" => Ok("allocated"),
        "maintenance" => Ok("maintenance"),
        "in_transit" => Ok("in_transit"),
        "inactive" => Ok("inactive"),
        _ => Err(AppError::ValidationError(
            "Invalid armored car status. Allowed values: available, allocated, maintenance, in_transit, inactive".to_string(),
        )),
    }
}

// ========== Armored Car Management ==========

pub async fn add_armored_car(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<CreateArmoredCarRequest>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    let ac_number = payload.license_plate.trim();
    if ac_number.is_empty() {
        return Err(AppError::BadRequest("A/C number is required".to_string()));
    }

    let plate_number = payload
        .plate_number
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::BadRequest("Plate number is required".to_string()))?;

    let id = utils::generate_id();
    // The legacy table still requires these columns, but they are no longer
    // part of the vehicle workflow. Keep supplied values for old API clients
    // and use private placeholders for the A/C-only form.
    let vin = payload
        .vin
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("AC-{}", id));
    let model = payload
        .model
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("Not provided");
    let manufacturer = payload
        .manufacturer
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("Not provided");

    sqlx::query(
        "INSERT INTO armored_cars (id, license_plate, plate_number, vin, model, manufacturer, capacity_kg, passenger_capacity, registration_expiry, insurance_expiry, status) VALUES ($1, $2, $3, $4, $5, $6, 0, 4, $7, $8, $9)"
    )
    .bind(&id)
    .bind(ac_number)
    .bind(plate_number)
    .bind(vin)
    .bind(model)
    .bind(manufacturer)
    .bind(&payload.registration_expiry)
    .bind(&payload.insurance_expiry)
    .bind("available")
    .execute(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create armored car: {}", e)))?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "message": "Armored car added successfully",
            "carId": id
        })),
    ))
}

pub async fn get_all_armored_cars(
    State(db): State<Arc<PgPool>>,
) -> AppResult<Json<Vec<ArmoredCar>>> {
    let cars = sqlx::query_as::<_, ArmoredCar>(
        "SELECT id, license_plate, plate_number, vin, model, manufacturer, capacity_kg, passenger_capacity, status, registration_expiry, insurance_expiry, last_maintenance_date, mileage, created_at, updated_at FROM armored_cars"
    )
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?;

    Ok(Json(cars))
}

pub async fn get_armored_car_by_id(
    State(db): State<Arc<PgPool>>,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let car = sqlx::query_as::<_, ArmoredCar>(
        "SELECT id, license_plate, plate_number, vin, model, manufacturer, capacity_kg, passenger_capacity, status, registration_expiry, insurance_expiry, last_maintenance_date, mileage, created_at, updated_at FROM armored_cars WHERE id = $1"
    )
    .bind(&id)
    .fetch_optional(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?
    .ok_or_else(|| AppError::NotFound("Armored car not found".to_string()))?;

    let allocations = sqlx::query_as::<_, CarAllocation>(
        "SELECT id, car_id, client_id, allocation_date, return_date, expected_return_date, status, notes, created_at, updated_at FROM car_allocations WHERE car_id = $1 ORDER BY allocation_date DESC"
    )
    .bind(&id)
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?;

    Ok(Json(json!({
        "car": car,
        "allocations": allocations
    })))
}

pub async fn update_armored_car(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<UpdateArmoredCarRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    let car = sqlx::query_as::<_, ArmoredCar>(
        "SELECT id, license_plate, plate_number, vin, model, manufacturer, capacity_kg, passenger_capacity, status, registration_expiry, insurance_expiry, last_maintenance_date, mileage, created_at, updated_at FROM armored_cars WHERE id = $1"
    )
    .bind(&id)
    .fetch_optional(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?
    .ok_or_else(|| AppError::NotFound("Armored car not found".to_string()))?;

    if let Some(license_plate) = payload.license_plate {
        let license_plate = license_plate.trim();
        if license_plate.is_empty() {
            return Err(AppError::BadRequest("A/C number is required".to_string()));
        }
        sqlx::query(
            "UPDATE armored_cars SET license_plate = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2",
        )
        .bind(license_plate)
        .bind(&id)
        .execute(db.as_ref())
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to update armored car: {}", e)))?;
    }

    if let Some(plate_number) = payload.plate_number {
        let plate_number = plate_number.trim();
        if plate_number.is_empty() {
            return Err(AppError::BadRequest("Plate number is required".to_string()));
        }
        sqlx::query(
            "UPDATE armored_cars SET plate_number = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2",
        )
        .bind(plate_number)
        .bind(&id)
        .execute(db.as_ref())
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to update armored car: {}", e)))?;
    }

    let status = validate_armored_car_status(payload.status.as_deref().unwrap_or(&car.status))?;
    let mileage = payload.mileage.unwrap_or(car.mileage);
    let registration_expiry = payload.registration_expiry.or(car.registration_expiry);
    let insurance_expiry = payload.insurance_expiry.or(car.insurance_expiry);

    sqlx::query(
        "UPDATE armored_cars SET status = $1, mileage = $2, registration_expiry = $3, insurance_expiry = $4, updated_at = CURRENT_TIMESTAMP WHERE id = $5"
    )
    .bind(status)
    .bind(mileage)
    .bind(&registration_expiry)
    .bind(&insurance_expiry)
    .bind(&id)
    .execute(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to update armored car: {}", e)))?;

    Ok(Json(
        json!({ "message": "Armored car updated successfully" }),
    ))
}

pub async fn delete_armored_car(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    let exists = sqlx::query_scalar::<_, String>("SELECT id FROM armored_cars WHERE id = $1")
        .bind(&id)
        .fetch_optional(db.as_ref())
        .await
        .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?;
    if exists.is_none() {
        return Err(AppError::NotFound("Armored car not found".to_string()));
    }

    sqlx::query("DELETE FROM armored_cars WHERE id = $1")
        .bind(&id)
        .execute(db.as_ref())
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to delete armored car: {}", e)))?;

    Ok(Json(
        json!({ "message": "Armored car deleted successfully" }),
    ))
}

// ========== Car Allocation Management ==========

pub async fn issue_car(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<IssueCarRequest>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    let id = utils::generate_id();
    let mut tx = db.begin().await.map_err(fleet_write_error)?;
    sqlx::query_scalar::<_, String>("SELECT id FROM armored_cars WHERE id = $1 FOR NO KEY UPDATE")
        .bind(&payload.car_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(fleet_write_error)?
        .ok_or_else(|| AppError::NotFound("Vehicle not found".into()))?;

    sqlx::query(
        "INSERT INTO car_allocations (id, car_id, client_id, expected_return_date, notes, status) VALUES ($1, $2, $3, $4, $5, $6)"
    )
    .bind(&id)
    .bind(&payload.car_id)
    .bind(&payload.client_id)
    .bind(&payload.expected_return_date)
    .bind(&payload.notes)
    .bind("active")
    .execute(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to issue car: {}", e)))?;

    // Update car status to allocated
    sqlx::query(
        "UPDATE armored_cars SET status = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2",
    )
    .bind("allocated")
    .bind(&payload.car_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to update car status: {}", e)))?;

    tx.commit().await.map_err(fleet_write_error)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "message": "Car allocated successfully",
            "allocationId": id
        })),
    ))
}

fn fleet_write_error(error: sqlx::Error) -> AppError {
    AppError::DatabaseError(format!("Failed to save fleet update: {error}"))
}

pub async fn return_car(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<ReturnCarRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;
    record_car_return(db.as_ref(), &payload.allocation_id).await?;
    Ok(Json(json!({ "message": "Car returned successfully" })))
}

async fn record_car_return(pool: &PgPool, allocation_id: &str) -> AppResult<()> {
    let mut tx = pool.begin().await.map_err(return_car_error)?;
    let car_id: String = sqlx::query_scalar(
        "SELECT c.id FROM armored_cars c JOIN car_allocations a ON a.car_id = c.id
         WHERE a.id = $1 FOR NO KEY UPDATE OF c",
    )
    .bind(allocation_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(return_car_error)?
    .ok_or_else(|| AppError::NotFound("Allocation not found".to_string()))?;

    let result = sqlx::query(
        "UPDATE car_allocations SET return_date = CURRENT_TIMESTAMP, status = 'returned',
             updated_at = CURRENT_TIMESTAMP WHERE id = $1 AND status = 'active'",
    )
    .bind(allocation_id)
    .execute(&mut *tx)
    .await
    .map_err(return_car_error)?;
    if result.rows_affected() != 1 {
        return Err(AppError::Conflict(
            "This allocation is no longer active".to_string(),
        ));
    }

    sqlx::query(
        "UPDATE armored_cars SET status = 'available', updated_at = CURRENT_TIMESTAMP
         WHERE id = $1 AND status = 'allocated'
         AND NOT EXISTS (SELECT 1 FROM car_allocations WHERE car_id = $1 AND status = 'active')",
    )
    .bind(&car_id)
    .execute(&mut *tx)
    .await
    .map_err(return_car_error)?;
    tx.commit().await.map_err(return_car_error)?;

    Ok(())
}

fn return_car_error(error: sqlx::Error) -> AppError {
    AppError::DatabaseError(format!("Failed to return vehicle: {error}"))
}

#[cfg(test)]
mod return_tests {
    use super::*;

    #[sqlx::test(migrations = false)]
    #[ignore = "requires an isolated PostgreSQL instance"]
    async fn returns_only_active_allocations_and_preserves_fleet_status(pool: PgPool) {
        crate::db::run_migrations(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO armored_cars (id, license_plate, vin, model, manufacturer, capacity_kg, status) VALUES
             ('car-1', 'QA-1', 'fixture-vin-1', 'Fixture', 'Fixture', 1000, 'allocated'),
             ('car-2', 'QA-2', 'fixture-vin-2', 'Fixture', 'Fixture', 1000, 'maintenance')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO car_allocations (id, car_id, client_id, status) VALUES
             ('first', 'car-1', 'Site A', 'active'),
             ('second', 'car-1', 'Site B', 'active'),
             ('third', 'car-2', 'Site A', 'active')",
        )
        .execute(&pool)
        .await
        .unwrap();
        record_car_return(&pool, "first").await.unwrap();
        assert!(matches!(
            record_car_return(&pool, "first").await,
            Err(AppError::Conflict(_))
        ));
        let statuses = || {
            sqlx::query_scalar::<_, String>("SELECT status FROM armored_cars ORDER BY id")
                .fetch_all(&pool)
        };
        assert_eq!(statuses().await.unwrap(), ["allocated", "maintenance"]);

        let (a, b) = tokio::join!(
            record_car_return(&pool, "second"),
            record_car_return(&pool, "second")
        );
        assert!(matches!(
            (a, b),
            (Ok(()), Err(AppError::Conflict(_))) | (Err(AppError::Conflict(_)), Ok(()))
        ));
        record_car_return(&pool, "third").await.unwrap();
        assert_eq!(statuses().await.unwrap(), ["available", "maintenance"]);
        let returned: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM car_allocations WHERE status = 'returned' AND return_date IS NOT NULL",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(returned, 3);
    }
}

pub async fn get_car_allocations(
    State(db): State<Arc<PgPool>>,
    Path(car_id): Path<String>,
) -> AppResult<Json<Vec<CarAllocation>>> {
    let allocations = sqlx::query_as::<_, CarAllocation>(
        "SELECT id, car_id, client_id, allocation_date, return_date, expected_return_date, status, notes, created_at, updated_at FROM car_allocations WHERE car_id = $1 ORDER BY allocation_date DESC"
    )
    .bind(&car_id)
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?;

    Ok(Json(allocations))
}

pub async fn get_active_car_allocations(
    State(db): State<Arc<PgPool>>,
) -> AppResult<Json<Vec<CarAllocation>>> {
    let allocations = sqlx::query_as::<_, CarAllocation>(
        "SELECT id, car_id, client_id, allocation_date, return_date, expected_return_date, status, notes, created_at, updated_at FROM car_allocations WHERE status = 'active' ORDER BY allocation_date DESC"
    )
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?;

    Ok(Json(allocations))
}

// ========== Car Maintenance Management ==========

pub async fn schedule_maintenance(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<CreateMaintenanceRequest>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    let id = utils::generate_id();

    // Parse cost string to f64 for the NUMERIC column; null if absent or unparseable.
    let cost_f64: Option<f64> = payload.cost.as_deref().and_then(|s| s.parse::<f64>().ok());

    sqlx::query(
        "INSERT INTO car_maintenance (id, car_id, maintenance_type, description, scheduled_date, cost, status) VALUES ($1, $2, $3, $4, $5, $6, $7)"
    )
    .bind(&id)
    .bind(&payload.car_id)
    .bind(&payload.maintenance_type)
    .bind(&payload.description)
    .bind(&payload.scheduled_date)
    .bind(cost_f64)
    .bind("scheduled")
    .execute(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to schedule maintenance: {}", e)))?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "message": "Maintenance scheduled successfully",
            "maintenanceId": id
        })),
    ))
}

pub async fn complete_maintenance(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(maintenance_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    let mut tx = db.begin().await.map_err(fleet_write_error)?;
    let car_id = sqlx::query_scalar::<_, String>(
        "SELECT c.id FROM armored_cars c JOIN car_maintenance m ON m.car_id = c.id
         WHERE m.id = $1 FOR NO KEY UPDATE OF c",
    )
    .bind(&maintenance_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?
    .ok_or_else(|| AppError::NotFound("Maintenance record not found".to_string()))?;

    let result = sqlx::query(
        "UPDATE car_maintenance SET completion_date = CURRENT_TIMESTAMP, status = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2"
    )
    .bind("completed")
    .bind(&maintenance_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to complete maintenance: {}", e)))?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("Maintenance record not found".into()));
    }

    // Update car last maintenance date
    sqlx::query("UPDATE armored_cars SET last_maintenance_date = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = $1")
        .bind(&car_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to update car maintenance date: {}", e)))?;

    tx.commit().await.map_err(fleet_write_error)?;
    Ok(Json(
        json!({ "message": "Maintenance completed successfully" }),
    ))
}

pub async fn get_car_maintenance_records(
    State(db): State<Arc<PgPool>>,
    Path(car_id): Path<String>,
) -> AppResult<Json<Vec<CarMaintenance>>> {
    let records = sqlx::query_as::<_, CarMaintenance>(
        "SELECT id, car_id, maintenance_type, description, cost::FLOAT8 as cost, scheduled_date, completion_date, status, notes, created_at, updated_at FROM car_maintenance WHERE car_id = $1 ORDER BY scheduled_date DESC"
    )
    .bind(&car_id)
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?;

    Ok(Json(records))
}

// ========== Driver Assignment Management ==========

#[derive(Debug, serde::Serialize, sqlx::FromRow)]
pub struct DriverAssignmentDetails {
    pub id: String,
    pub car_id: String,
    pub vehicle_number: String,
    pub guard_id: String,
    pub guard_name: Option<String>,
    pub guard_number: Option<i32>,
    pub assignment_date: chrono::DateTime<chrono::Utc>,
    pub end_date: Option<chrono::DateTime<chrono::Utc>>,
    pub status: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

pub async fn assign_driver(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<AssignDriverRequest>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    if payload.car_id.trim().is_empty() || payload.guard_id.trim().is_empty() {
        return Err(AppError::BadRequest(
            "Vehicle and guard are required".to_string(),
        ));
    }

    let vehicle_exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM armored_cars WHERE id = $1 AND status NOT IN ('maintenance', 'inactive'))",
    )
    .bind(&payload.car_id)
    .fetch_one(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to verify vehicle: {}", e)))?;

    if !vehicle_exists {
        return Err(AppError::BadRequest(
            "Vehicle not found or unavailable for assignment".to_string(),
        ));
    }

    let guard_exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND LOWER(role) = 'guard' AND verified = true AND COALESCE(approval_status, 'approved') = 'approved')",
    )
    .bind(&payload.guard_id)
    .fetch_one(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to verify guard: {}", e)))?;

    if !guard_exists {
        return Err(AppError::BadRequest(
            "Guard not found or not approved".to_string(),
        ));
    }

    let id = utils::generate_id();

    // A driver can operate one vehicle at a time, and each vehicle has one
    // current driver. Close either previous assignment before creating the new one.
    sqlx::query(
        "UPDATE driver_assignments SET end_date = CURRENT_TIMESTAMP, status = 'inactive', updated_at = CURRENT_TIMESTAMP WHERE status = 'active' AND (car_id = $1 OR guard_id = $2)",
    )
    .bind(&payload.car_id)
    .bind(&payload.guard_id)
    .execute(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to close previous driver assignment: {}", e)))?;

    sqlx::query(
        "INSERT INTO driver_assignments (id, car_id, guard_id, status) VALUES ($1, $2, $3, $4)",
    )
    .bind(&id)
    .bind(&payload.car_id)
    .bind(&payload.guard_id)
    .bind("active")
    .execute(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to assign driver: {}", e)))?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "message": "Driver assigned successfully",
            "assignmentId": id
        })),
    ))
}

pub async fn unassign_driver(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Path(assignment_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    sqlx::query(
        "UPDATE driver_assignments SET end_date = CURRENT_TIMESTAMP, status = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2"
    )
    .bind("inactive")
    .bind(&assignment_id)
    .execute(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to unassign driver: {}", e)))?;

    Ok(Json(json!({ "message": "Driver unassigned successfully" })))
}

pub async fn get_car_drivers(
    State(db): State<Arc<PgPool>>,
    Path(car_id): Path<String>,
) -> AppResult<Json<Vec<DriverAssignmentDetails>>> {
    let drivers = sqlx::query_as::<_, DriverAssignmentDetails>(
        "SELECT da.id, da.car_id, ac.license_plate AS vehicle_number, da.guard_id, u.full_name AS guard_name, u.guard_number, da.assignment_date, da.end_date, da.status, da.created_at, da.updated_at FROM driver_assignments da JOIN armored_cars ac ON ac.id = da.car_id JOIN users u ON u.id = da.guard_id WHERE da.car_id = $1 ORDER BY da.assignment_date DESC"
    )
    .bind(&car_id)
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?;

    Ok(Json(drivers))
}

pub async fn get_all_driver_assignments(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
) -> AppResult<Json<Vec<DriverAssignmentDetails>>> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    let assignments = sqlx::query_as::<_, DriverAssignmentDetails>(
        "SELECT da.id, da.car_id, ac.license_plate AS vehicle_number, da.guard_id, u.full_name AS guard_name, u.guard_number, da.assignment_date, da.end_date, da.status, da.created_at, da.updated_at FROM driver_assignments da JOIN armored_cars ac ON ac.id = da.car_id JOIN users u ON u.id = da.guard_id WHERE da.status = 'active' AND da.end_date IS NULL ORDER BY ac.license_plate ASC",
    )
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to fetch driver assignments: {}", e)))?;

    Ok(Json(assignments))
}

// ========== Trip Management ==========

pub async fn create_trip(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<CreateTripRequest>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    let id = utils::generate_id();

    let inserted = sqlx::query(
        r#"WITH eligible AS (
            SELECT c.id AS car_id, u.id AS driver_id
            FROM armored_cars c CROSS JOIN users u
            WHERE c.id = $2 AND c.status NOT IN ('maintenance', 'inactive')
              AND u.id = $3 AND u.verified = TRUE
              AND COALESCE(u.approval_status, 'approved') = 'approved'
              AND LOWER(BTRIM(COALESCE(u.status, 'active'))) = 'active'
              AND ($4::TEXT IS NULL OR EXISTS (
                  SELECT 1 FROM car_allocations a
                  WHERE a.id = $4 AND a.car_id = c.id AND a.status = 'active'
                  FOR SHARE
              ))
            FOR SHARE OF c, u
        )
        INSERT INTO trips (id, car_id, driver_id, allocation_id, start_location, start_time, mission_details, status)
        SELECT $1, car_id, driver_id, $4, $5, CURRENT_TIMESTAMP, $6, 'in_transit' FROM eligible"#,
    )
    .bind(&id)
    .bind(&payload.car_id)
    .bind(&payload.driver_id)
    .bind(&payload.allocation_id)
    .bind(&payload.start_location)
    .bind(&payload.mission_details)
    .execute(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create trip: {}", e)))?;

    if inserted.rows_affected() == 0 {
        return Err(AppError::BadRequest(
            "An available vehicle, an active approved driver, and a matching active allocation when supplied are required".to_string(),
        ));
    }

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "message": "Trip created successfully",
            "tripId": id
        })),
    ))
}

pub async fn end_trip(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<EndTripRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    let distance_km = payload
        .distance_km
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .parse::<f64>()
                .ok()
                .filter(|distance| (0.0..=99_999_999.99).contains(distance))
                .ok_or_else(|| AppError::BadRequest("Invalid trip distance".to_string()))
        })
        .transpose()?;

    let mut tx = db.begin().await.map_err(end_trip_error)?;
    let status: String = sqlx::query_scalar("SELECT status FROM trips WHERE id = $1 FOR UPDATE")
        .bind(&payload.trip_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(end_trip_error)?
        .ok_or_else(|| AppError::NotFound("Trip not found".to_string()))?;
    if !matches!(status.as_str(), "in_transit" | "in_progress" | "active") {
        return Err(AppError::Conflict(
            "Only an active trip can be completed".to_string(),
        ));
    }

    sqlx::query(
        "UPDATE trips SET end_location = $1, distance_km = $2, end_time = CURRENT_TIMESTAMP,
         status = 'completed', updated_at = CURRENT_TIMESTAMP WHERE id = $3",
    )
    .bind(&payload.end_location)
    .bind(distance_km)
    .bind(&payload.trip_id)
    .execute(&mut *tx)
    .await
    .map_err(end_trip_error)?;
    tx.commit().await.map_err(end_trip_error)?;

    Ok(Json(json!({ "message": "Trip completed successfully" })))
}

fn end_trip_error(error: sqlx::Error) -> AppError {
    AppError::DatabaseError(format!("Failed to end trip: {error}"))
}

pub async fn get_car_trips(
    State(db): State<Arc<PgPool>>,
    Path(car_id): Path<String>,
) -> AppResult<Json<Vec<Trip>>> {
    let trips = sqlx::query_as::<_, Trip>(
        "SELECT trips.id, trips.car_id, trips.driver_id, trips.allocation_id, trips.start_location, trips.end_location, trips.start_time, trips.end_time, trips.distance_km::FLOAT8 as distance_km, trips.status, trips.mission_details, trips.created_at, trips.updated_at, armored_cars.license_plate AS vehicle_number, users.full_name AS driver_name, client_sites.name AS client_site_name FROM trips LEFT JOIN armored_cars ON armored_cars.id = trips.car_id LEFT JOIN users ON users.id = trips.driver_id LEFT JOIN car_allocations ON car_allocations.id = trips.allocation_id LEFT JOIN client_sites ON client_sites.id = car_allocations.client_id WHERE trips.car_id = $1 ORDER BY trips.start_time DESC"
    )
    .bind(&car_id)
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?;

    Ok(Json(trips))
}

pub async fn get_all_trips(State(db): State<Arc<PgPool>>) -> AppResult<Json<Vec<Trip>>> {
    let trips = sqlx::query_as::<_, Trip>(
        "SELECT trips.id, trips.car_id, trips.driver_id, trips.allocation_id, trips.start_location, trips.end_location, trips.start_time, trips.end_time, trips.distance_km::FLOAT8 as distance_km, trips.status, trips.mission_details, trips.created_at, trips.updated_at, armored_cars.license_plate AS vehicle_number, users.full_name AS driver_name, client_sites.name AS client_site_name FROM trips LEFT JOIN armored_cars ON armored_cars.id = trips.car_id LEFT JOIN users ON users.id = trips.driver_id LEFT JOIN car_allocations ON car_allocations.id = trips.allocation_id LEFT JOIN client_sites ON client_sites.id = car_allocations.client_id ORDER BY trips.start_time DESC"
    )
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Database error: {}", e)))?;

    Ok(Json(trips))
}
