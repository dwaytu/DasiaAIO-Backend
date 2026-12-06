use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use chrono::{FixedOffset, NaiveDate, NaiveTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;

use crate::{
    error::{AppError, AppResult},
    services::shift_relief::{guard_has_shift_conflict, STAFFED_SHIFT_STATUSES},
    utils,
};

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct MissionAssignmentRequest {
    pub mission_name: String,
    pub guards_required: i32,
    pub vehicles_required: i32,
    pub firearms_required: i32,
    pub guard_id: Option<String>,
    pub guard_ids: Option<Vec<String>>,
    pub firearm_id: Option<String>,
    pub vehicle_id: Option<String>,
    pub date: String,
    pub start_time: String,
    pub end_time: String,
    pub destination: Option<String>,
    pub priority: Option<String>,
    pub special_requirements: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct MissionAssignmentResponse {
    pub mission_id: String,
    pub status: String,
    pub allocated_resources: AllocatedResources,
    pub mission_details: MissionDetails,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Serialize)]
pub struct AllocatedResources {
    pub guards: Vec<GuardAssignment>,
    pub firearms: Vec<FirearmAssignment>,
    pub vehicles: Vec<VehicleAssignment>,
}

#[derive(Debug, Serialize)]
pub struct GuardAssignment {
    pub id: String,
    pub name: String,
    pub assignment_status: String,
}

#[derive(Debug, Serialize)]
pub struct FirearmAssignment {
    pub id: String,
    pub r#type: String,
    pub allocation_status: String,
}

#[derive(Debug, Serialize)]
pub struct VehicleAssignment {
    pub id: String,
    pub r#type: String,
    pub capacity_passengers: i32,
    pub deployment_status: String,
}

#[derive(Debug, Serialize)]
pub struct MissionDetails {
    pub start_time: chrono::DateTime<chrono::Utc>,
    pub end_time: chrono::DateTime<chrono::Utc>,
    pub destination: Option<String>,
    pub estimated_duration_hours: f64,
}

// Integrated mission assignment endpoint
pub async fn assign_mission(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Json(payload): Json<MissionAssignmentRequest>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    if !(1..=3).contains(&payload.guards_required) {
        return Err(AppError::BadRequest(
            "A mission requires one to three guards".to_string(),
        ));
    }
    if payload.vehicles_required < 0 || payload.firearms_required < 0 {
        return Err(AppError::BadRequest(
            "Resource quantities cannot be negative".to_string(),
        ));
    }
    let guard_ids = payload
        .guard_ids
        .or_else(|| payload.guard_id.map(|id| vec![id]));
    if let Some(ids) = &guard_ids {
        let distinct = ids.iter().collect::<std::collections::HashSet<_>>();
        if ids.len() != payload.guards_required as usize
            || distinct.len() != ids.len()
            || ids.iter().any(|id| id.trim().is_empty())
        {
            return Err(AppError::BadRequest(
                "Select one to three distinct guards".to_string(),
            ));
        }
    }

    // Parse date (YYYY-MM-DD format from HTML date input)
    let date = NaiveDate::parse_from_str(&payload.date, "%Y-%m-%d").map_err(|_| {
        AppError::BadRequest("Invalid date format. Expected YYYY-MM-DD".to_string())
    })?;

    // Parse times (HH:MM format from HTML time input)
    let start_time_naive =
        NaiveTime::parse_from_str(&payload.start_time, "%H:%M").map_err(|_| {
            AppError::BadRequest("Invalid start time format. Expected HH:MM".to_string())
        })?;

    let end_time_naive = NaiveTime::parse_from_str(&payload.end_time, "%H:%M")
        .map_err(|_| AppError::BadRequest("Invalid end time format. Expected HH:MM".to_string()))?;

    let manila = FixedOffset::east_opt(8 * 60 * 60)
        .ok_or_else(|| AppError::InternalServerError("Invalid Manila time offset".to_string()))?;
    let to_utc = |time| {
        manila
            .from_local_datetime(&date.and_time(time))
            .single()
            .map(|timestamp| timestamp.with_timezone(&Utc))
            .ok_or_else(|| AppError::BadRequest("Invalid mission date or time".to_string()))
    };
    let start_time = to_utc(start_time_naive)?;
    let end_time = to_utc(end_time_naive)?;

    if end_time <= start_time {
        return Err(AppError::BadRequest(
            "End time must be later than start time".to_string(),
        ));
    }

    let duration = (end_time - start_time).num_minutes() as f64 / 60.0;
    let destination = payload
        .destination
        .as_deref()
        .filter(|site| !site.trim().is_empty());
    let mut tx = db
        .begin()
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to start mission assignment: {e}")))?;

    // 1. Find available guards
    #[derive(sqlx::FromRow)]
    struct GuardRow {
        id: String,
        full_name: Option<String>,
        username: String,
    }

    let guards = sqlx::query_as::<_, GuardRow>(
        "SELECT id, full_name, username FROM users 
         WHERE role = 'guard'
         AND verified = true
         AND COALESCE(approval_status, 'approved') = 'approved'
         AND COALESCE(status, 'active') = 'active'
         AND ($4::TEXT[] IS NULL OR users.id = ANY($4))
         AND NOT EXISTS (
             SELECT 1
             FROM shifts s
             WHERE s.guard_id = users.id
               AND s.status = ANY($5::text[])
               AND s.start_time < $2
               AND s.end_time > $1
         )
         ORDER BY array_position($4::TEXT[], users.id::TEXT), users.id
         LIMIT $3 FOR NO KEY UPDATE OF users SKIP LOCKED",
    )
    .bind(start_time)
    .bind(end_time)
    .bind(payload.guards_required as i64)
    .bind(guard_ids.as_deref())
    .bind(STAFFED_SHIFT_STATUSES)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to query guards: {}", e)))?;

    // Recheck after locking because another writer may have committed a shift
    // after the selection statement took its snapshot.
    let mut available_guards = Vec::with_capacity(guards.len());
    for guard in guards {
        if !guard_has_shift_conflict(&mut tx, &guard.id, start_time, end_time, None).await? {
            available_guards.push(guard);
        }
    }
    let guards = available_guards;

    if guards.len() < payload.guards_required as usize {
        return Err(AppError::BadRequest(format!(
            "Insufficient guards available. Requested: {}, Available: {}",
            payload.guards_required,
            guards.len()
        )));
    }

    // 2. Find available firearms
    #[derive(sqlx::FromRow)]
    struct FirearmRow {
        id: String,
        name: Option<String>,
        model: Option<String>,
    }

    let firearms = sqlx::query_as::<_, FirearmRow>(
        "SELECT id, name, model FROM firearms
         WHERE status = 'available'
           AND validity_date IS NOT NULL
           AND validity_date > CURRENT_TIMESTAMP
           AND ($2::TEXT IS NULL OR id = $2)
         ORDER BY id
         LIMIT $1 FOR NO KEY UPDATE OF firearms SKIP LOCKED",
    )
    .bind(payload.firearms_required as i64)
    .bind(payload.firearm_id.as_deref())
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to query firearms: {}", e)))?;

    if firearms.len() < payload.firearms_required as usize {
        return Err(AppError::BadRequest(format!(
            "Insufficient firearms available. Requested: {}, Available: {}",
            payload.firearms_required,
            firearms.len()
        )));
    }

    // 3. Find available vehicles
    #[derive(sqlx::FromRow)]
    struct VehicleRow {
        id: String,
        model: Option<String>,
        passenger_capacity: Option<i32>,
        driver_id: String,
    }

    let vehicles = sqlx::query_as::<_, VehicleRow>(
        "SELECT armored_cars.id, model, passenger_capacity, driver.guard_id AS driver_id
         FROM armored_cars
         JOIN LATERAL (
             SELECT da.guard_id
             FROM driver_assignments da JOIN users u ON u.id = da.guard_id
             WHERE da.car_id = armored_cars.id AND da.status = 'active' AND da.end_date IS NULL
               AND u.role = 'guard' AND u.verified = true
               AND COALESCE(u.approval_status, 'approved') = 'approved'
               AND COALESCE(u.status, 'active') = 'active'
             ORDER BY da.assignment_date DESC NULLS LAST, da.id
             LIMIT 1 FOR SHARE OF da
         ) driver ON true
         WHERE armored_cars.status IN ('operational', 'available')
         AND ($4::TEXT IS NULL OR armored_cars.id = $4)
         AND NOT EXISTS (
             SELECT 1
             FROM trips t
             WHERE (t.car_id = armored_cars.id OR t.driver_id = driver.guard_id)
               AND COALESCE(t.status, 'scheduled') IN ('scheduled', 'in_progress', 'in_transit', 'active')
               AND t.start_time < $2
               AND t.end_time > $1
         )
         ORDER BY armored_cars.id
         LIMIT $3 FOR NO KEY UPDATE OF armored_cars SKIP LOCKED",
    )
    .bind(start_time)
    .bind(end_time)
    .bind(payload.vehicles_required as i64)
    .bind(payload.vehicle_id.as_deref())
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to query vehicles: {}", e)))?;

    if vehicles.len() < payload.vehicles_required as usize {
        return Err(AppError::BadRequest(format!(
            "Insufficient available vehicles with an assigned driver. Requested: {}, Available: {}",
            payload.vehicles_required,
            vehicles.len()
        )));
    }

    let mission_id = format!(
        "MISSION_{}_{}",
        date.format("%Y%m%d"),
        utils::generate_id().split('-').next().unwrap_or("001")
    );

    // 4. Create shifts for guards
    let mut guard_assignments = Vec::new();
    let mut shift_ids = Vec::with_capacity(guards.len());
    for guard in &guards {
        let shift_id = utils::generate_id();
        sqlx::query(
            "INSERT INTO shifts (id, guard_id, start_time, end_time, client_site, status) 
             VALUES ($1, $2, $3, $4, $5, 'scheduled')",
        )
        .bind(&shift_id)
        .bind(&guard.id)
        .bind(start_time)
        .bind(end_time)
        .bind(destination.unwrap_or("Unassigned"))
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to create shift: {}", e)))?;

        shift_ids.push(shift_id);
        guard_assignments.push(GuardAssignment {
            id: guard.id.clone(),
            name: guard
                .full_name
                .clone()
                .unwrap_or_else(|| guard.username.clone()),
            assignment_status: "confirmed".to_string(),
        });
    }

    // 5. Allocate firearms to guards
    let mut firearm_assignments = Vec::new();
    for (i, firearm) in firearms.iter().enumerate() {
        if let Some(guard) = guards.get(i) {
            let allocation_id = utils::generate_id();
            sqlx::query(
                "INSERT INTO firearm_allocations (id, guard_id, firearm_id, allocation_date, status, shift_id)
                 VALUES ($1, $2, $3, $4, 'active', $5)"
            )
            .bind(&allocation_id)
            .bind(&guard.id)
            .bind(&firearm.id)
            .bind(start_time)
            .bind(&shift_ids[i])
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::DatabaseError(format!("Failed to allocate firearm: {}", e)))?;

            // Update firearm status
            sqlx::query("UPDATE firearms SET status = 'allocated' WHERE id = $1")
                .bind(&firearm.id)
                .execute(&mut *tx)
                .await
                .map_err(|e| AppError::DatabaseError(format!("Failed to update firearm: {}", e)))?;

            firearm_assignments.push(FirearmAssignment {
                id: firearm.id.clone(),
                r#type: format!(
                    "{} {}",
                    firearm.model.as_deref().unwrap_or("Unknown"),
                    firearm.name.as_deref().unwrap_or("")
                ),
                allocation_status: "active".to_string(),
            });
        }
    }

    // 6. Allocate vehicles
    let mut vehicle_assignments = Vec::new();
    for vehicle in &vehicles {
        let trip_id = utils::generate_id();
        sqlx::query(
            "INSERT INTO trips (id, car_id, start_time, end_time, destination, driver_id, status) 
             VALUES ($1, $2, $3, $4, $5, $6, 'scheduled')",
        )
        .bind(&trip_id)
        .bind(&vehicle.id)
        .bind(start_time)
        .bind(end_time)
        .bind(destination)
        .bind(&vehicle.driver_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to create trip: {}", e)))?;

        // The assignment form records one team. It has no seating assignments
        // when multiple vehicles are requested through the API.
        if vehicles.len() == 1 && !shift_ids.is_empty() {
            sqlx::query("UPDATE shifts SET trip_id = $1 WHERE id = ANY($2)")
                .bind(&trip_id)
                .bind(&shift_ids)
                .execute(&mut *tx)
                .await
                .map_err(|e| AppError::DatabaseError(format!("Failed to link trip shifts: {e}")))?;
        }

        vehicle_assignments.push(VehicleAssignment {
            id: vehicle.id.clone(),
            r#type: vehicle
                .model
                .clone()
                .unwrap_or_else(|| "Armored Vehicle".to_string()),
            capacity_passengers: vehicle.passenger_capacity.unwrap_or(0),
            deployment_status: "ready".to_string(),
        });
    }

    tx.commit()
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to save mission assignment: {e}")))?;

    let response = MissionAssignmentResponse {
        mission_id: mission_id.clone(),
        status: "allocated".to_string(),
        allocated_resources: AllocatedResources {
            guards: guard_assignments,
            firearms: firearm_assignments,
            vehicles: vehicle_assignments,
        },
        mission_details: MissionDetails {
            start_time,
            end_time,
            destination: destination.map(str::to_owned),
            estimated_duration_hours: duration,
        },
        created_at: chrono::Utc::now(),
    };

    Ok((StatusCode::CREATED, Json(json!(response))))
}

// Get mission details
pub async fn get_missions(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;

    // Get recent trips with associated details
    #[derive(sqlx::FromRow, Serialize)]
    struct MissionRow {
        id: String,
        destination: Option<String>,
        start_time: Option<chrono::DateTime<chrono::Utc>>,
        end_time: Option<chrono::DateTime<chrono::Utc>>,
        status: Option<String>,
        vehicle_model: Option<String>,
        vehicle_fleet_number: Option<String>,
        vehicle_plate_number: Option<String>,
        driver_name: Option<String>,
    }

    let missions = sqlx::query_as::<_, MissionRow>(
        "SELECT t.id, t.destination, t.start_time, t.end_time, t.status,
         ac.model as vehicle_model, ac.license_plate as vehicle_fleet_number,
         ac.plate_number as vehicle_plate_number, u.full_name as driver_name
         FROM trips t
         LEFT JOIN armored_cars ac ON t.car_id = ac.id
         LEFT JOIN users u ON t.driver_id = u.id
         ORDER BY t.start_time DESC
         LIMIT 50",
    )
    .fetch_all(db.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to query missions: {}", e)))?;

    Ok(Json(json!({
        "total": missions.len(),
        "missions": missions
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[sqlx::test(migrations = false)]
    #[ignore = "requires an isolated PostgreSQL instance"]
    async fn mission_assignment_accepts_omitted_destination(pool: PgPool) {
        crate::db::run_migrations(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO users (id, email, username, password, role, full_name, phone_number, verified) VALUES
             ('leader', 'leader@example.test', 'leader', 'fixture', 'admin', 'Fixture Leader', '', true),
             ('guard', 'guard@example.test', 'guard', 'fixture', 'guard', 'Fixture Guard', '', true),
             ('other-guard', 'other@example.test', 'other', 'fixture', 'guard', 'Other Guard', '', true),
             ('third-guard', 'third@example.test', 'third', 'fixture', 'guard', 'Third Guard', '', true)",
        )
        .execute(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO armored_cars (id, license_plate, vin, model, manufacturer, capacity_kg)
             VALUES ('vehicle', 'QA-123', 'fixture-mission', 'Fixture', 'Fixture', 1000)",
        )
        .execute(&pool)
        .await
        .unwrap();

        let token =
            utils::generate_access_token("leader", "leader@example.test", "admin", true).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("Authorization", format!("Bearer {token}").parse().unwrap());
        let mut request = json!({
            "mission_name": "Fixture mission", "guards_required": 1, "vehicles_required": 1,
            "firearms_required": 0, "guard_id": "guard", "vehicle_id": "vehicle",
            "date": "2030-01-02", "start_time": "08:00", "end_time": "09:00"
        });
        let no_driver = assign_mission(
            State(Arc::new(pool.clone())),
            headers.clone(),
            Json(serde_json::from_value(request.clone()).unwrap()),
        )
        .await;
        assert!(
            matches!(no_driver, Err(AppError::BadRequest(message)) if message.contains("assigned driver"))
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM shifts")
                .fetch_one(&pool)
                .await
                .unwrap(),
            0
        );
        sqlx::query("INSERT INTO driver_assignments (id, car_id, guard_id) VALUES ('driver', 'vehicle', 'other-guard')")
            .execute(&pool).await.unwrap();
        let (status, Json(assigned)) = assign_mission(
            State(Arc::new(pool.clone())),
            headers.clone(),
            Json(serde_json::from_value(request.clone()).unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::CREATED);
        assert!(assigned["mission_details"]["destination"].is_null());
        assert_eq!(
            assigned["mission_details"]["start_time"],
            "2030-01-02T00:00:00Z"
        );
        assert_eq!(
            assigned["mission_details"]["end_time"],
            "2030-01-02T01:00:00Z"
        );

        sqlx::query(
            "INSERT INTO shifts (id, guard_id, start_time, end_time, client_site, status)
             VALUES ('same-time', 'other-guard', '2030-01-02T00:00:00Z', '2030-01-02T01:00:00Z',
                     'Other site', 'scheduled')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let trip_id: String = sqlx::query_scalar("SELECT id FROM trips WHERE car_id = 'vehicle'")
            .fetch_one(&pool)
            .await
            .unwrap();
        let actual_start: chrono::DateTime<Utc> =
            sqlx::query_scalar("SELECT start_time FROM shifts WHERE trip_id = $1")
                .bind(&trip_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            actual_start.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "2030-01-02T00:00:00Z"
        );
        sqlx::query(
            "INSERT INTO firearms (id, name, serial_number, model, caliber) VALUES
             ('linked-record', 'Fixture', 'LINKED', 'Fixture', 'Fixture'),
             ('unrelated-record', 'Fixture', 'UNRELATED', 'Fixture', 'Fixture')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO firearm_allocations (id, guard_id, firearm_id, shift_id, status)
             SELECT 'linked-allocation', guard_id, 'linked-record', id, 'returned'
             FROM shifts WHERE trip_id = $1
             UNION ALL
             SELECT 'unrelated-allocation', guard_id, 'unrelated-record', id, 'active'
             FROM shifts WHERE id = 'same-time'",
        )
        .bind(&trip_id)
        .execute(&pool)
        .await
        .unwrap();

        let Json(details) = crate::handlers::trip_management::get_trip_details(
            State(Arc::new(pool.clone())),
            headers.clone(),
            axum::extract::Path(trip_id),
        )
        .await
        .unwrap();
        assert_eq!(details["guard_count"], 1);
        assert_eq!(details["trip"]["driver_id"], "other-guard");
        assert_eq!(details["guards"][0]["id"], "guard");
        assert_eq!(details["firearm_count"], 1);
        assert_eq!(details["firearms"][0]["id"], "linked-record");

        sqlx::query(
            "INSERT INTO shifts (id, guard_id, start_time, end_time, client_site, status)
             VALUES ('active-conflict', 'third-guard', '2030-01-02T00:00:00Z',
                     '2030-01-02T01:00:00Z', 'Other site', 'active')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut conflicting = request.clone();
        conflicting["guard_id"] = json!("third-guard");
        assert!(matches!(
            assign_mission(
                State(Arc::new(pool.clone())),
                headers.clone(),
                Json(serde_json::from_value(conflicting).unwrap())
            )
            .await,
            Err(AppError::BadRequest(message)) if message.contains("Insufficient guards")
        ));

        request["date"] = json!("2030-01-03");
        request["start_time"] = json!("07:00");
        request["destination"] = json!("Existing Client Site");
        request["guard_ids"] = json!(["guard", "other-guard", "third-guard"]);
        request["guards_required"] = json!(3);
        let (_, Json(legacy)) = assign_mission(
            State(Arc::new(pool.clone())),
            headers.clone(),
            Json(serde_json::from_value(request).unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(
            legacy["mission_details"]["destination"],
            "Existing Client Site"
        );
        assert_eq!(
            legacy["mission_details"]["start_time"],
            "2030-01-02T23:00:00Z"
        );
        assert_eq!(
            legacy["allocated_resources"]["guards"]
                .as_array()
                .unwrap()
                .len(),
            3
        );

        let sites: Vec<String> = sqlx::query_scalar(
            "SELECT client_site FROM shifts WHERE guard_id = 'guard' ORDER BY start_time",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(sites, ["Unassigned", "Existing Client Site"]);
        let destinations: Vec<Option<String>> = sqlx::query_scalar(
            "SELECT destination FROM trips WHERE car_id = 'vehicle' ORDER BY start_time",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(destinations, [None, Some("Existing Client Site".into())]);

        let db = Arc::new(pool);
        let Json(admin_history) = get_missions(State(db.clone()), headers.clone())
            .await
            .unwrap();
        let trip_id = admin_history["missions"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();
        for (status, expected_status) in
            [("in_progress", "scheduled"), ("completed", "in_progress")]
        {
            let Json(updated) = crate::handlers::trip_management::update_trip_status(
                State(db.clone()),
                headers.clone(),
                axum::extract::Path(trip_id.clone()),
                Json(crate::handlers::trip_management::UpdateTripStatusRequest {
                    status: status.to_string(),
                    expected_status: Some(expected_status.to_string()),
                }),
            )
            .await
            .unwrap();
            assert_eq!(updated["success"], true);
        }
        let Json(completed_history) = get_missions(State(db.clone()), headers).await.unwrap();
        assert_eq!(completed_history["missions"][0]["status"], "completed");
        for role in ["superadmin", "supervisor"] {
            let token =
                utils::generate_access_token("viewer", "viewer@example.test", role, true).unwrap();
            let mut viewer_headers = HeaderMap::new();
            viewer_headers.insert("Authorization", format!("Bearer {token}").parse().unwrap());
            let Json(viewer_history) = get_missions(State(db.clone()), viewer_headers)
                .await
                .unwrap();
            assert_eq!(viewer_history, completed_history);
        }
    }

    #[sqlx::test(migrations = false)]
    #[ignore = "requires an isolated PostgreSQL instance"]
    async fn history_exposes_vehicle_identifiers_without_replacing_model(pool: PgPool) {
        crate::db::run_migrations(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO users (id, email, username, password, role, full_name, phone_number)
             VALUES ('driver', 'fixture@example.test', 'fixture', 'fixture', 'supervisor', 'Fixture Driver', '')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO armored_cars (id, license_plate, plate_number, vin, model, manufacturer, capacity_kg)
             VALUES ('car', '3003', 'QA-123', 'fixture-identifiers', 'Not provided', 'Fixture', 1000)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO trips (id, car_id, driver_id, start_time, status) VALUES ('trip', 'car', 'driver', CURRENT_TIMESTAMP, 'completed')")
            .execute(&pool)
            .await
            .unwrap();

        let token =
            utils::generate_access_token("driver", "fixture@example.test", "supervisor", true)
                .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("Authorization", format!("Bearer {token}").parse().unwrap());
        let db = Arc::new(pool);
        let Json(details) = crate::handlers::trip_management::get_trip_details(
            State(db.clone()),
            headers.clone(),
            axum::extract::Path("trip".to_string()),
        )
        .await
        .unwrap();
        assert_eq!(details["trip"]["driver_name"], "Fixture Driver");
        assert_eq!(details["guard_count"], 0);
        assert_eq!(details["firearm_count"], 0);

        let Json(result) = get_missions(State(db), headers).await.unwrap();
        let row = &result["missions"][0];
        assert_eq!(row["vehicle_model"], "Not provided");
        assert_eq!(row["vehicle_fleet_number"], "3003");
        assert_eq!(row["vehicle_plate_number"], "QA-123");
    }
}
