use chrono::{Duration, Utc};
use jsonwebtoken::{encode, EncodingKey, Header};
use reqwest::{Client, StatusCode};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::env;
use uuid::Uuid;

mod common;
use common::{connect_fixture, integration_enabled};

#[derive(Debug, Serialize)]
struct Claims {
    sub: String,
    email: String,
    role: String,
    legal_consent_accepted: bool,
    exp: i64,
    iat: i64,
}

async fn create_fixture_user(
    db: &PgPool,
    role: &str,
    password_hash: &str,
) -> Result<String, sqlx::Error> {
    let id = Uuid::new_v4().to_string();
    sqlx::query(
        r#"INSERT INTO users (id, email, username, password, role, full_name, phone_number,
                              verified, approval_status, consent_accepted_at)
           VALUES ($1, $2, $1, $3, $4, 'Fictional integration user', '09170000000',
                   true, 'approved', CURRENT_TIMESTAMP)"#,
    )
    .bind(&id)
    .bind(format!("{id}@integration.local"))
    .bind(password_hash)
    .bind(role)
    .execute(db)
    .await?;
    Ok(id)
}

fn jwt_secret() -> String {
    env::var("JWT_SECRET").unwrap_or_else(|_| "your-secret-key-change-in-production".to_string())
}

fn build_token(role: &str, subject: &str) -> String {
    let now = Utc::now();
    let claims = Claims {
        sub: subject.to_string(),
        email: format!("{}@integration.local", subject),
        role: role.to_string(),
        legal_consent_accepted: true,
        exp: (now + Duration::hours(2)).timestamp(),
        iat: now.timestamp(),
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(jwt_secret().as_bytes()),
    )
    .expect("token generation should succeed")
}

async fn response_json(response: reqwest::Response) -> Value {
    response.json::<Value>().await.unwrap_or_else(|_| json!({}))
}

#[tokio::test]
async fn map_site_update_saves_site_and_radius_together() -> Result<(), Box<dyn std::error::Error>>
{
    if !integration_enabled() {
        return Ok(());
    }
    let (base_url, db) = connect_fixture().await?;
    let supervisor_id = create_fixture_user(&db, "supervisor", "fixture-only").await?;
    let guard_id = create_fixture_user(&db, "guard", "fixture-only").await?;
    let supervisor = build_token("supervisor", &supervisor_id);
    let guard = build_token("guard", &guard_id);
    let site_id = Uuid::new_v4().to_string();
    let polygon_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO client_sites (id, name, address, latitude, longitude)
         VALUES ($1, 'Fixture site', 'Original address', 10, 120)",
    )
    .bind(&site_id)
    .execute(&db)
    .await?;
    sqlx::query(
        "INSERT INTO site_geofences (id, client_site_id, zone_type, is_active, polygon_points)
         VALUES ($1, $2, 'polygon', false, $3)",
    )
    .bind(&polygon_id)
    .bind(&site_id)
    .bind(json!([
        {"latitude":10, "longitude":120},
        {"latitude":10.1, "longitude":120.1},
        {"latitude":10, "longitude":120.1}
    ]))
    .execute(&db)
    .await?;

    let client = Client::new();
    let site_url = format!("{base_url}/api/tracking/client-sites/{site_id}");
    let combined_url = format!("{site_url}/with-geofence");
    let payload = |address: &str, radius: f64| {
        json!({
            "name": "Fixture site", "address": address, "latitude": 10, "longitude": 120,
            "geofenceRadiusKm": radius,
        })
    };
    let save = |token: &str, address: &str, radius| {
        client
            .put(&combined_url)
            .bearer_auth(token)
            .json(&payload(address, radius))
            .send()
    };
    assert_eq!(
        save(&guard, "Denied address", 0.1).await?.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        save(&supervisor, "Rejected address", -1.0).await?.status(),
        StatusCode::BAD_REQUEST
    );
    let settings = || {
        sqlx::query_as::<_, (String, Option<f64>)>(
            "SELECT s.address, z.radius_km FROM client_sites s
         LEFT JOIN site_geofences z ON z.client_site_id = s.id AND z.zone_type = 'radius'
         WHERE s.id = $1",
        )
        .bind(&site_id)
        .fetch_all(&db)
    };
    assert_eq!(
        settings().await?,
        vec![("Original address".to_string(), None)]
    );

    let (first, second) = tokio::try_join!(
        save(&supervisor, "First address", 0.1),
        save(&supervisor, "Second address", 0.5),
    )?;
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(second.status(), StatusCode::OK);
    let rows = settings().await?;
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0] == ("First address".to_string(), Some(0.1))
            || rows[0] == ("Second address".to_string(), Some(0.5))
    );
    assert_eq!(
        client.put(&site_url).bearer_auth(&supervisor).json(&json!({
            "name": "Fixture site", "address": "Site-only update", "latitude": 10, "longitude": 120,
        })).send().await?.status(),
        StatusCode::OK
    );
    assert_eq!(
        settings().await?,
        vec![("Site-only update".to_string(), rows[0].1)]
    );
    let polygon: (String, bool) =
        sqlx::query_as("SELECT zone_type, is_active FROM site_geofences WHERE id = $1")
            .bind(&polygon_id)
            .fetch_one(&db)
            .await?;
    assert_eq!(polygon, ("polygon".to_string(), false));
    Ok(())
}

#[tokio::test]
async fn firearm_maintenance_serializes_scheduling_and_completion(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (base_url, db) = connect_fixture().await?;
    let supervisor_id = create_fixture_user(&db, "supervisor", "fixture-only").await?;
    let admin_id = create_fixture_user(&db, "admin", "fixture-only").await?;
    let supervisor = build_token("supervisor", &supervisor_id);
    let admin = build_token("admin", &admin_id);
    let asset_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO firearms (id, name, serial_number, model, caliber)
         VALUES ($1, 'Integration inventory fixture', $1, 'Fixture', 'Fixture')",
    )
    .bind(&asset_id)
    .execute(&db)
    .await?;
    let client = Client::new();
    let schedule_url = format!("{base_url}/api/firearm-maintenance/schedule");
    let schedule_body = json!({
        "firearmId": asset_id,
        "maintenanceType": "Fixture inspection",
        "description": "Fixture service",
        "scheduledDate": Utc::now() + Duration::days(1),
    });
    let schedule = |token: &str| {
        client
            .post(&schedule_url)
            .bearer_auth(token)
            .json(&schedule_body)
            .send()
    };
    let (first, second) = tokio::try_join!(schedule(&supervisor), schedule(&admin))?;
    let (created, rejected) = if first.status() == StatusCode::CREATED {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(created.status(), StatusCode::CREATED);
    assert_eq!(rejected.status(), StatusCode::CONFLICT);
    let service = response_json(created).await;
    let service_id = service["id"].as_str().ok_or("Missing maintenance ID")?;

    let complete_url = format!("{base_url}/api/firearm-maintenance/{service_id}/complete");
    let complete = |token: &str, notes: &str| {
        client
            .post(&complete_url)
            .bearer_auth(token)
            .json(&json!({ "notes": notes }))
            .send()
    };
    let (first, second) = tokio::try_join!(
        complete(&supervisor, "Supervisor receipt"),
        complete(&admin, "Admin receipt"),
    )?;
    let (completed, rejected) = if first.status() == StatusCode::OK {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(completed.status(), StatusCode::OK);
    assert_eq!(rejected.status(), StatusCode::CONFLICT);
    let receipt = response_json(completed).await;
    let rows = sqlx::query_as::<_, (String, bool, Option<String>)>(
        "SELECT status, completion_date IS NOT NULL, notes FROM firearm_maintenance WHERE firearm_id = $1",
    )
    .bind(&asset_id)
    .fetch_all(&db)
    .await?;
    assert_eq!(
        rows,
        vec![(
            "completed".to_string(),
            true,
            receipt["notes"].as_str().map(str::to_owned)
        )]
    );
    assert!(rows[0].2.is_some());
    let inventory_status: String = sqlx::query_scalar("SELECT status FROM firearms WHERE id = $1")
        .bind(&asset_id)
        .fetch_one(&db)
        .await?;
    assert_eq!(inventory_status, "available");
    Ok(())
}

#[tokio::test]
async fn mdr_batch_reads_enforce_roles_and_handle_missing_commit_timestamps(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (base_url, db) = connect_fixture().await?;
    let guard_id = create_fixture_user(&db, "guard", "fixture-only").await?;
    let supervisor_id = create_fixture_user(&db, "supervisor", "fixture-only").await?;
    let admin_id = create_fixture_user(&db, "admin", "fixture-only").await?;
    let superadmin_id = create_fixture_user(&db, "superadmin", "fixture-only").await?;
    let guard = build_token("guard", &guard_id);
    let supervisor = build_token("supervisor", &supervisor_id);
    let admin = build_token("admin", &admin_id);
    let superadmin = build_token("superadmin", &superadmin_id);

    let batch = Uuid::new_v4().to_string();
    let legacy_batch = Uuid::new_v4().to_string();
    let filename = format!("Fictional MDR {batch}.xlsx");
    sqlx::query(
        "INSERT INTO mdr_import_batches (id, filename, report_month, uploaded_by, status, created_at)
         VALUES ($1, $2, '2026-12', $3, 'reviewing', NOW() - INTERVAL '25 hours'),
                ($4, 'Fictional legacy MDR.xlsx', '2026-11', $3, 'committed', NOW())",
    )
    .bind(&batch)
    .bind(&filename)
    .bind(&admin_id)
    .bind(&legacy_batch)
    .execute(&db)
    .await?;
    let row = Uuid::new_v4().to_string();
    let unrelated_row = Uuid::new_v4().to_string();
    let stored_payload = json!({"fixtureOnlyRawValue": "unneeded staging data"});
    sqlx::query(
        "INSERT INTO mdr_staging_rows
         (id, batch_id, sheet_name, row_number, section, match_status, raw_payload, validation_errors)
         VALUES ($1, $2, 'Clients', 1, 'clients', 'pending', $3, '[\"fixture validation issue\"]'::jsonb),
                ($4, $5, 'Clients', 1, 'clients', 'error', $3, NULL)",
    )
    .bind(&row)
    .bind(&batch)
    .bind(&stored_payload)
    .bind(&unrelated_row)
    .bind(&legacy_batch)
    .execute(&db)
    .await?;

    let client = Client::new();
    let detail = format!("/api/mdr/batches/{batch}");
    let compliance = format!("{detail}/compliance-report");
    let paths = [
        "/api/mdr/batches",
        &detail,
        &compliance,
        "/api/mdr/ops-health",
    ];
    for path in paths {
        let url = format!("{base_url}{path}");
        assert_eq!(
            client.get(&url).send().await?.status(),
            StatusCode::UNAUTHORIZED,
            "{path}"
        );
        for token in [&guard, &supervisor] {
            let denied = client.get(&url).bearer_auth(token).send().await?;
            assert_eq!(denied.status(), StatusCode::FORBIDDEN, "{path}");
            assert!(!denied.text().await?.contains(&filename), "{path}");
        }
    }
    for token in [&admin, &superadmin] {
        let mut payloads = Vec::new();
        for path in paths {
            let response = client
                .get(format!("{base_url}{path}"))
                .bearer_auth(token)
                .send()
                .await?;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            assert!(
                response
                    .headers()
                    .get("cache-control")
                    .is_some_and(|value| {
                        value
                            .to_str()
                            .is_ok_and(|directives| directives.contains("no-store"))
                    }),
                "{path}"
            );
            payloads.push(response.json::<Value>().await?);
        }
        let [list, detail, report, health] = payloads.as_slice() else {
            unreachable!("expected one payload for each route");
        };
        assert!(list["items"]
            .as_array()
            .expect("batch list")
            .iter()
            .any(|item| item["id"] == batch));
        assert_eq!(detail["id"], batch);
        assert_eq!(detail["pending_rows"], 1);
        assert_eq!(report["batch"]["id"], batch);
        assert_eq!(report["validationIssueCount"], 1);
        assert_eq!(
            report["statusBreakdown"],
            json!([{"status": "pending", "count": 1}])
        );
        assert!(!report.to_string().contains("fixtureOnlyRawValue"));
        assert!(health["reviewingBatches"].as_i64().unwrap_or_default() >= 1);
        assert!(
            health["staleReviewingBatches24h"]
                .as_i64()
                .unwrap_or_default()
                >= 1
        );
        assert!(health["errorRows"].as_i64().unwrap_or_default() >= 1);
        assert_eq!(health["lastCommittedAt"], Value::Null);
    }
    let expected: String = sqlx::query_scalar(
        "UPDATE mdr_import_batches SET committed_at = NOW() WHERE id = $1 RETURNING committed_at::TEXT",
    )
    .bind(&legacy_batch)
    .fetch_one(&db)
    .await?;
    let response = client
        .get(format!("{base_url}/api/mdr/ops-health"))
        .bearer_auth(&admin)
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.json::<Value>().await?["lastCommittedAt"], expected);
    Ok(())
}

#[tokio::test]
async fn mdr_client_and_assignment_reads_enforce_roles_and_record_scope(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (base_url, db) = connect_fixture().await?;
    let guard_id = create_fixture_user(&db, "guard", "fixture-only").await?;
    let supervisor_id = create_fixture_user(&db, "supervisor", "fixture-only").await?;
    let admin_id = create_fixture_user(&db, "admin", "fixture-only").await?;
    let superadmin_id = create_fixture_user(&db, "superadmin", "fixture-only").await?;
    let guard = build_token("guard", &guard_id);
    let supervisor = build_token("supervisor", &supervisor_id);
    let admin = build_token("admin", &admin_id);
    let superadmin = build_token("superadmin", &superadmin_id);

    let client_id = Uuid::new_v4().to_string();
    let other_client_id = Uuid::new_v4().to_string();
    let client_name = format!("Fictional MDR client {client_id}");
    sqlx::query(
        "INSERT INTO clients (id, name) VALUES ($1, $2), ($3, 'Fictional second MDR client')",
    )
    .bind(&client_id)
    .bind(&client_name)
    .bind(&other_client_id)
    .execute(&db)
    .await?;
    let active_id = Uuid::new_v4().to_string();
    let closed_id = Uuid::new_v4().to_string();
    let unrelated_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO guard_assignments (id, guard_id, client_id, status)
         VALUES ($1, $2, $3, 'active'), ($4, $2, $3, 'ended'), ($5, $2, $6, 'active')",
    )
    .bind(&active_id)
    .bind(&guard_id)
    .bind(&client_id)
    .bind(&closed_id)
    .bind(&unrelated_id)
    .bind(&other_client_id)
    .execute(&db)
    .await?;
    let transition_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO guard_status_transitions (id, guard_id, transition_type, previous_client_id, recorded_by)
         VALUES ($1, $2, 'pulled_out', $3, $4)",
    )
    .bind(&transition_id)
    .bind(&guard_id)
    .bind(&client_id)
    .bind(&admin_id)
    .execute(&db)
    .await?;

    let api = Client::new();
    let detail = format!("/api/clients/{client_id}");
    let by_client = format!("/api/guard-assignments/by-client/{client_id}");
    let lists: [(&str, &[&str], &[&str]); 4] = [
        ("/api/clients", &[&client_id, &other_client_id], &[]),
        (
            "/api/guard-assignments",
            &[&active_id, &unrelated_id],
            &[&closed_id],
        ),
        (&by_client, &[&active_id, &closed_id], &[&unrelated_id]),
        ("/api/guard-status-transitions", &[&transition_id], &[]),
    ];
    for path in lists
        .iter()
        .map(|(path, _, _)| *path)
        .chain([detail.as_str()])
    {
        assert_eq!(
            api.get(format!("{base_url}{path}")).send().await?.status(),
            StatusCode::UNAUTHORIZED,
            "{path}"
        );
        for token in [&guard, &supervisor] {
            let denied = api
                .get(format!("{base_url}{path}"))
                .bearer_auth(token)
                .send()
                .await?;
            assert_eq!(denied.status(), StatusCode::FORBIDDEN, "{path}");
            let body = denied.text().await?;
            assert!(
                !body.contains(&client_id) && !body.contains(&guard_id),
                "{path}"
            );
        }
    }
    for token in [&admin, &superadmin] {
        for (path, visible, hidden) in lists {
            let response = api
                .get(format!("{base_url}{path}"))
                .bearer_auth(token)
                .send()
                .await?;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            let body: Value = response.json().await?;
            let items = body["items"].as_array().expect("paginated list items");
            for id in visible {
                assert!(
                    items.iter().any(|entry| entry["id"].as_str() == Some(id)),
                    "{path}: missing {id}"
                );
            }
            for id in hidden {
                assert!(
                    items.iter().all(|entry| entry["id"].as_str() != Some(id)),
                    "{path}: exposed {id}"
                );
            }
        }
        let response = api
            .get(format!("{base_url}{detail}"))
            .bearer_auth(token)
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = response.json().await?;
        assert_eq!(body["id"], client_id);
        assert_eq!(body["name"], client_name);
    }
    Ok(())
}

#[tokio::test]
async fn consent_grant_requires_audit_and_revocation_stops_tracking_during_audit_failure(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (base_url, db) = connect_fixture().await?;
    let guard_id = create_fixture_user(&db, "guard", "fixture-only").await?;
    let token = build_token("guard", &guard_id);
    let client = Client::new();
    let consent = format!("{base_url}/api/tracking/consent");
    let grant = || client.post(format!("{consent}/grant")).bearer_auth(&token);
    let revoke = || client.post(format!("{consent}/revoke")).bearer_auth(&token);
    let heartbeat = || {
        client
            .post(format!("{base_url}/api/tracking/heartbeat"))
            .bearer_auth(&token)
            .json(&json!({
                "entityType": "guard", "entityId": guard_id, "status": "active",
                "latitude": 0.0, "longitude": 0.0, "accuracyMeters": 12.0
            }))
    };

    sqlx::query(
        "ALTER TABLE audit_logs ADD CONSTRAINT tracking_consent_fixture_reject_grant
         CHECK (action_key <> 'TRACKING_CONSENT_GRANTED') NOT VALID",
    )
    .execute(&db)
    .await?;
    let rejected_grant = grant().send().await;
    sqlx::query("ALTER TABLE audit_logs DROP CONSTRAINT tracking_consent_fixture_reject_grant")
        .execute(&db)
        .await?;
    assert_eq!(rejected_grant?.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(heartbeat().send().await?.status(), StatusCode::FORBIDDEN);
    assert_eq!(grant().send().await?.status(), StatusCode::OK);
    assert_eq!(heartbeat().send().await?.status(), StatusCode::CREATED);

    sqlx::query(
        "ALTER TABLE audit_logs ADD CONSTRAINT tracking_consent_fixture_reject_revoke
         CHECK (action_key <> 'TRACKING_CONSENT_REVOKED') NOT VALID",
    )
    .execute(&db)
    .await?;
    let revoked = revoke().send().await?;
    assert_eq!(revoked.status(), StatusCode::OK);
    let revoked: Value = revoked.json().await?;
    assert_eq!(heartbeat().send().await?.status(), StatusCode::FORBIDDEN);
    // Keep the audit destination blocked through a worker poll.
    tokio::time::sleep(std::time::Duration::from_millis(5600)).await;
    let queued: (String, chrono::DateTime<Utc>) = sqlx::query_as(
        "SELECT id, occurred_at FROM tracking_revocation_audit_outbox
         WHERE subject_user_id = $1 AND actor_user_id = $1",
    )
    .bind(&guard_id)
    .fetch_one(&db)
    .await?;
    sqlx::query("ALTER TABLE audit_logs DROP CONSTRAINT tracking_consent_fixture_reject_revoke")
        .execute(&db)
        .await?;
    assert_eq!(revoked["locationTrackingConsent"], false);
    assert!(revoked["locationTrackingConsentRevokedAt"].is_string());
    let stored = client.get(&consent).bearer_auth(&token).send().await?;
    assert_eq!(stored.status(), StatusCode::OK);
    let stored: Value = stored.json().await?;
    assert_eq!(stored["locationTrackingConsent"], false);
    assert_eq!(
        stored["locationTrackingConsentRevokedAt"],
        revoked["locationTrackingConsentRevokedAt"]
    );

    assert_eq!(grant().send().await?.status(), StatusCode::OK);
    assert_eq!(revoke().send().await?.status(), StatusCode::OK);
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        loop {
            let pending: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM tracking_revocation_audit_outbox WHERE subject_user_id = $1",
            )
            .bind(&guard_id)
            .fetch_one(&db)
            .await?;
            if pending == 0 {
                return Ok::<_, sqlx::Error>(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
    })
    .await??;
    let replayed_at: chrono::DateTime<Utc> = sqlx::query_scalar(
        "SELECT created_at FROM audit_logs WHERE id = $1 AND actor_user_id = $2",
    )
    .bind(&queued.0)
    .bind(&guard_id)
    .fetch_one(&db)
    .await?;
    assert_eq!(replayed_at, queued.1);
    let audit: Vec<String> = sqlx::query_scalar(
        "SELECT action_key FROM audit_logs
         WHERE actor_user_id = $1 AND entity_type = 'tracking_consent' AND entity_id = $1
         ORDER BY created_at",
    )
    .bind(&guard_id)
    .fetch_all(&db)
    .await?;
    assert_eq!(
        audit,
        [
            "TRACKING_CONSENT_GRANTED",
            "TRACKING_CONSENT_REVOKED",
            "TRACKING_CONSENT_GRANTED",
            "TRACKING_CONSENT_REVOKED"
        ]
    );
    Ok(())
}

#[tokio::test]
async fn shift_swaps_enforce_requester_and_recipient_scope_and_preserve_decisions(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (url, db) = connect_fixture().await?;
    let client = Client::new();
    let requester = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let target = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let other = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let requester_token = build_token("guard", &requester);
    let target_token = build_token("guard", &target);
    let other_token = build_token("guard", &other);
    let mut staff = Vec::new();
    for role in ["supervisor", "admin", "superadmin"] {
        let id = create_fixture_user(&db, role, "unused-fixture-password").await?;
        staff.push((id.clone(), build_token(role, &id)));
    }

    let shift = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO shifts (id, guard_id, start_time, end_time, client_site) VALUES ($1, $2, NOW() + INTERVAL '1 hour', NOW() + INTERVAL '2 hours', 'Fictional swap site')")
        .bind(&shift).bind(&requester).execute(&db).await?;
    let create_url = format!("{url}/api/shifts/swap-request");
    let payload = json!({"requesterId": requester, "targetId": target, "shiftId": shift, "reason": "Fictional swap reason"});
    assert_eq!(
        client
            .post(&create_url)
            .json(&payload)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .post(&create_url)
            .bearer_auth(&other_token)
            .json(&payload)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(&create_url)
            .bearer_auth(&staff[0].1)
            .json(&payload)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    let other_shift = json!({"targetId": target, "shiftId": shift});
    assert_eq!(
        client
            .post(&create_url)
            .bearer_auth(&other_token)
            .json(&other_shift)
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    let staff_target = json!({"targetId": staff[0].0, "shiftId": shift});
    assert_eq!(
        client
            .post(&create_url)
            .bearer_auth(&requester_token)
            .json(&staff_target)
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    let unrelated_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM guard_shift_swaps WHERE shift_id = $1")
            .bind(&shift)
            .fetch_one(&db)
            .await?;
    assert_eq!(unrelated_count, 0);

    let response = client
        .post(&create_url)
        .bearer_auth(&requester_token)
        .json(&payload)
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::CREATED);
    let response = response_json(response).await;
    let id = response["id"].as_str().expect("swap id");
    let list_url = format!("{url}/api/shifts/swap-requests");
    assert_eq!(
        client.get(&list_url).send().await?.status(),
        StatusCode::UNAUTHORIZED
    );
    let available = [
        (&requester_token, true),
        (&target_token, true),
        (&other_token, false),
    ];
    for (token, visible) in available
        .into_iter()
        .chain(staff.iter().map(|(_, token)| (token, true)))
    {
        let response = client.get(&list_url).bearer_auth(token).send().await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        let items = body["swapRequests"].as_array().expect("swap requests");
        assert_eq!(items.iter().any(|swap| swap["id"] == id), visible);
    }

    let respond_url = format!("{list_url}/{id}/respond");
    let accept = json!({"status": "accepted"});
    for token in [&requester_token, &other_token] {
        assert_eq!(
            client
                .patch(&respond_url)
                .bearer_auth(token)
                .json(&accept)
                .send()
                .await?
                .status(),
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        client
            .patch(&respond_url)
            .bearer_auth(&staff[1].1)
            .json(&accept)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    let initial: (String, bool) =
        sqlx::query_as("SELECT status, responded_at IS NULL FROM guard_shift_swaps WHERE id = $1")
            .bind(id)
            .fetch_one(&db)
            .await?;
    assert_eq!(initial, ("pending".to_string(), true));
    for _ in 0..2 {
        assert_eq!(
            client
                .patch(&respond_url)
                .bearer_auth(&target_token)
                .json(&accept)
                .send()
                .await?
                .status(),
            StatusCode::OK
        );
    }
    assert_eq!(
        client
            .patch(&respond_url)
            .bearer_auth(&target_token)
            .json(&json!({"status":"declined"}))
            .send()
            .await?
            .status(),
        StatusCode::CONFLICT
    );
    let actors: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT action_key, actor_user_id, metadata->>'status' FROM audit_logs WHERE entity_type = 'shift_swap' AND entity_id = $1 ORDER BY created_at",
    ).bind(id).fetch_all(&db).await?;
    assert_eq!(
        actors,
        vec![
            (
                "SHIFT_SWAP_REQUESTED".into(),
                requester.clone(),
                "pending".into()
            ),
            (
                "SHIFT_SWAP_RESPONDED".into(),
                target.clone(),
                "accepted".into()
            ),
        ]
    );
    let stored: (String, bool, String) = sqlx::query_as("SELECT g.status, g.responded_at IS NOT NULL, s.guard_id FROM guard_shift_swaps g JOIN shifts s ON s.id = g.shift_id WHERE g.id = $1")
        .bind(id).fetch_one(&db).await?;
    assert_eq!(stored, ("accepted".into(), true, requester));

    let stale = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO guard_shift_swaps (id, requester_id, target_id, shift_id) VALUES ($1, $2, $3, $4)")
        .bind(&stale).bind(&other).bind(&target).bind(&shift).execute(&db).await?;
    let stale_url = format!("{list_url}/{stale}/respond");
    assert_eq!(
        client
            .patch(&stale_url)
            .bearer_auth(&target_token)
            .json(&accept)
            .send()
            .await?
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        client
            .patch(&stale_url)
            .bearer_auth(&target_token)
            .json(&json!({"status":"declined"}))
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    Ok(())
}

#[tokio::test]
async fn operational_request_decisions_and_audits_commit_or_roll_back_together(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (url, db) = connect_fixture().await?;
    let client = Client::new();
    let guard = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let guard_token = build_token("guard", &guard);
    let supervisor = create_fixture_user(&db, "supervisor", "unused-fixture-password").await?;
    let supervisor_token = build_token("supervisor", &supervisor);
    let admin = create_fixture_user(&db, "admin", "unused-fixture-password").await?;
    let admin_token = build_token("admin", &admin);
    let superadmin = create_fixture_user(&db, "superadmin", "unused-fixture-password").await?;
    let superadmin_token = build_token("superadmin", &superadmin);
    let base = format!("{url}/api/operational-requests");
    let draft = json!({"requestType": "service", "subject": "Fictional repair", "reason": "Fixture service request"});

    sqlx::raw_sql(r#"
        CREATE OR REPLACE FUNCTION fixture_reject_request_audit() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.result = 'success' AND NEW.entity_type = 'operational-requests'
               AND EXISTS (SELECT 1 FROM users WHERE id = NEW.actor_user_id AND full_name = 'Fixture blocks request audit') THEN
                RAISE EXCEPTION 'Fixture blocks request success audit';
            END IF;
            RETURN NEW;
        END $$;
        CREATE TRIGGER fixture_reject_request_audit BEFORE INSERT ON audit_logs
        FOR EACH ROW EXECUTE FUNCTION fixture_reject_request_audit();
    "#).execute(&db).await?;
    let mark = |id: &str, blocked: bool| {
        let id = id.to_owned();
        let db = db.clone();
        async move {
            let name = if blocked {
                "Fixture blocks request audit"
            } else {
                "Fictional integration user"
            };
            sqlx::query("UPDATE users SET full_name = $1 WHERE id = $2")
                .bind(name)
                .bind(id)
                .execute(&db)
                .await
        }
    };
    mark(&guard, true).await?;
    assert_eq!(
        client
            .post(&base)
            .bearer_auth(&guard_token)
            .json(&draft)
            .send()
            .await?
            .status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let created_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM operational_requests WHERE requester_id = $1")
            .bind(&guard)
            .fetch_one(&db)
            .await?;
    assert_eq!(created_count, 0);
    mark(&guard, false).await?;

    let request = client
        .post(&base)
        .bearer_auth(&guard_token)
        .json(&draft)
        .send()
        .await?;
    assert_eq!(request.status(), StatusCode::CREATED);
    let request = response_json(request).await;
    let id = request["request"]["id"].as_str().expect("request ID");
    let decide = |action: &str, token: &str, body: &Value| {
        client
            .post(format!("{base}/{id}/{action}"))
            .bearer_auth(token)
            .json(body)
            .send()
    };
    let empty = json!({});
    assert_eq!(
        decide("approve", &supervisor_token, &empty).await?.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        decide("approve", &guard_token, &empty).await?.status(),
        StatusCode::FORBIDDEN
    );
    mark(&admin, true).await?;
    assert_eq!(
        decide("approve", &admin_token, &empty).await?.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let state: (String, bool, i64, i64) = sqlx::query_as(
        "SELECT status, reviewer_id IS NULL, (SELECT count(*) FROM operational_request_events WHERE request_id = $1), (SELECT count(*) FROM notifications WHERE related_request_id = $1 AND user_id = $2) FROM operational_requests WHERE id = $1",
    ).bind(id).bind(&guard).fetch_one(&db).await?;
    assert_eq!(state, ("pending".to_string(), true, 1, 0));
    mark(&admin, false).await?;
    assert_eq!(
        decide("start", &admin_token, &empty).await?.status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        decide("approve", &admin_token, &empty).await?.status(),
        StatusCode::OK
    );
    assert_eq!(
        decide("approve", &superadmin_token, &empty).await?.status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        decide("start", &admin_token, &empty).await?.status(),
        StatusCode::OK
    );
    assert_eq!(
        decide("complete", &superadmin_token, &empty)
            .await?
            .status(),
        StatusCode::OK
    );

    mark(&admin, true).await?;
    assert_eq!(
        decide("archive", &admin_token, &empty).await?.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let unarchived: bool =
        sqlx::query_scalar("SELECT archived_at IS NULL FROM operational_requests WHERE id = $1")
            .bind(id)
            .fetch_one(&db)
            .await?;
    assert!(unarchived);
    assert_eq!(
        decide("archive", &superadmin_token, &empty).await?.status(),
        StatusCode::OK
    );
    assert_eq!(
        decide("archive", &superadmin_token, &empty).await?.status(),
        StatusCode::CONFLICT
    );
    let actors: Vec<(String, String)> = sqlx::query_as("SELECT action_key, actor_user_id FROM audit_logs WHERE entity_id = $1 AND entity_type = 'operational-requests' AND result = 'success' ORDER BY created_at")
        .bind(id).fetch_all(&db).await?;
    assert_eq!(
        actors,
        vec![
            ("POST /api/operational-requests".to_string(), guard.clone()),
            (
                format!("POST /api/operational-requests/{id}/approve"),
                admin.clone()
            ),
            (
                format!("POST /api/operational-requests/{id}/start"),
                admin.clone()
            ),
            (
                format!("POST /api/operational-requests/{id}/complete"),
                superadmin.clone()
            ),
            (
                format!("POST /api/operational-requests/{id}/archive"),
                superadmin.clone()
            ),
        ]
    );

    let request = client
        .post(&base)
        .bearer_auth(&guard_token)
        .json(&draft)
        .send()
        .await?;
    assert_eq!(request.status(), StatusCode::CREATED);
    let request = response_json(request).await;
    let rejected = request["request"]["id"].as_str().expect("request ID");
    let reject_url = format!("{base}/{rejected}/reject");
    assert_eq!(
        client
            .post(&reject_url)
            .bearer_auth(&superadmin_token)
            .json(&empty)
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    let rejection = json!({"reason": "Fictional rejection note"});
    assert_eq!(
        client
            .post(&reject_url)
            .bearer_auth(&superadmin_token)
            .json(&rejection)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    let state: (String, String, bool) = sqlx::query_as(
        "SELECT o.status, a.actor_user_id, a.created_at = o.reviewed_at AND NOT (a.metadata ? 'reason') FROM operational_requests o JOIN audit_logs a ON a.entity_id = o.id WHERE o.id = $1 AND a.action_key = $2 AND a.result = 'success'",
    ).bind(rejected).bind(format!("POST /api/operational-requests/{rejected}/reject")).fetch_one(&db).await?;
    assert_eq!(state, ("rejected".to_string(), superadmin, true));
    Ok(())
}

#[tokio::test]
async fn personnel_update_and_delete_aliases_enforce_ownership_and_role_hierarchy(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (url, db) = connect_fixture().await?;
    let client = Client::new();
    let guard = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let guard_token = build_token("guard", &guard);
    let other_guard = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let other_guard_token = build_token("guard", &other_guard);
    let supervisor = create_fixture_user(&db, "supervisor", "unused-fixture-password").await?;
    let supervisor_token = build_token("supervisor", &supervisor);
    let admin = create_fixture_user(&db, "admin", "unused-fixture-password").await?;
    let admin_token = build_token("admin", &admin);
    let owner = create_fixture_user(&db, "superadmin", "unused-fixture-password").await?;
    let owner_token = build_token("superadmin", &owner);

    for alias in ["user", "users"] {
        let endpoint = |id: &str| format!("{url}/api/{alias}/{id}");
        let guard_url = endpoint(&guard);
        let name = format!("Fictional profile via {alias}");
        let profile = json!({
            "fullName": name, "role": "superadmin", "verified": false,
            "approvalStatus": "pending", "password": "unused-profile-field"
        });
        assert_eq!(
            client.put(&guard_url).json(&profile).send().await?.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .put(&guard_url)
                .bearer_auth(&other_guard_token)
                .json(&profile)
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .put(endpoint(&admin))
                .bearer_auth(&supervisor_token)
                .json(&profile)
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .put(endpoint(&owner))
                .bearer_auth(&admin_token)
                .json(&profile)
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .put(&guard_url)
                .bearer_auth(&guard_token)
                .json(&profile)
                .send()
                .await?
                .status(),
            StatusCode::OK
        );
        let stored: (String, String, bool, String, bool) = sqlx::query_as(
            "SELECT full_name, role, verified, approval_status, password = 'unused-fixture-password' FROM users WHERE id = $1",
        ).bind(&guard).fetch_one(&db).await?;
        assert_eq!(
            stored,
            (
                name,
                "guard".to_string(),
                true,
                "approved".to_string(),
                true
            )
        );

        assert_eq!(
            client
                .put(&guard_url)
                .bearer_auth(&supervisor_token)
                .json(&json!({"fullName": "Fictional supervised profile"}))
                .send()
                .await?
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .put(endpoint(&supervisor))
                .bearer_auth(&owner_token)
                .json(&json!({"fullName": "Fictional staff profile"}))
                .send()
                .await?
                .status(),
            StatusCode::OK
        );

        let disposable = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
        let disposable_url = endpoint(&disposable);
        assert_eq!(
            client.delete(&disposable_url).send().await?.status(),
            StatusCode::UNAUTHORIZED
        );
        for token in [&guard_token, &supervisor_token] {
            assert_eq!(
                client
                    .delete(&disposable_url)
                    .bearer_auth(token)
                    .send()
                    .await?
                    .status(),
                StatusCode::FORBIDDEN
            );
        }
        for target in [&admin, &owner] {
            assert_eq!(
                client
                    .delete(endpoint(target))
                    .bearer_auth(&admin_token)
                    .send()
                    .await?
                    .status(),
                StatusCode::FORBIDDEN
            );
        }
        let still_present: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)")
                .bind(&disposable)
                .fetch_one(&db)
                .await?;
        assert!(still_present);
        assert_eq!(
            client
                .delete(&disposable_url)
                .bearer_auth(&admin_token)
                .send()
                .await?
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .delete(&disposable_url)
                .bearer_auth(&admin_token)
                .send()
                .await?
                .status(),
            StatusCode::NOT_FOUND
        );
        let still_present: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)")
                .bind(&disposable)
                .fetch_one(&db)
                .await?;
        assert!(!still_present);
    }
    Ok(())
}

#[tokio::test]
async fn guard_approval_is_role_scoped_and_rolls_back_when_notifications_or_audit_fail(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (url, db) = connect_fixture().await?;
    let client = Client::new();
    let creator = create_fixture_user(&db, "supervisor", "unused-fixture-password").await?;
    let creator_token = build_token("supervisor", &creator);
    let guard = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let guard_token = build_token("guard", &guard);
    let admin = create_fixture_user(&db, "admin", "unused-fixture-password").await?;
    let admin_token = build_token("admin", &admin);
    let owner = create_fixture_user(&db, "superadmin", "unused-fixture-password").await?;
    let owner_token = build_token("superadmin", &owner);
    let username = format!("fictional_{}", Uuid::new_v4().simple());
    let password = format!("Fixture!A9{}", Uuid::new_v4().simple());
    let payload = json!({
        "email": format!("{username}@example.test"), "username": username, "password": password,
        "role": "guard", "fullName": "Fictional approval applicant", "phoneNumber": "09170000000",
        "licenseNumber": "Fictional license", "licenseIssuedDate": "2024-01-01T00:00:00Z",
        "licenseExpiryDate": "2030-01-01T00:00:00Z"
    });
    let create_url = format!("{url}/api/users");
    let mut elevated_payload = payload.clone();
    elevated_payload["role"] = json!("admin");
    assert_eq!(
        client
            .post(&create_url)
            .bearer_auth(&creator_token)
            .json(&elevated_payload)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(&create_url)
            .bearer_auth(&guard_token)
            .json(&payload)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    for (token, weak_password) in [
        (&creator_token, "Aa1!"),
        (&admin_token, "onlylowercaseletters"),
    ] {
        let mut weak_payload = payload.clone();
        weak_payload["password"] = json!(weak_password);
        assert_eq!(
            client
                .post(&create_url)
                .bearer_auth(token)
                .json(&weak_payload)
                .send()
                .await?
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let rejected: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE username = $1")
        .bind(&username)
        .fetch_one(&db)
        .await?;
    assert_eq!(rejected, 0);
    let response = client
        .post(&create_url)
        .bearer_auth(&creator_token)
        .json(&payload)
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = response_json(response).await;
    let applicant = body["userId"].as_str().expect("created user's ID");
    assert_eq!(body["approvalStatus"], "pending");

    let pending_url = format!("{url}/api/users/pending-approvals");
    assert_eq!(
        client.get(&pending_url).send().await?.status(),
        StatusCode::UNAUTHORIZED
    );
    let approval_url = format!("{url}/api/users/{applicant}/approval");
    let approve = json!({"action": "approve"});
    for token in [&creator_token, &guard_token] {
        assert_eq!(
            client
                .get(&pending_url)
                .bearer_auth(token)
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .put(&approval_url)
                .bearer_auth(token)
                .json(&approve)
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    for token in [&admin_token, &owner_token] {
        let response = client.get(&pending_url).bearer_auth(token).send().await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        assert!(body["users"]
            .as_array()
            .expect("pending approvals")
            .iter()
            .any(|user| user["id"] == applicant && user.get("password").is_none()));
    }
    let credentials = json!({"identifier": username, "password": password});
    let login_url = format!("{url}/api/login");
    assert_eq!(
        client
            .post(&login_url)
            .json(&credentials)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .put(&approval_url)
            .bearer_auth(&admin_token)
            .json(&json!({"action":"reject"}))
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );

    // Reject only this fictional workflow at two different points inside the transaction.
    sqlx::raw_sql(r#"
        CREATE OR REPLACE FUNCTION fixture_fail_guard_approval_notification() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.type = 'account_approval' AND EXISTS (SELECT 1 FROM users WHERE id = NEW.user_id AND full_name = 'Fixture notification failure') THEN
                RAISE EXCEPTION 'Fixture blocks approval notification';
            END IF;
            RETURN NEW;
        END $$;
        CREATE TRIGGER fixture_fail_guard_approval_notification BEFORE INSERT ON notifications
        FOR EACH ROW EXECUTE FUNCTION fixture_fail_guard_approval_notification();
        CREATE OR REPLACE FUNCTION fixture_fail_guard_approval_audit() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.result = 'success' AND NEW.action_key LIKE 'PUT /api/users/%/approval'
                AND EXISTS (SELECT 1 FROM users WHERE id = NEW.entity_id AND full_name = 'Fixture audit failure') THEN
                RAISE EXCEPTION 'Fixture blocks approval audit';
            END IF;
            RETURN NEW;
        END $$;
        CREATE TRIGGER fixture_fail_guard_approval_audit BEFORE INSERT ON audit_logs
        FOR EACH ROW EXECUTE FUNCTION fixture_fail_guard_approval_audit();
    "#).execute(&db).await?;
    for marker in ["Fixture notification failure", "Fixture audit failure"] {
        sqlx::query("UPDATE users SET full_name = $1 WHERE id = $2")
            .bind(marker)
            .bind(applicant)
            .execute(&db)
            .await?;
        assert_eq!(
            client
                .put(&approval_url)
                .bearer_auth(&admin_token)
                .json(&approve)
                .send()
                .await?
                .status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        let state: (String, Option<String>, bool, i64) = sqlx::query_as(
            "SELECT approval_status, approved_by, approval_date IS NULL, (SELECT count(*) FROM notifications WHERE type = 'account_approval' AND user_id IN ($1, $2)) FROM users WHERE id = $1",
        ).bind(applicant).bind(&creator).fetch_one(&db).await?;
        assert_eq!(state, ("pending".to_string(), None, true, 0));
    }
    sqlx::query("UPDATE users SET full_name = 'Fictional approval applicant' WHERE id = $1")
        .bind(applicant)
        .execute(&db)
        .await?;
    assert_eq!(
        client
            .put(&approval_url)
            .bearer_auth(&owner_token)
            .json(&approve)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .put(&approval_url)
            .bearer_auth(&admin_token)
            .json(&approve)
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        client
            .post(&login_url)
            .json(&credentials)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    let notifications: Vec<String> = sqlx::query_scalar(
        "SELECT user_id FROM notifications WHERE type = 'account_approval' AND user_id IN ($1, $2)",
    )
    .bind(applicant)
    .bind(&creator)
    .fetch_all(&db)
    .await?;
    assert_eq!(notifications.len(), 2);
    assert!(notifications.iter().any(|id| id == applicant) && notifications.contains(&creator));
    let audit: Vec<(String, String, bool)> = sqlx::query_as(
        "SELECT actor_user_id, metadata->>'approvalStatus', created_at = (SELECT approval_date FROM users WHERE id = $1) FROM audit_logs WHERE entity_id = $1 AND action_key = $2 AND result = 'success'",
    ).bind(applicant).bind(format!("PUT /api/users/{applicant}/approval")).fetch_all(&db).await?;
    assert_eq!(audit, vec![(owner, "approved".to_string(), true)]);
    Ok(())
}

#[tokio::test]
async fn post_check_exceptions_and_follow_up_enforce_site_scope_and_audit_integrity(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (url, db) = connect_fixture().await?;
    let client = Client::new();
    let staff = |id: &str| build_token("supervisor", id);
    let guard = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let guard_token = build_token("guard", &guard);
    let supervisor = create_fixture_user(&db, "supervisor", "unused-fixture-password").await?;
    let other = create_fixture_user(&db, "supervisor", "unused-fixture-password").await?;
    let owner_token = staff(&supervisor);
    let other_token = staff(&other);
    let admin = create_fixture_user(&db, "admin", "unused-fixture-password").await?;
    let admin_token = build_token("admin", &admin);
    let site = Uuid::new_v4().to_string();
    let shift = Uuid::new_v4().to_string();
    let missed = Uuid::new_v4().to_string();
    let pending = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO client_sites (id, name, latitude, longitude) VALUES ($1, 'Fictional exception site', 0, 0)")
        .bind(&site).execute(&db).await?;
    let settings = json!({"enabled": true, "responseMinutes": 5, "supervisorId": supervisor});
    assert_eq!(
        client
            .put(format!("{url}/api/post-checks/sites/{site}"))
            .bearer_auth(&admin_token)
            .json(&settings)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    let now: chrono::DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&db)
        .await?;
    sqlx::query("INSERT INTO shifts (id, guard_id, start_time, end_time, client_site, status) VALUES ($1, $2, $3, $4, $5, 'scheduled')")
        .bind(&shift).bind(&guard).bind(now - Duration::minutes(30)).bind(now + Duration::hours(1)).bind(&site).execute(&db).await?;
    sqlx::query("INSERT INTO post_checks (id, shift_id, guard_id, site_id, scheduled_at, sent_at, due_at, missed_at) VALUES ($1, $2, $3, $4, $5, $5, $6, $6)")
        .bind(&missed).bind(&shift).bind(&guard).bind(&site).bind(now - Duration::minutes(15)).bind(now - Duration::minutes(10)).execute(&db).await?;

    let resolve_url = format!("{url}/api/post-checks/{missed}/resolve");
    let notes = "Fictional supervisor-only notes";
    let outcome = json!({"method": "phone", "outcome": "confirmed_present", "notes": notes});
    assert_eq!(
        client
            .put(&resolve_url)
            .bearer_auth(&guard_token)
            .json(&outcome)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .put(&resolve_url)
            .bearer_auth(&other_token)
            .json(&outcome)
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    for _ in 0..2 {
        let response = client
            .put(&resolve_url)
            .bearer_auth(&owner_token)
            .json(&outcome)
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response_json(response).await["resolvedBy"], supervisor);
    }
    let different_outcome = json!({"method": "phone", "outcome": "confirmed_away"});
    assert_eq!(
        client
            .put(&resolve_url)
            .bearer_auth(&owner_token)
            .json(&different_outcome)
            .send()
            .await?
            .status(),
        StatusCode::CONFLICT
    );
    let events: Vec<(String, bool)> = sqlx::query_as("SELECT actor_user_id, metadata ? 'notes' FROM audit_logs WHERE entity_id = $1 AND action_key = 'POST_CHECK_FOLLOW_UP_RECORDED'")
        .bind(&missed).fetch_all(&db).await?;
    assert_eq!(events, vec![(supervisor.clone(), false)]);
    let response = client
        .get(format!("{url}/api/post-checks/mine"))
        .bearer_auth(&guard_token)
        .send()
        .await?;
    let body = response_json(response).await;
    let visible = body["checks"]
        .as_array()
        .expect("guard check list")
        .iter()
        .find(|item| item["id"] == missed)
        .expect("guard's missed check");
    assert_eq!(visible["outcome"], "confirmed_present");
    assert!(visible["notes"].is_null() && visible["resolvedBy"].is_null());

    let trigger = json!({"requestId": pending, "shiftId": shift, "guardId": guard, "siteId": site});
    assert_eq!(
        client
            .post(format!("{url}/api/post-checks/trigger"))
            .bearer_auth(&admin_token)
            .json(&trigger)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    let exception_url = format!("{url}/api/post-checks/exceptions");
    let exception_body = json!({"shiftId": shift, "kind": "break", "startsAt": now, "endsAt": now + Duration::minutes(10)});
    assert_eq!(
        client
            .post(&exception_url)
            .bearer_auth(&guard_token)
            .json(&exception_body)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(&exception_url)
            .bearer_auth(&other_token)
            .json(&exception_body)
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    let invalid_window = json!({"shiftId": shift, "kind": "break", "startsAt": now, "endsAt": now + Duration::hours(2)});
    assert_eq!(
        client
            .post(&exception_url)
            .bearer_auth(&owner_token)
            .json(&invalid_window)
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    let unmodified: bool =
        sqlx::query_scalar("SELECT cancelled_at IS NULL FROM post_checks WHERE id = $1")
            .bind(&pending)
            .fetch_one(&db)
            .await?;
    assert!(unmodified);

    let created = client
        .post(&exception_url)
        .bearer_auth(&owner_token)
        .json(&exception_body)
        .send()
        .await?;
    assert_eq!(created.status(), StatusCode::OK);
    let created = response_json(created).await;
    let exception = created["id"].as_str().expect("exception ID");
    let duplicate = client
        .post(&exception_url)
        .bearer_auth(&owner_token)
        .json(&exception_body)
        .send()
        .await?;
    assert_eq!(duplicate.status(), StatusCode::OK);
    assert_eq!(response_json(duplicate).await["id"], exception);
    let prompt: (bool, bool) = sqlx::query_as("SELECT COALESCE(p.cancelled_at = e.created_at, false), n.read FROM post_checks p JOIN post_check_exceptions e ON e.shift_id = p.shift_id JOIN notifications n ON n.id = p.id WHERE p.id = $1 AND e.id = $2")
        .bind(&pending).bind(exception).fetch_one(&db).await?;
    assert_eq!(prompt, (true, true));

    let revoke_url = format!("{exception_url}/{exception}");
    assert_eq!(
        client
            .delete(&revoke_url)
            .bearer_auth(&other_token)
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    for _ in 0..2 {
        assert_eq!(
            client
                .delete(&revoke_url)
                .bearer_auth(&owner_token)
                .send()
                .await?
                .status(),
            StatusCode::NO_CONTENT
        );
    }
    let audit: Vec<(String, String)> = sqlx::query_as(
        "SELECT action_key, actor_user_id FROM audit_logs WHERE entity_id = $1 ORDER BY created_at",
    )
    .bind(exception)
    .fetch_all(&db)
    .await?;
    assert_eq!(
        audit,
        vec![
            ("POST_CHECK_EXCEPTION_RECORDED".into(), supervisor.clone()),
            ("POST_CHECK_EXCEPTION_REVOKED".into(), supervisor)
        ]
    );
    let revoked: (bool, bool) = sqlx::query_as("SELECT e.revoked_at IS NOT NULL, p.cancelled_at IS NOT NULL FROM post_check_exceptions e JOIN post_checks p ON p.shift_id = e.shift_id WHERE e.id = $1 AND p.id = $2")
        .bind(exception).bind(&pending).fetch_one(&db).await?;
    assert_eq!(revoked, (true, true));
    Ok(())
}

#[tokio::test]
async fn post_check_settings_enforce_scope_and_cancel_prompts_before_auditing_disable(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (url, db) = connect_fixture().await?;
    let client = Client::new();
    let mut accounts = Vec::new();
    for role in [
        "guard",
        "guard",
        "supervisor",
        "supervisor",
        "admin",
        "superadmin",
    ] {
        let id = create_fixture_user(&db, role, "unused-fixture-password").await?;
        let token = build_token(role, &id);
        accounts.push((id, token));
    }
    let [(guard, guard_token), (_, other_guard), (supervisor, supervisor_token), (_, other_supervisor), (admin, admin_token), (superadmin, superadmin_token)] =
        accounts.as_slice()
    else {
        unreachable!("the fixture creates six accounts");
    };

    let site = Uuid::new_v4().to_string();
    let shift = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO client_sites (id, name, latitude, longitude) VALUES ($1, 'Fictional post-check site', 0, 0)")
        .bind(&site).execute(&db).await?;

    let settings_url = format!("{url}/api/post-checks/sites/{site}");
    let enabled = json!({"enabled": true, "responseMinutes": 5, "supervisorId": supervisor});
    assert_eq!(
        client
            .put(&settings_url)
            .json(&enabled)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    for token in [guard_token, supervisor_token] {
        assert_eq!(
            client
                .put(&settings_url)
                .bearer_auth(token)
                .json(&enabled)
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    let invalid = json!({"enabled": true, "responseMinutes": 31, "supervisorId": supervisor});
    assert_eq!(
        client
            .put(&settings_url)
            .bearer_auth(admin_token)
            .json(&invalid)
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM post_check_sites WHERE site_id = $1")
            .bind(&site)
            .fetch_one(&db)
            .await?;
    assert_eq!(stored, 0);
    assert_eq!(
        client
            .put(&settings_url)
            .bearer_auth(admin_token)
            .json(&enabled)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    sqlx::query("INSERT INTO shifts (id, guard_id, start_time, end_time, client_site, status) VALUES ($1, $2, clock_timestamp() - INTERVAL '5 minutes', clock_timestamp() + INTERVAL '1 hour', $3, 'scheduled')")
        .bind(&shift).bind(guard).bind(&site).execute(&db).await?;
    let first = Uuid::new_v4().to_string();
    let trigger_url = format!("{url}/api/post-checks/trigger");
    let trigger =
        |id: &str| json!({"requestId": id, "shiftId": shift, "guardId": guard, "siteId": site});
    assert_eq!(
        client
            .post(&trigger_url)
            .bearer_auth(supervisor_token)
            .json(&trigger(&first))
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    for _ in 0..2 {
        let response = client
            .post(&trigger_url)
            .bearer_auth(admin_token)
            .json(&trigger(&first))
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response_json(response).await["id"], first);
    }

    let manage_url = format!("{url}/api/post-checks/manage");
    assert_eq!(
        client
            .get(&manage_url)
            .bearer_auth(guard_token)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    for (token, visible) in [
        (supervisor_token, true),
        (other_supervisor, false),
        (admin_token, true),
        (superadmin_token, true),
    ] {
        let response = client.get(&manage_url).bearer_auth(token).send().await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        assert_eq!(
            body["checks"]
                .as_array()
                .expect("check list")
                .iter()
                .any(|check| check["id"] == first),
            visible
        );
    }
    let mine_url = format!("{url}/api/post-checks/mine");
    for (token, visible) in [(guard_token, true), (other_guard, false)] {
        let response = client.get(&mine_url).bearer_auth(token).send().await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response_json(response).await["checks"]
                .as_array()
                .expect("check list")
                .iter()
                .any(|check| check["id"] == first),
            visible
        );
    }
    assert_eq!(
        client
            .get(&mine_url)
            .bearer_auth(supervisor_token)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    let response_url = format!("{url}/api/post-checks/{first}/respond");
    assert_eq!(
        client
            .post(&response_url)
            .bearer_auth(other_guard)
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        client
            .post(&response_url)
            .bearer_auth(guard_token)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    let pending = Uuid::new_v4().to_string();
    assert_eq!(
        client
            .post(&trigger_url)
            .bearer_auth(admin_token)
            .json(&trigger(&pending))
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    // Check during the write transaction, before a scheduler tick could repair the state.
    sqlx::raw_sql(r#"
        CREATE OR REPLACE FUNCTION check_fixture_post_disable_audit() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.action_key = 'POST_CHECK_SITE_CONFIGURED' AND NEW.metadata->>'enabled' = 'false'
              AND EXISTS (SELECT 1 FROM post_checks p JOIN notifications n ON n.id = p.id
                          WHERE p.site_id = NEW.entity_id AND p.responded_at IS NULL
                            AND p.sent_at IS NOT NULL AND (p.cancelled_at IS NULL OR NOT n.read)) THEN
                RAISE EXCEPTION 'Post check cancellation must precede the disable audit';
            END IF;
            RETURN NEW;
        END $$;
        DROP TRIGGER IF EXISTS check_fixture_post_disable_audit ON audit_logs;
        CREATE TRIGGER check_fixture_post_disable_audit BEFORE INSERT ON audit_logs
        FOR EACH ROW EXECUTE FUNCTION check_fixture_post_disable_audit();
    "#).execute(&db).await?;
    let disabled = json!({"enabled": false, "responseMinutes": 5, "supervisorId": supervisor});
    assert_eq!(
        client
            .put(&settings_url)
            .bearer_auth(superadmin_token)
            .json(&disabled)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    let state: (bool, bool, bool) = sqlx::query_as(
        "SELECT NOT s.enabled, p.cancelled_at = s.updated_at, n.read FROM post_check_sites s JOIN post_checks p ON p.site_id = s.site_id JOIN notifications n ON n.id = p.id WHERE p.id = $1",
    ).bind(&pending).fetch_one(&db).await?;
    assert_eq!(state, (true, true, true));
    assert_eq!(
        client
            .post(format!("{url}/api/post-checks/{pending}/respond"))
            .bearer_auth(guard_token)
            .send()
            .await?
            .status(),
        StatusCode::CONFLICT
    );
    let settings_actors: Vec<String> = sqlx::query_scalar("SELECT actor_user_id FROM audit_logs WHERE action_key = 'POST_CHECK_SITE_CONFIGURED' AND entity_id = $1 ORDER BY created_at")
        .bind(&site).fetch_all(&db).await?;
    assert_eq!(settings_actors, vec![admin.clone(), superadmin.clone()]);
    let prompt_audits: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE action_key = 'POST_CHECK_MANUALLY_TRIGGERED' AND entity_id = $1 AND actor_user_id = $2")
        .bind(&first).bind(admin).fetch_one(&db).await?;
    assert_eq!(prompt_audits, 1);
    Ok(())
}

#[tokio::test]
async fn trip_lifecycle_validates_allocation_roles_and_completion_state(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (url, db) = connect_fixture().await?;
    let client = Client::new();
    let driver = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let suspended = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    sqlx::query("UPDATE users SET status = 'suspended' WHERE id = $1")
        .bind(&suspended)
        .execute(&db)
        .await?;
    let guard_token = build_token("guard", &driver);
    let mut staff = Vec::new();
    for role in ["supervisor", "admin", "superadmin"] {
        let id = create_fixture_user(&db, role, "unused-fixture-password").await?;
        staff.push(build_token(role, &id));
    }

    let car = Uuid::new_v4().to_string();
    let other_car = Uuid::new_v4().to_string();
    for id in [&car, &other_car] {
        sqlx::query("INSERT INTO armored_cars (id, license_plate, plate_number, vin, model, manufacturer, capacity_kg, status) VALUES ($1, $1, $1, $1, 'Fixture', 'Fixture', 1000, 'available')")
            .bind(id).execute(&db).await?;
    }
    let allocation = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO car_allocations (id, car_id, client_id, status) VALUES ($1, $2, 'fictional-client', 'active')")
        .bind(&allocation).bind(&other_car).execute(&db).await?;

    let create_url = format!("{url}/api/trips");
    let end_url = format!("{url}/api/trips/end");
    let create_body = |car: &str, driver: &str, allocation: Option<&str>| json!({"carId": car, "driverId": driver, "allocationId": allocation, "startLocation": "Fixture depot"});
    let valid_body = create_body(&other_car, &driver, Some(&allocation));
    let end_body = json!({"tripId": Uuid::new_v4().to_string(), "endLocation": "Fixture site", "distanceKm": "12.50"});
    for (route, body) in [(&create_url, &valid_body), (&end_url, &end_body)] {
        assert_eq!(
            client.post(route).json(body).send().await?.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(route)
                .bearer_auth(&guard_token)
                .json(body)
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    for invalid in [
        create_body(&car, &driver, Some(&allocation)),
        create_body(&car, &suspended, None),
    ] {
        assert_eq!(
            client
                .post(&create_url)
                .bearer_auth(&staff[0])
                .json(&invalid)
                .send()
                .await?
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let rejected: i64 = sqlx::query_scalar("SELECT count(*) FROM trips WHERE car_id IN ($1, $2)")
        .bind(&car)
        .bind(&other_car)
        .fetch_one(&db)
        .await?;
    assert_eq!(rejected, 0);
    assert_eq!(
        client
            .post(&end_url)
            .bearer_auth(&staff[0])
            .json(&end_body)
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );

    let created = client
        .post(&create_url)
        .bearer_auth(&staff[0])
        .json(&valid_body)
        .send()
        .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created = response_json(created).await;
    let trip = created["tripId"].as_str().expect("created trip ID");
    let invalid_end = json!({"tripId": trip, "endLocation": "Fixture site", "distanceKm": "NaN"});
    assert_eq!(
        client
            .post(&end_url)
            .bearer_auth(&staff[1])
            .json(&invalid_end)
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    let before: (String, bool) =
        sqlx::query_as("SELECT status, end_time IS NULL FROM trips WHERE id = $1")
            .bind(trip)
            .fetch_one(&db)
            .await?;
    assert_eq!(before, ("in_transit".to_string(), true));

    let completed = json!({"tripId": trip, "endLocation": "Fixture site", "distanceKm": "12.50"});
    let duplicate =
        json!({"tripId": trip, "endLocation": "Other fictional site", "distanceKm": "15"});
    assert_eq!(
        client
            .post(&end_url)
            .bearer_auth(&staff[1])
            .json(&completed)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(&end_url)
            .bearer_auth(&staff[2])
            .json(&duplicate)
            .send()
            .await?
            .status(),
        StatusCode::CONFLICT
    );
    let after: (String, String, String, f64, bool) = sqlx::query_as(
        "SELECT status, allocation_id, end_location, distance_km::FLOAT8, end_time >= start_time FROM trips WHERE id = $1",
    ).bind(trip).fetch_one(&db).await?;
    assert_eq!(
        after,
        (
            "completed".to_string(),
            allocation,
            "Fixture site".to_string(),
            12.5,
            true
        )
    );

    let car_history_url = format!("{url}/api/trips/car/{other_car}");
    for route in [&create_url, &car_history_url] {
        assert_eq!(
            client.get(route).send().await?.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .get(route)
                .bearer_auth(&guard_token)
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
        for token in &staff {
            let response = client.get(route).bearer_auth(token).send().await?;
            assert_eq!(response.status(), StatusCode::OK);
            let records = response_json(response).await;
            assert!(records
                .as_array()
                .expect("trip list")
                .iter()
                .any(|record| record["id"] == trip));
        }
    }
    Ok(())
}

#[tokio::test]
async fn auth_code_replacement_and_verification_share_a_single_current_record(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (url, db) = connect_fixture().await?;
    let client = Client::new();
    let user = create_fixture_user(&db, "guard", "fixture").await?;
    let email: String =
        sqlx::query_scalar("UPDATE users SET verified = FALSE WHERE id = $1 RETURNING email")
            .bind(&user)
            .fetch_one(&db)
            .await?;

    for operation in ["resend-code", "forgot-password"] {
        let first = client
            .post(format!("{url}/api/{operation}"))
            .json(&json!({ "email": email }));
        let second = client
            .post(format!("{url}/api/auth/{operation}"))
            .json(&json!({ "email": email }));
        let (first, second) = tokio::join!(first.send(), second.send());
        let first = response_json(first?.error_for_status()?).await;
        let second = response_json(second?.error_for_status()?).await;
        assert_eq!(first, second);
        assert!(first["message"]
            .as_str()
            .is_some_and(|message| message.starts_with("If the account exists")));
    }

    let reset: (i64, bool) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(BOOL_AND(LENGTH(token) = 64), FALSE)
         FROM password_reset_tokens WHERE user_id = $1 AND is_used = FALSE",
    )
    .bind(&user)
    .fetch_one(&db)
    .await?;
    assert_eq!(reset, (1, true));
    let codes: Vec<String> =
        sqlx::query_scalar("SELECT code FROM verifications WHERE user_id = $1")
            .bind(&user)
            .fetch_all(&db)
            .await?;
    assert_eq!(codes.len(), 1);

    let verify = client
        .post(format!("{url}/api/auth/verify"))
        .json(&json!({ "email": email, "code": codes[0] }))
        .send()
        .await?;
    assert_eq!(verify.status(), StatusCode::OK);
    let account: (bool, i64) = sqlx::query_as(
        "SELECT verified, (SELECT COUNT(*) FROM verifications WHERE user_id = u.id)
         FROM users u WHERE u.id = $1",
    )
    .bind(&user)
    .fetch_one(&db)
    .await?;
    assert_eq!(account, (true, 0));
    Ok(())
}

#[tokio::test]
async fn mission_status_alias_preserves_vehicle_state_and_rejects_invalid_writes(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (url, db) = connect_fixture().await?;
    let client = Client::new();
    let driver = create_fixture_user(&db, "guard", "fixture").await?;
    let staff = create_fixture_user(&db, "supervisor", "fixture").await?;
    let inactive = create_fixture_user(&db, "guard", "fixture").await?;
    sqlx::query("UPDATE users SET status = 'inactive' WHERE id = $1")
        .bind(&inactive)
        .execute(&db)
        .await?;
    let staff_token = build_token("supervisor", &staff);
    let guard_token = build_token("guard", &driver);
    let car = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO armored_cars
             (id, license_plate, plate_number, vin, model, manufacturer, capacity_kg, status)
         VALUES ($1, $1, $1, $1, 'Fixture', 'Fixture', 1000, 'in_transit')",
    )
    .bind(&car)
    .execute(&db)
    .await?;
    let first = Uuid::new_v4().to_string();
    let second = Uuid::new_v4().to_string();
    for trip in [&first, &second] {
        sqlx::query(
            "INSERT INTO trips (id, car_id, driver_id, start_time, status)
             VALUES ($1, $2, $3, NOW(), 'in_progress')",
        )
        .bind(trip)
        .bind(&car)
        .bind(&driver)
        .execute(&db)
        .await?;
    }
    let update = |trip: &str, status: &str, token: &str| {
        client
            .put(format!("{url}/api/analytics/mission-status"))
            .bearer_auth(token)
            .json(&json!({ "mission_id": trip, "status": status }))
    };
    let missing = Uuid::new_v4().to_string();
    for (trip, status, token, expected) in [
        (&first, "completed", &guard_token, StatusCode::FORBIDDEN),
        (&first, "unknown", &staff_token, StatusCode::BAD_REQUEST),
        (&missing, "completed", &staff_token, StatusCode::NOT_FOUND),
    ] {
        assert_eq!(update(trip, status, token).send().await?.status(), expected);
    }
    let assigning = client
        .post(format!("{url}/api/trip-management/assign-driver"))
        .bearer_auth(&staff_token)
        .json(&json!({ "trip_id": first, "driver_id": inactive }))
        .send()
        .await?;
    assert_eq!(assigning.status(), StatusCode::BAD_REQUEST);
    let before: (String, String) =
        sqlx::query_as("SELECT status, driver_id FROM trips WHERE id = $1")
            .bind(&first)
            .fetch_one(&db)
            .await?;
    assert_eq!(before, ("in_progress".into(), driver));

    for (trip, vehicle_status) in [(&first, "in_transit"), (&second, "available")] {
        let response = update(trip, "completed", &staff_token).send().await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response_json(response).await["success"], true);
        let saved: (String, String) = sqlx::query_as(
            "SELECT t.status, c.status FROM trips t JOIN armored_cars c ON c.id = t.car_id
             WHERE t.id = $1",
        )
        .bind(trip)
        .fetch_one(&db)
        .await?;
        assert_eq!(saved, ("completed".into(), vehicle_status.into()));
    }
    Ok(())
}

#[tokio::test]
async fn reporting_routes_enforce_staff_scope_and_attendance_ownership(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (url, db) = connect_fixture().await?;
    let client = Client::new();
    let owner = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let other = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let owner_token = build_token("guard", &owner);
    let other_token = build_token("guard", &other);
    let mut staff = Vec::new();
    for role in ["supervisor", "admin", "superadmin"] {
        let id = create_fixture_user(&db, role, "unused-fixture-password").await?;
        staff.push(build_token(role, &id));
    }

    let shift = Uuid::new_v4().to_string();
    let attendance = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO shifts (id, guard_id, start_time, end_time, client_site) VALUES ($1, $2, CURRENT_TIMESTAMP - INTERVAL '2 hours', CURRENT_TIMESTAMP + INTERVAL '2 hours', 'Fictional reporting site')",
    ).bind(&shift).bind(&owner).execute(&db).await?;
    sqlx::query(
        "INSERT INTO attendance (id, guard_id, shift_id, check_in_time, status) VALUES ($1, $2, $3, CURRENT_TIMESTAMP - INTERVAL '2 hours', 'checked_in')",
    ).bind(&attendance).bind(&owner).bind(&shift).execute(&db).await?;

    let detail = format!("{url}/api/attendance/{owner}");
    assert_eq!(
        client
            .get(&detail)
            .bearer_auth(other_token)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    for token in std::iter::once(&owner_token).chain(staff.iter()) {
        let response = client.get(&detail).bearer_auth(token).send().await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        assert_eq!(body["total"], 1);
        assert_eq!(body["attendance"][0]["id"], attendance);
    }

    for path in [
        "/api/analytics",
        "/api/analytics/trends",
        "/api/analytics/guard-reliability",
        "/api/analytics/guard-performance-report",
        "/api/analytics/evaluations",
        "/api/attendance/dtr",
    ] {
        let endpoint = format!("{url}{path}");
        assert_eq!(
            client.get(&endpoint).send().await?.status(),
            StatusCode::UNAUTHORIZED,
            "{path}"
        );
        assert_eq!(
            client
                .get(&endpoint)
                .bearer_auth(&owner_token)
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN,
            "{path}"
        );
        for token in &staff {
            let response = client.get(&endpoint).bearer_auth(token).send().await?;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            let body = response_json(response).await;
            assert!(body.is_object() || body.is_array(), "{path}");
        }
    }
    let dtr = format!("{url}/api/attendance/dtr");
    let filtered = client
        .get(&dtr)
        .query(&[("guardId", &owner)])
        .bearer_auth(&staff[0])
        .send()
        .await?;
    assert_eq!(filtered.status(), StatusCode::OK);
    let filtered = response_json(filtered).await;
    assert_eq!(filtered["total"], 1);
    assert_eq!(filtered["items"][0]["attendanceId"], attendance);
    assert_eq!(filtered["items"][0]["guardId"], owner);

    // A single Manila day crosses UTC dates. Include midnight at its start and
    // the final second, while excluding both neighboring dates.
    for timestamp in [
        "2020-02-27T15:59:59Z",
        "2020-02-27T16:00:00Z",
        "2020-02-28T15:59:59Z",
        "2020-02-28T16:00:00Z",
    ] {
        sqlx::query(
            "INSERT INTO shifts (id, guard_id, start_time, end_time, client_site)
             VALUES ($1, $2, $3::text::timestamptz, $3::text::timestamptz + INTERVAL '1 second', 'Reporting fixture')",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&owner)
        .bind(timestamp)
        .execute(&db)
        .await?;
        sqlx::query(
            "INSERT INTO client_evaluations (id, guard_id, evaluator_name, rating, created_at)
             VALUES ($1, $2, 'Reporting fixture', 4, $3::text::timestamptz)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&owner)
        .bind(timestamp)
        .execute(&db)
        .await?;
    }
    let report = client
        .get(format!("{url}/api/analytics?from=2020-02-28&to=2020-02-28"))
        .bearer_auth(&staff[0])
        .send()
        .await?;
    assert_eq!(report.status(), StatusCode::OK);
    let report = response_json(report).await;
    assert_eq!(
        report["period"],
        json!({ "from": "2020-02-28", "to": "2020-02-28" })
    );
    assert_eq!(report["attendance_analytics"]["period_days"], 1);
    assert_eq!(report["attendance_analytics"]["total_scheduled_shifts"], 2);
    assert_eq!(report["attendance_trend"][0]["date"], "2020-02-28");
    assert_eq!(report["evaluation_analytics"]["period_days"], 1);
    assert_eq!(report["evaluation_analytics"]["total_evaluations"], 2);
    assert_eq!(
        report["evaluation_analytics"]["rating_distribution"][3]["count"],
        2
    );
    assert_eq!(report["evaluation_trend"][0]["date"], "2020-02-28");

    for path in [
        "/api/attendance/dtr?from=invalid-date",
        "/api/analytics/guard-performance-report?from=invalid-date",
        "/api/analytics?from=2020-02-28",
        "/api/analytics?from=2020-02-29&to=2020-02-28",
    ] {
        assert_eq!(
            client
                .get(format!("{url}{path}"))
                .bearer_auth(&staff[0])
                .send()
                .await?
                .status(),
            StatusCode::BAD_REQUEST,
            "{path}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn profile_photo_aliases_protect_writes_and_validate_media_type(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (url, db) = connect_fixture().await?;
    let client = Client::new();
    let owner = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let other = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let owner_token = build_token("guard", &owner);
    let other_token = build_token("guard", &other);
    let photo = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGMQMgn7DwAClAGcHVtGXwAAAABJRU5ErkJggg==";
    let stored = || async {
        sqlx::query_scalar::<_, Option<String>>("SELECT profile_photo FROM users WHERE id = $1")
            .bind(&owner)
            .fetch_one(&db)
            .await
    };

    for prefix in ["user", "users"] {
        let endpoint = format!("{url}/api/{prefix}/{owner}/profile-photo");
        let put = |token: &str, data: &str| {
            client
                .put(&endpoint)
                .bearer_auth(token)
                .json(&json!({"profilePhoto": data}))
        };
        let remove = |token: &str| client.delete(&endpoint).bearer_auth(token);
        assert_eq!(
            put(&other_token, photo).send().await?.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            put(&owner_token, "data:text/plain;base64,SGVsbG8=")
                .send()
                .await?
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert!(stored().await?.is_none());
        assert_eq!(
            put(&owner_token, "data:image/png;base64,SGVsbG8=")
                .send()
                .await?
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert!(stored().await?.is_none());
        let padded = format!(
            "{}{}",
            json!({"profilePhoto": photo}),
            " ".repeat(1024 * 1024)
        );
        assert_eq!(
            client
                .put(&endpoint)
                .bearer_auth(&owner_token)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(padded)
                .send()
                .await?
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            remove(&other_token).send().await?.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(stored().await?.as_deref(), Some(photo));
        assert_eq!(remove(&owner_token).send().await?.status(), StatusCode::OK);
        assert!(stored().await?.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn profile_and_directory_reads_keep_role_boundaries_and_omit_credentials(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (url, db) = connect_fixture().await?;
    let client = Client::new();
    let owner = create_fixture_user(&db, "guard", "fictional-profile-marker").await?;
    let other = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let inactive = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    sqlx::query("UPDATE users SET status = 'inactive' WHERE id = $1")
        .bind(&inactive)
        .execute(&db)
        .await?;
    let owner_token = build_token("guard", &owner);
    let other_token = build_token("guard", &other);
    let mut staff_tokens = Vec::new();
    for role in ["supervisor", "admin", "superadmin"] {
        let id = create_fixture_user(&db, role, "unused-fixture-password").await?;
        staff_tokens.push(build_token(role, &id));
    }

    let check_profile = |profile: &Value| {
        assert_eq!(profile["id"], owner);
        assert_eq!(profile["role"], "guard");
        assert_eq!(profile["full_name"], "Fictional integration user");
        assert_eq!(profile["status"], "active");
        assert!(profile.get("last_activity_at").is_some());
        assert!(profile.get("password").is_none());
        assert!(!profile.to_string().contains("fictional-profile-marker"));
    };
    for path in [
        format!("{url}/api/user/{owner}"),
        format!("{url}/api/users/{owner}"),
    ] {
        assert_eq!(
            client
                .get(&path)
                .bearer_auth(&other_token)
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
        for token in std::iter::once(&owner_token).chain(staff_tokens.iter()) {
            let response = client.get(&path).bearer_auth(token).send().await?;
            assert_eq!(response.status(), StatusCode::OK);
            check_profile(&response_json(response).await);
        }
    }

    for (path, paginated) in [
        (format!("{url}/api/users?pageSize=200"), true),
        (format!("{url}/api/guards"), false),
    ] {
        assert_eq!(
            client
                .get(&path)
                .bearer_auth(&owner_token)
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
        for token in &staff_tokens {
            let response = client.get(&path).bearer_auth(token).send().await?;
            assert_eq!(response.status(), StatusCode::OK);
            let data = response_json(response).await;
            let entries = if paginated { &data["users"] } else { &data };
            let entries = entries
                .as_array()
                .ok_or("missing profile directory entries")?;
            assert!(entries
                .iter()
                .all(|profile| profile.get("password").is_none()));
            let own_profile = entries
                .iter()
                .find(|profile| profile["id"] == owner)
                .ok_or("missing fixture profile")?;
            check_profile(own_profile);
            let inactive_profile = entries
                .iter()
                .find(|profile| profile["id"] == inactive)
                .ok_or("missing inactive fixture profile")?;
            assert_eq!(inactive_profile["status"], "inactive");
        }
    }
    Ok(())
}

#[tokio::test]
async fn merit_evaluations_require_matching_assignments_and_protect_guard_history(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (url, db) = connect_fixture().await?;
    let client = Client::new();
    let owner = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let other = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let supervisor = create_fixture_user(&db, "supervisor", "unused-fixture-password").await?;
    let owner_token = build_token("guard", &owner);
    let other_token = build_token("guard", &other);
    let supervisor_token = build_token("supervisor", &supervisor);

    let vehicle = Uuid::new_v4().to_string();
    let vehicle_label = Uuid::new_v4().simple().to_string();
    sqlx::query(
        "INSERT INTO armored_cars (id, license_plate, plate_number, vin, model, manufacturer, capacity_kg) VALUES ($1, $2, $2, $2, 'Fixture', 'Fixture', 1000)",
    )
    .bind(&vehicle)
    .bind(&vehicle_label[..16])
    .execute(&db)
    .await?;
    let assigned_mission = Uuid::new_v4().to_string();
    let unrelated_mission = Uuid::new_v4().to_string();
    let driven_mission = Uuid::new_v4().to_string();
    for (mission, driver) in [
        (&assigned_mission, &supervisor),
        (&unrelated_mission, &other),
        (&driven_mission, &owner),
    ] {
        sqlx::query(
            "INSERT INTO trips (id, car_id, driver_id, start_time, status) VALUES ($1, $2, $3, CURRENT_TIMESTAMP, 'completed')",
        )
        .bind(mission)
        .bind(&vehicle)
        .bind(driver)
        .execute(&db)
        .await?;
    }
    let owner_shift = Uuid::new_v4().to_string();
    let other_shift = Uuid::new_v4().to_string();
    for (id, guard, mission) in [
        (&owner_shift, &owner, &assigned_mission),
        (&other_shift, &other, &unrelated_mission),
    ] {
        sqlx::query(
            "INSERT INTO shifts (id, guard_id, start_time, end_time, client_site, trip_id) VALUES ($1, $2, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP + INTERVAL '1 hour', 'Fixture', $3)",
        )
        .bind(id)
        .bind(guard)
        .bind(mission)
        .execute(&db)
        .await?;
    }

    let submit = |token: &str, shift: Option<&str>, mission: Option<&str>| {
        client
            .post(format!("{url}/api/merit/evaluations/submit"))
            .bearer_auth(token)
            .json(&json!({
                "guardId": owner, "shiftId": shift, "missionId": mission, "rating": 4,
                "evaluatorName": "Fictional body claim", "evaluatorRole": "superadmin"
            }))
    };
    assert_eq!(
        submit(&owner_token, None, None).send().await?.status(),
        StatusCode::FORBIDDEN
    );
    for (shift, mission) in [
        (Some(other_shift.as_str()), None),
        (None, Some(unrelated_mission.as_str())),
        (Some(owner_shift.as_str()), Some(driven_mission.as_str())),
    ] {
        assert_eq!(
            submit(&supervisor_token, shift, mission)
                .send()
                .await?
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let stored_count =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM client_evaluations WHERE guard_id = $1")
            .bind(&owner)
            .fetch_one(&db)
            .await?;
    assert_eq!(stored_count, 0);
    for (shift, mission) in [
        (Some(owner_shift.as_str()), Some(assigned_mission.as_str())),
        (None, Some(driven_mission.as_str())),
        (None, None),
    ] {
        assert_eq!(
            submit(&supervisor_token, shift, mission)
                .send()
                .await?
                .status(),
            StatusCode::CREATED
        );
    }
    let saved = sqlx::query_as::<_, (String, String)>(
        "SELECT evaluator_name, evaluator_role FROM client_evaluations WHERE guard_id = $1 AND shift_id = $2 AND mission_id = $3",
    )
    .bind(&owner).bind(&owner_shift).bind(&assigned_mission).fetch_one(&db).await?;
    assert_eq!(
        saved,
        ("Fictional integration user".into(), "supervisor".into())
    );

    let evaluations = format!("{url}/api/merit/evaluations/{owner}");
    assert_eq!(
        client
            .get(&evaluations)
            .bearer_auth(&other_token)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    for token in [&owner_token, &supervisor_token] {
        let response = client.get(&evaluations).bearer_auth(token).send().await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response_json(response).await["total"], 3);
    }
    let history = format!("{url}/api/merit/history/{owner}?category=evaluations");
    assert_eq!(
        client
            .get(&history)
            .bearer_auth(owner_token)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get(&history)
            .bearer_auth(supervisor_token)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    Ok(())
}

#[tokio::test]
async fn incident_visibility_and_audit_writes_follow_role_and_transaction_boundaries(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (url, db) = connect_fixture().await?;
    let client = Client::new();
    let owner = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let other = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let supervisor = create_fixture_user(&db, "supervisor", "unused-fixture-password").await?;
    let owner_token = build_token("guard", &owner);
    let other_token = build_token("guard", &other);
    let supervisor_token = build_token("supervisor", &supervisor);
    let incidents = format!("{url}/api/incidents");
    let create = |priority| {
        client
            .post(&incidents)
            .bearer_auth(&owner_token)
            .json(&json!({
                "title": "Fictional incident", "description": "Fictional description",
                "location": "Fictional site", "priority": priority
            }))
    };
    let created = create("medium").send().await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created = response_json(created).await;
    let id = created["incidentId"]
        .as_str()
        .ok_or("missing fixture incident id")?;

    for path in [incidents.clone(), format!("{incidents}/active")] {
        for (token, visible) in [
            (&owner_token, true),
            (&other_token, false),
            (&supervisor_token, true),
        ] {
            let response = client.get(&path).bearer_auth(token).send().await?;
            assert_eq!(response.status(), StatusCode::OK);
            let data = response_json(response).await;
            let listed = data["incidents"]
                .as_array()
                .ok_or("missing fixture incidents")?;
            assert_eq!(listed.iter().any(|entry| entry["id"] == id), visible);
        }
    }
    let update = |token: &str, status: &str| {
        client
            .patch(format!("{incidents}/{id}/status"))
            .bearer_auth(token)
            .json(&json!({ "status": status }))
    };
    assert_eq!(
        update(&other_token, "investigating").send().await?.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        update(&supervisor_token, "unknown").send().await?.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        update(&supervisor_token, "investigating")
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    // Trigger a database rejection of successful audit inserts in this isolated fixture only.
    sqlx::query(
        r#"ALTER TABLE audit_logs ADD CONSTRAINT incident_fixture_reject_audit
           CHECK (entity_type <> 'incidents' OR result <> 'success' OR
                  COALESCE(metadata->>'priority', '') <> 'critical' AND
                  COALESCE(metadata->>'incidentStatus', '') <> 'resolved') NOT VALID"#,
    )
    .execute(&db)
    .await?;
    let rejected_create = create("critical").send().await;
    let rejected_update = update(&supervisor_token, "resolved").send().await;
    sqlx::query("ALTER TABLE audit_logs DROP CONSTRAINT incident_fixture_reject_audit")
        .execute(&db)
        .await?;
    assert_eq!(rejected_create?.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(rejected_update?.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let state = sqlx::query_as::<_, (String, i64)>(
        "SELECT status, (SELECT COUNT(*) FROM incidents WHERE reported_by = $2) FROM incidents WHERE id = $1",
    )
    .bind(id)
    .bind(&owner)
    .fetch_one(&db)
    .await?;
    assert_eq!(state, ("investigating".into(), 1));
    let audit_rows = sqlx::query_as::<_, (String, String, Value)>(
        "SELECT actor_user_id, action_key, metadata FROM audit_logs WHERE entity_type = 'incidents' AND entity_id = $1 AND result = 'success' ORDER BY created_at",
    )
    .bind(id)
    .fetch_all(&db)
    .await?;
    assert_eq!(
        audit_rows,
        [
            (
                owner,
                "POST /api/incidents".into(),
                json!({"status": 201, "priority": "medium"})
            ),
            (
                supervisor,
                format!("PATCH /api/incidents/{id}/status"),
                json!({"status": 200, "previousStatus": "open", "incidentStatus": "investigating"})
            ),
        ]
    );
    Ok(())
}

#[tokio::test]
async fn support_tickets_and_feedback_enforce_recipient_and_reviewer_roles(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (url, db) = connect_fixture().await?;
    let client = Client::new();
    let owner = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let other = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let supervisor = create_fixture_user(&db, "supervisor", "unused-fixture-password").await?;
    let admin = create_fixture_user(&db, "admin", "unused-fixture-password").await?;
    let superadmin = create_fixture_user(&db, "superadmin", "unused-fixture-password").await?;
    let owner_token = build_token("guard", &owner);
    let other_token = build_token("guard", &other);
    let supervisor_token = build_token("supervisor", &supervisor);
    let admin_token = build_token("admin", &admin);
    let superadmin_token = build_token("superadmin", &superadmin);

    let ticket_path = format!("{url}/api/support-tickets");
    let create = |token: &str| {
        client.post(&ticket_path).bearer_auth(token).json(&json!({
            "guardId": owner, "subject": "Fictional support question", "message": "Fixture data"
        }))
    };
    assert_eq!(
        create(&other_token).send().await?.status(),
        StatusCode::FORBIDDEN
    );
    let count =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM support_tickets WHERE guard_id = $1")
            .bind(&owner)
            .fetch_one(&db)
            .await?;
    assert_eq!(count, 0);
    let created = create(&owner_token).send().await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let ticket_id = response_json(created).await["ticketId"]
        .as_str()
        .expect("created ticket ID")
        .to_owned();
    let tickets = |token: &str| {
        client
            .get(format!("{ticket_path}/{owner}"))
            .bearer_auth(token)
    };
    assert_eq!(
        tickets(&other_token).send().await?.status(),
        StatusCode::FORBIDDEN
    );
    for token in [&owner_token, &supervisor_token] {
        let response = tickets(token).send().await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response_json(response).await["total"], 1);
    }

    let queue = |token: &str| client.get(&ticket_path).bearer_auth(token);
    assert_eq!(
        queue(&owner_token).send().await?.status(),
        StatusCode::FORBIDDEN
    );
    for token in [&supervisor_token, &admin_token, &superadmin_token] {
        let response = queue(token)
            .query(&[
                ("owner_id", owner.as_str()),
                ("status", "open"),
                ("page", "1"),
                ("page_size", "1"),
            ])
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        assert_eq!(body["total"], 1);
        assert_eq!(body["items"][0]["id"], ticket_id);
        assert!(body["items"][0]["requester_name"]
            .as_str()
            .is_some_and(|name| !name.is_empty()));
    }
    let update = |token: &str, status| {
        client
            .patch(format!("{ticket_path}/{ticket_id}/status"))
            .bearer_auth(token)
            .json(&json!({ "status": status }))
    };
    assert_eq!(
        update(&owner_token, "resolved").send().await?.status(),
        StatusCode::FORBIDDEN
    );
    let started = update(&supervisor_token, "in_progress").send().await?;
    assert_eq!(started.status(), StatusCode::OK);
    assert_eq!(response_json(started).await["status"], "in_progress");
    let resolved = update(&admin_token, "resolved").send().await?;
    assert_eq!(resolved.status(), StatusCode::OK);
    let resolved = response_json(resolved).await;
    assert_eq!(resolved["status"], "resolved");
    let retry = update(&superadmin_token, "resolved").send().await?;
    assert_eq!(retry.status(), StatusCode::OK);
    assert_eq!(
        response_json(retry).await["updated_at"],
        resolved["updated_at"]
    );
    assert_eq!(
        update(&admin_token, "in_progress").send().await?.status(),
        StatusCode::CONFLICT
    );
    let personal = response_json(tickets(&owner_token).send().await?).await;
    assert_eq!(personal["tickets"][0]["status"], "resolved");

    let feedback_path = format!("{url}/api/feedback");
    let feedback = |rating| {
        client
            .post(&feedback_path)
            .bearer_auth(&owner_token)
            .json(&json!({ "rating": rating, "comments": "Fictional feedback", "user_id": other }))
    };
    assert_eq!(feedback(6).send().await?.status(), StatusCode::BAD_REQUEST);
    let submitted = feedback(4).send().await?;
    assert_eq!(submitted.status(), StatusCode::OK);
    assert_eq!(response_json(submitted).await["user_id"], owner);
    assert_eq!(feedback(5).send().await?.status(), StatusCode::CONFLICT);
    let stored = sqlx::query_as::<_, (String, i32)>(
        "SELECT user_id, rating FROM feedback WHERE user_id IN ($1, $2)",
    )
    .bind(&owner)
    .bind(&other)
    .fetch_all(&db)
    .await?;
    assert_eq!(stored, [(owner.clone(), 4)]);
    for (token, submitted) in [(&owner_token, true), (&other_token, false)] {
        let status = client
            .get(format!("{feedback_path}/status"))
            .bearer_auth(token)
            .send()
            .await?;
        assert_eq!(status.status(), StatusCode::OK);
        assert_eq!(response_json(status).await["has_submitted"], submitted);
    }
    for token in [&owner_token, &supervisor_token, &admin_token] {
        assert_eq!(
            client
                .get(&feedback_path)
                .bearer_auth(token)
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        client
            .get(&feedback_path)
            .bearer_auth(superadmin_token)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    Ok(())
}

#[tokio::test]
async fn operational_request_context_and_mutation_follow_requester_scope(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (url, db) = connect_fixture().await?;
    let client = Client::new();
    let owner = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let other = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let administrator = create_fixture_user(&db, "admin", "unused-fixture-password").await?;
    let owner_token = build_token("guard", &owner);
    let other_token = build_token("guard", &other);
    let administrator_token = build_token("admin", &administrator);

    let mut contexts = Vec::new();
    for guard in [&owner, &owner, &other] {
        let site_id = Uuid::new_v4().to_string();
        let shift_id = Uuid::new_v4().to_string();
        let site_name = format!("Fictional fixture site {site_id}");
        sqlx::query(
            "INSERT INTO client_sites (id, name, latitude, longitude) VALUES ($1, $2, 0, 0)",
        )
        .bind(&site_id)
        .bind(&site_name)
        .execute(&db)
        .await?;
        sqlx::query(
            "INSERT INTO shifts (id, guard_id, start_time, end_time, client_site) VALUES ($1, $2, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP + INTERVAL '1 hour', $3)",
        )
        .bind(&shift_id)
        .bind(guard)
        .bind(&site_name)
        .execute(&db)
        .await?;
        contexts.push((site_id, shift_id));
    }

    let create = |shift: Option<&str>, site: Option<&str>| {
        client
            .post(format!("{url}/api/operational-requests"))
            .bearer_auth(&owner_token)
            .json(&json!({
                "requestType": "service", "subject": "Fictional shift inquiry",
                "reason": "Fixture service request", "shiftId": shift, "clientSiteId": site
            }))
    };
    for (shift, site, expected) in [
        (Some(contexts[2].1.as_str()), None, StatusCode::NOT_FOUND),
        (None, Some(contexts[2].0.as_str()), StatusCode::NOT_FOUND),
        (
            Some(contexts[0].1.as_str()),
            Some(contexts[1].0.as_str()),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(create(shift, site).send().await?.status(), expected);
    }
    let counts = sqlx::query_as::<_, (i64, i64)>(
        "SELECT (SELECT COUNT(*) FROM operational_requests WHERE requester_id = $1), (SELECT COUNT(*) FROM operational_request_events WHERE actor_user_id = $1)",
    )
    .bind(&owner)
    .fetch_one(&db)
    .await?;
    assert_eq!(counts, (0, 0));

    let created = create(Some(&contexts[0].1), Some(&contexts[0].0))
        .send()
        .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created = response_json(created).await;
    let id = created["request"]["id"]
        .as_str()
        .ok_or("missing request id")?;
    assert_eq!(created["request"]["shiftId"], contexts[0].1);
    assert_eq!(created["request"]["clientSiteId"], contexts[0].0);

    let duplicate_site = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO client_sites (id, name, latitude, longitude) SELECT $1, name, latitude, longitude FROM client_sites WHERE id = $2",
    )
    .bind(&duplicate_site)
    .bind(&contexts[0].0)
    .execute(&db)
    .await?;
    assert_eq!(
        create(Some(&contexts[0].1), Some(&duplicate_site))
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );

    let item = format!("{url}/api/operational-requests/{id}");
    for path in [item.clone(), format!("{item}/events")] {
        assert_eq!(
            client
                .get(&path)
                .bearer_auth(&other_token)
                .send()
                .await?
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            client
                .get(&path)
                .bearer_auth(&owner_token)
                .send()
                .await?
                .status(),
            StatusCode::OK
        );
    }
    let other_list = response_json(
        client
            .get(format!("{url}/api/operational-requests"))
            .bearer_auth(&other_token)
            .send()
            .await?,
    )
    .await;
    assert_eq!(other_list["total"], 0);
    assert_eq!(
        client
            .post(format!("{item}/cancel"))
            .bearer_auth(&other_token)
            .json(&json!({}))
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    let correction = client
        .post(format!("{item}/return-for-correction"))
        .bearer_auth(administrator_token)
        .json(&json!({ "reason": "Please add the fixture details" }))
        .send()
        .await?;
    assert_eq!(correction.status(), StatusCode::OK);

    let resubmit =
        |token: &str| {
            client.post(format!("{item}/resubmit")).bearer_auth(token)
        .json(&json!({ "subject": "Updated fixture inquiry", "reason": "Added fixture details" }))
        };
    assert_eq!(
        resubmit(&other_token).send().await?.status(),
        StatusCode::NOT_FOUND
    );
    let before = sqlx::query_as::<_, (String, i64)>(
        "SELECT status, (SELECT COUNT(*) FROM operational_request_events WHERE request_id = $1) FROM operational_requests WHERE id = $1",
    ).bind(id).fetch_one(&db).await?;
    assert_eq!(before, ("needs_correction".into(), 2));
    assert_eq!(
        resubmit(&owner_token).send().await?.status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{item}/cancel"))
            .bearer_auth(owner_token)
            .json(&json!({}))
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    let after = sqlx::query_as::<_, (String, i64)>(
        "SELECT status, (SELECT COUNT(*) FROM operational_request_events WHERE request_id = $1) FROM operational_requests WHERE id = $1",
    ).bind(id).fetch_one(&db).await?;
    assert_eq!(after, ("cancelled".into(), 4));
    Ok(())
}

#[tokio::test]
async fn notification_inbox_preserves_recipient_state_across_role_boundaries(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (url, db) = connect_fixture().await?;
    let client = Client::new();
    let owner = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let other = create_fixture_user(&db, "guard", "unused-fixture-password").await?;
    let supervisor = create_fixture_user(&db, "supervisor", "unused-fixture-password").await?;
    let owner_token = build_token("guard", &owner);
    let other_token = build_token("guard", &other);
    let supervisor_token = build_token("supervisor", &supervisor);
    let payload = json!({
        "userId": owner,
        "title": "Fixture notification",
        "message": "A fictional inbox item",
        "type": "info"
    });
    let create = |token: &str| {
        client
            .post(format!("{url}/api/notifications"))
            .bearer_auth(token)
            .json(&payload)
    };
    assert_eq!(
        create(&other_token).send().await?.status(),
        StatusCode::FORBIDDEN
    );
    let created = create(&supervisor_token).send().await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let notification = response_json(created).await;
    let id = notification["notificationId"]
        .as_str()
        .ok_or("missing notification id")?;

    let inbox = format!("{url}/api/users/{owner}/notifications");
    for path in [inbox.clone(), format!("{inbox}/unread-count")] {
        assert_eq!(
            client
                .get(&path)
                .bearer_auth(&other_token)
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .get(&path)
                .bearer_auth(&owner_token)
                .send()
                .await?
                .status(),
            StatusCode::OK
        );
    }
    let item = format!("{url}/api/notifications/{id}");
    let read_status = || async {
        sqlx::query_scalar::<_, bool>("SELECT read FROM notifications WHERE id = $1")
            .bind(id)
            .fetch_one(&db)
            .await
    };
    assert!(!read_status().await?);
    for (path, expected_read) in [
        (format!("{item}/read"), true),
        (format!("{item}/unread"), false),
        (format!("{inbox}/mark-all-read"), true),
        (format!("{inbox}/mark-all-unread"), false),
    ] {
        let send = |token: &str| client.put(&path).bearer_auth(token);
        assert_eq!(
            send(&other_token).send().await?.status(),
            StatusCode::FORBIDDEN
        );
        assert_ne!(read_status().await?, expected_read);
        assert_eq!(send(&owner_token).send().await?.status(), StatusCode::OK);
        assert_eq!(read_status().await?, expected_read);
    }

    assert_eq!(
        client
            .delete(item)
            .bearer_auth(other_token)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert!(!read_status().await?);
    sqlx::query(
        "INSERT INTO notifications (id, user_id, title, message, type, read, created_at)
         SELECT md5($1::text || serial), $1, 'Older fixture item', 'Fictional inbox history',
                'info', false, NOW() - INTERVAL '1 day'
         FROM generate_series(1, 51) serial",
    )
    .bind(&owner)
    .execute(&db)
    .await?;

    let receive = |cursor: Option<&str>| {
        let request = client.get(&inbox).bearer_auth(&owner_token);
        match cursor {
            Some(cursor) => request.query(&[("pageSize", "50"), ("cursor", cursor)]),
            None => request.query(&[("pageSize", "50")]),
        }
    };
    let first = response_json(receive(None).send().await?.error_for_status()?).await;
    let cursor = first["nextCursor"].as_str().ok_or("missing cursor")?;
    let second = response_json(receive(Some(cursor)).send().await?.error_for_status()?).await;
    let first_items = first["notifications"].as_array().ok_or("missing page")?;
    let second_items = second["notifications"].as_array().ok_or("missing tail")?;
    assert_eq!(first_items.len(), 50);
    assert_eq!(second_items.len(), 2);
    assert!(second["nextCursor"].is_null());
    let unique: std::collections::HashSet<_> = first_items
        .iter()
        .chain(second_items)
        .map(|notification| notification["id"].as_str().expect("notification id"))
        .collect();
    assert_eq!(unique.len(), 52);
    assert_eq!(first["unreadCount"], 52);
    assert_eq!(second["unreadCount"], first["unreadCount"]);

    let preview = response_json(
        client
            .get(&inbox)
            .bearer_auth(&owner_token)
            .send()
            .await?
            .error_for_status()?,
    )
    .await;
    assert_eq!(preview["notifications"].as_array().map(Vec::len), Some(50));
    assert!(preview.get("nextCursor").is_none());
    Ok(())
}

#[tokio::test]
async fn web_push_registration_is_recipient_owned_and_provider_scoped(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (url, db) = connect_fixture().await?;
    let client = Client::new();
    let mut accounts = Vec::new();
    for role in ["guard", "supervisor", "admin", "superadmin"] {
        let id = create_fixture_user(&db, role, "unused-fixture-password").await?;
        let token = build_token(role, &id);
        accounts.push((id, token));
    }
    let register = |token: &str, recipient: &str, endpoint: &str| {
        client
            .post(format!("{url}/api/notifications/push-subscribe"))
            .bearer_auth(token)
            .json(&json!({
                "userId": recipient,
                "subscription": {
                    "endpoint": endpoint,
                    "keys": { "p256dh": "fixture-public-key", "auth": "fixture-auth" }
                }
            }))
    };

    let supported_endpoint = format!("https://fcm.googleapis.com/wp/{}", Uuid::new_v4());
    for (index, (id, token)) in accounts.iter().enumerate() {
        let other = &accounts[(index + 1) % accounts.len()].0;
        assert_eq!(
            register(token, other, &supported_endpoint)
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            register(token, id, "https://example.test/push/fixture")
                .send()
                .await?
                .status(),
            StatusCode::BAD_REQUEST
        );
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM push_subscriptions WHERE user_id = $1 OR user_id = $2",
        )
        .bind(id)
        .bind(other)
        .fetch_one(&db)
        .await?;
        assert_eq!(count, 0);
    }

    for (id, token) in &accounts {
        let endpoint = format!("{supported_endpoint}/{id}");
        for _ in 0..2 {
            assert_eq!(
                register(token, id, &endpoint).send().await?.status(),
                StatusCode::CREATED
            );
        }
        let stored = sqlx::query_scalar::<_, String>(
            "SELECT endpoint FROM push_subscriptions WHERE user_id = $1",
        )
        .bind(id)
        .fetch_all(&db)
        .await?;
        assert_eq!(stored, [endpoint]);
    }
    Ok(())
}

#[tokio::test]
async fn client_site_setup_and_edits_require_staff_and_preserve_rejected_state(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (base_url, db) = connect_fixture().await?;
    let supervisor_id = create_fixture_user(&db, "supervisor", "fixture-only").await?;
    let guard_id = create_fixture_user(&db, "guard", "fixture-only").await?;
    let supervisor = build_token("supervisor", &supervisor_id);
    let guard = build_token("guard", &guard_id);
    let client = Client::new();
    let sites = format!("{base_url}/api/tracking/client-sites");
    let setup = format!("{sites}/with-geofence");
    let name = format!("Fictional site {}", Uuid::new_v4());
    let mut payload = json!({
        "name": name,
        "latitude": 0.0,
        "longitude": 0.0,
        "geofenceRadiusKm": 0.5
    });

    assert_eq!(
        client.get(&sites).send().await?.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(&sites)
            .bearer_auth(&guard)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(&setup)
            .bearer_auth(&guard)
            .json(&payload)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    payload["geofenceRadiusKm"] = json!(-1.0);
    assert_eq!(
        client
            .post(&setup)
            .bearer_auth(&supervisor)
            .json(&payload)
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    let rejected_site_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM client_sites WHERE name = $1")
            .bind(&name)
            .fetch_one(&db)
            .await?;
    assert_eq!(rejected_site_count, 0);

    payload["geofenceRadiusKm"] = json!(0.5);
    let created = client
        .post(&setup)
        .bearer_auth(&supervisor)
        .json(&payload)
        .send()
        .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created: Value = created.json().await?;
    let site_id = created["siteId"].as_str().expect("site ID");
    let zone_id = created["zoneId"].as_str().expect("zone ID");
    let site = format!("{sites}/{site_id}");
    let stored_radius: f64 = sqlx::query_scalar(
        "SELECT radius_km::double precision FROM site_geofences WHERE id = $1 AND client_site_id = $2 AND created_by = $3",
    )
    .bind(zone_id)
    .bind(site_id)
    .bind(&supervisor_id)
    .fetch_one(&db)
    .await?;
    assert_eq!(stored_radius, 0.5);

    let updated_name = format!("{name} updated");
    let edit = json!({"name": updated_name, "latitude": 0.0, "longitude": 0.0});
    assert_eq!(
        client
            .put(&site)
            .bearer_auth(&guard)
            .json(&edit)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    let stored_name: String = sqlx::query_scalar("SELECT name FROM client_sites WHERE id = $1")
        .bind(site_id)
        .fetch_one(&db)
        .await?;
    assert_eq!(stored_name, name);
    assert_eq!(
        client
            .put(&site)
            .bearer_auth(&supervisor)
            .json(&edit)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    let list = client.get(&sites).bearer_auth(&supervisor).send().await?;
    assert_eq!(list.status(), StatusCode::OK);
    let list: Value = list.json().await?;
    assert!(list["sites"]
        .as_array()
        .expect("site list")
        .iter()
        .any(|entry| {
            entry["id"].as_str() == Some(site_id) && entry["name"].as_str() == Some(&updated_name)
        }));

    let successful_writes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE actor_user_id = $1 AND result = 'success' AND action_key IN ($2, $3) AND entity_type = 'client_site' AND entity_id = $4",
    )
    .bind(&supervisor_id)
    .bind("POST /api/tracking/client-sites/with-geofence")
    .bind(format!("PUT /api/tracking/client-sites/{site_id}"))
    .bind(site_id)
    .fetch_one(&db)
    .await?;
    assert_eq!(successful_writes, 2);
    Ok(())
}

#[tokio::test]
async fn client_site_writes_rollback_if_the_success_audit_is_rejected(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (base_url, db) = connect_fixture().await?;
    let supervisor_id = create_fixture_user(&db, "supervisor", "fixture-only").await?;
    let token = build_token("supervisor", &supervisor_id);
    let client = Client::new();
    let sites = format!("{base_url}/api/tracking/client-sites");
    let combined = format!("{sites}/with-geofence");
    let name = format!("Audit rollback fixture {}", Uuid::new_v4());
    let baseline = json!({
        "name": name, "latitude": 0.0, "longitude": 0.0, "geofenceRadiusKm": 0.5
    });
    let created = client
        .post(&combined)
        .bearer_auth(&token)
        .json(&baseline)
        .send()
        .await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created: Value = created.json().await?;
    let site_id = created["siteId"].as_str().expect("site ID");
    let zone_id = created["zoneId"].as_str().expect("zone ID");
    let site = format!("{sites}/{site_id}");
    let replacement_name = format!("{name} changed");
    let edit = json!({"name": replacement_name, "latitude": 1.0, "longitude": 1.0});
    let rejected_setup = json!({
        "name": replacement_name, "latitude": 1.0, "longitude": 1.0, "geofenceRadiusKm": 0.25
    });

    sqlx::query(
        "ALTER TABLE audit_logs ADD CONSTRAINT client_site_fixture_reject_success
         CHECK (entity_type <> 'client_site' OR result <> 'success') NOT VALID",
    )
    .execute(&db)
    .await?;
    let rejected = [
        client
            .post(&sites)
            .bearer_auth(&token)
            .json(&edit)
            .send()
            .await,
        client
            .post(&combined)
            .bearer_auth(&token)
            .json(&rejected_setup)
            .send()
            .await,
        client
            .put(&site)
            .bearer_auth(&token)
            .json(&edit)
            .send()
            .await,
        client
            .put(format!("{site}/with-geofence"))
            .bearer_auth(&token)
            .json(&rejected_setup)
            .send()
            .await,
        client.delete(&site).bearer_auth(&token).send().await,
    ];
    sqlx::query("ALTER TABLE audit_logs DROP CONSTRAINT client_site_fixture_reject_success")
        .execute(&db)
        .await?;
    for result in rejected {
        assert_eq!(result?.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    let stored: (String, f64, f64) =
        sqlx::query_as("SELECT name, latitude, longitude FROM client_sites WHERE id = $1")
            .bind(site_id)
            .fetch_one(&db)
            .await?;
    assert_eq!(stored, (name, 0.0, 0.0));
    let sites_added: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM client_sites WHERE name = $1")
        .bind(&replacement_name)
        .fetch_one(&db)
        .await?;
    assert_eq!(sites_added, 0);
    let retained_zones: Vec<(String, f64)> =
        sqlx::query_as("SELECT id, radius_km FROM site_geofences WHERE created_by = $1")
            .bind(&supervisor_id)
            .fetch_all(&db)
            .await?;
    assert_eq!(retained_zones, [(zone_id.to_string(), 0.5)]);

    assert_eq!(
        client
            .delete(&site)
            .bearer_auth(&token)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    let audit: Vec<String> = sqlx::query_scalar(
        "SELECT action_key FROM audit_logs WHERE actor_user_id = $1 AND entity_type = 'client_site'
         AND entity_id = $2 AND result = 'success' ORDER BY created_at",
    )
    .bind(&supervisor_id)
    .bind(site_id)
    .fetch_all(&db)
    .await?;
    assert_eq!(
        audit,
        [
            "POST /api/tracking/client-sites/with-geofence".to_string(),
            format!("DELETE /api/tracking/client-sites/{site_id}"),
        ]
    );
    Ok(())
}

#[tokio::test]
async fn standalone_geofence_writes_rollback_if_the_success_audit_is_rejected(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (base_url, db) = connect_fixture().await?;
    let supervisor_id = create_fixture_user(&db, "supervisor", "fixture-only").await?;
    let token = build_token("supervisor", &supervisor_id);
    let client = Client::new();
    let site_id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO client_sites (id, name, latitude, longitude) VALUES ($1, 'Fictional site for geofence auditing', 0, 0)")
        .bind(&site_id)
        .execute(&db)
        .await?;

    let create_path = format!("/api/tracking/client-sites/{site_id}/geofences");
    let baseline = json!({"zoneType": "radius", "radiusKm": 0.5, "isActive": true});
    let edit = json!({"zoneType": "radius", "radiusKm": 0.75, "isActive": false});
    let create = |payload: &Value| {
        client
            .post(format!("{base_url}{create_path}"))
            .bearer_auth(&token)
            .json(payload)
    };
    let created = create(&baseline).send().await?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created: Value = created.json().await?;
    let zone_id = created["zoneId"].as_str().expect("zone ID");
    let zone_path = format!("/api/tracking/geofences/{zone_id}");
    let zone = format!("{base_url}{zone_path}");
    let update = || client.put(&zone).bearer_auth(&token).json(&edit);
    let delete = || client.delete(&zone).bearer_auth(&token);

    sqlx::query(
        "ALTER TABLE audit_logs ADD CONSTRAINT geofence_fixture_reject_success
         CHECK (entity_type <> 'site_geofence' OR result <> 'success') NOT VALID",
    )
    .execute(&db)
    .await?;
    let rejected = [
        create(&edit).send().await,
        update().send().await,
        delete().send().await,
    ];
    sqlx::query("ALTER TABLE audit_logs DROP CONSTRAINT geofence_fixture_reject_success")
        .execute(&db)
        .await?;
    for result in rejected {
        assert_eq!(result?.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    let retained: Vec<(String, f64, bool)> = sqlx::query_as(
        "SELECT id, radius_km, is_active FROM site_geofences WHERE client_site_id = $1",
    )
    .bind(&site_id)
    .fetch_all(&db)
    .await?;
    assert_eq!(retained, [(zone_id.to_string(), 0.5, true)]);
    assert_eq!(update().send().await?.status(), StatusCode::OK);
    assert_eq!(delete().send().await?.status(), StatusCode::OK);
    assert_eq!(delete().send().await?.status(), StatusCode::NOT_FOUND);
    let audits: Vec<(String, String)> = sqlx::query_as(
        "SELECT entity_id, action_key FROM audit_logs
         WHERE actor_user_id = $1 AND entity_type = 'site_geofence' AND result = 'success'
         ORDER BY created_at",
    )
    .bind(&supervisor_id)
    .fetch_all(&db)
    .await?;
    assert_eq!(
        audits,
        [
            (zone_id.to_string(), format!("POST {create_path}")),
            (zone_id.to_string(), format!("PUT {zone_path}")),
            (zone_id.to_string(), format!("DELETE {zone_path}")),
        ]
    );
    Ok(())
}

#[tokio::test]
async fn geofence_zone_crud_and_rbac_scenarios() -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        eprintln!("Skipping integration test. Set RUN_INTEGRATION_TESTS=true to run.");
        return Ok(());
    }

    let (base_url, db) = connect_fixture().await?;
    let client = Client::new();

    let supervisor_id = create_fixture_user(&db, "supervisor", "fixture-only").await?;
    let guard_id = create_fixture_user(&db, "guard", "fixture-only").await?;
    let supervisor_token = build_token("supervisor", &supervisor_id);
    let guard_token = build_token("guard", &guard_id);

    let site_response = client
        .post(format!("{}/api/tracking/client-sites", base_url))
        .header("Authorization", format!("Bearer {}", supervisor_token))
        .json(&json!({
            "name": format!("itest-site-{}", Utc::now().timestamp()),
            "address": "Integration Lane",
            "latitude": 7.072,
            "longitude": 125.613,
            "isActive": true
        }))
        .send()
        .await?;

    let site_status = site_response.status();
    let site_body = response_json(site_response).await;
    assert_eq!(
        site_status,
        StatusCode::CREATED,
        "expected site creation to succeed, body: {}",
        site_body
    );

    let site_id = site_body
        .get("siteId")
        .and_then(Value::as_str)
        .expect("siteId is required for geofence test")
        .to_string();

    let guard_attempt = client
        .post(format!(
            "{}/api/tracking/client-sites/{}/geofences",
            base_url, site_id
        ))
        .header("Authorization", format!("Bearer {}", guard_token))
        .json(&json!({
            "zoneType": "radius",
            "radiusKm": 0.45,
            "isActive": true
        }))
        .send()
        .await?;

    assert_eq!(
        guard_attempt.status(),
        StatusCode::FORBIDDEN,
        "guard role must not manage geofences"
    );
    let unauthorized_zone_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM site_geofences WHERE client_site_id = $1")
            .bind(&site_id)
            .fetch_one(&db)
            .await?;
    assert_eq!(unauthorized_zone_count, 0);

    let zone_create = client
        .post(format!(
            "{}/api/tracking/client-sites/{}/geofences",
            base_url, site_id
        ))
        .header("Authorization", format!("Bearer {}", supervisor_token))
        .json(&json!({
            "zoneType": "radius",
            "radiusKm": 0.65,
            "isActive": true
        }))
        .send()
        .await?;

    let zone_status = zone_create.status();
    let zone_body = response_json(zone_create).await;
    assert_eq!(
        zone_status,
        StatusCode::CREATED,
        "expected geofence create to succeed, body: {}",
        zone_body
    );

    let zone_id = zone_body
        .get("zoneId")
        .and_then(Value::as_str)
        .expect("zoneId is required for update/delete assertions")
        .to_string();

    let list_response = client
        .get(format!(
            "{}/api/tracking/client-sites/{}/geofences",
            base_url, site_id
        ))
        .header("Authorization", format!("Bearer {}", supervisor_token))
        .send()
        .await?;

    let list_status = list_response.status();
    let list_body = response_json(list_response).await;
    assert_eq!(
        list_status,
        StatusCode::OK,
        "expected geofence listing to succeed, body: {}",
        list_body
    );

    let found_created_zone = list_body
        .get("zones")
        .and_then(Value::as_array)
        .map(|zones| {
            zones
                .iter()
                .any(|zone| zone.get("id").and_then(Value::as_str) == Some(zone_id.as_str()))
        })
        .unwrap_or(false);
    assert!(
        found_created_zone,
        "created zone should appear in site geofence listing"
    );

    let update_response = client
        .put(format!("{}/api/tracking/geofences/{}", base_url, zone_id))
        .header("Authorization", format!("Bearer {}", supervisor_token))
        .json(&json!({
            "zoneType": "polygon",
            "polygonPoints": [
                { "latitude": 7.0717, "longitude": 125.6127 },
                { "latitude": 7.0723, "longitude": 125.6132 },
                { "latitude": 7.0719, "longitude": 125.6138 }
            ],
            "isActive": true
        }))
        .send()
        .await?;

    let update_status = update_response.status();
    let update_body = response_json(update_response).await;
    assert_eq!(
        update_status,
        StatusCode::OK,
        "expected geofence update to succeed, body: {}",
        update_body
    );

    let delete_zone_response = client
        .delete(format!("{}/api/tracking/geofences/{}", base_url, zone_id))
        .header("Authorization", format!("Bearer {}", supervisor_token))
        .send()
        .await?;

    assert_eq!(
        delete_zone_response.status(),
        StatusCode::OK,
        "expected geofence delete to succeed"
    );

    let _ = client
        .delete(format!(
            "{}/api/tracking/client-sites/{}",
            base_url, site_id
        ))
        .header("Authorization", format!("Bearer {}", supervisor_token))
        .send()
        .await;

    Ok(())
}

#[tokio::test]
async fn tracking_and_audit_role_access_paths() -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        eprintln!("Skipping integration test. Set RUN_INTEGRATION_TESTS=true to run.");
        return Ok(());
    }

    let (base_url, db) = connect_fixture().await?;
    let client = Client::new();

    let guard_id = create_fixture_user(&db, "guard", "fixture-only").await?;
    let supervisor_id = create_fixture_user(&db, "supervisor", "fixture-only").await?;
    let admin_id = create_fixture_user(&db, "admin", "fixture-only").await?;
    let superadmin_id = create_fixture_user(&db, "superadmin", "fixture-only").await?;
    let guard_token = build_token("guard", &guard_id);
    let supervisor_token = build_token("supervisor", &supervisor_id);
    let admin_token = build_token("admin", &admin_id);
    let superadmin_token = build_token("superadmin", &superadmin_id);

    let guard_audit_logs = client
        .get(format!("{}/api/audit/logs", base_url))
        .header("Authorization", format!("Bearer {}", guard_token))
        .send()
        .await?;
    assert_eq!(guard_audit_logs.status(), StatusCode::FORBIDDEN);

    let admin_audit_logs = client
        .get(format!("{}/api/audit/logs", base_url))
        .header("Authorization", format!("Bearer {}", admin_token))
        .send()
        .await?;
    assert_eq!(admin_audit_logs.status(), StatusCode::FORBIDDEN);

    let superadmin_audit_logs = client
        .get(format!("{}/api/audit/logs", base_url))
        .bearer_auth(&superadmin_token)
        .send()
        .await?;
    assert_eq!(superadmin_audit_logs.status(), StatusCode::OK);

    let guard_anomalies = client
        .get(format!("{}/api/audit/anomalies", base_url))
        .header("Authorization", format!("Bearer {}", guard_token))
        .send()
        .await?;
    assert_eq!(guard_anomalies.status(), StatusCode::FORBIDDEN);

    let admin_anomalies = client
        .get(format!("{}/api/audit/anomalies", base_url))
        .header("Authorization", format!("Bearer {}", admin_token))
        .send()
        .await?;
    assert_eq!(admin_anomalies.status(), StatusCode::FORBIDDEN);

    let superadmin_anomalies = client
        .get(format!("{}/api/audit/anomalies", base_url))
        .bearer_auth(&superadmin_token)
        .send()
        .await?;
    assert_eq!(superadmin_anomalies.status(), StatusCode::OK);

    let guard_geofences = client
        .get(format!("{}/api/tracking/geofences", base_url))
        .header("Authorization", format!("Bearer {}", guard_token))
        .send()
        .await?;
    assert_eq!(guard_geofences.status(), StatusCode::FORBIDDEN);

    let supervisor_geofences = client
        .get(format!("{}/api/tracking/geofences", base_url))
        .header("Authorization", format!("Bearer {}", supervisor_token))
        .send()
        .await?;
    assert_eq!(supervisor_geofences.status(), StatusCode::OK);

    Ok(())
}

#[tokio::test]
async fn protected_routes_follow_current_account_state() -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        eprintln!("Skipping integration test. Set RUN_INTEGRATION_TESTS=true to run.");
        return Ok(());
    }

    let (base_url, db) = connect_fixture().await?;
    let client = Client::new();
    let password = Uuid::new_v4().to_string();
    let user_id = create_fixture_user(&db, "superadmin", &bcrypt::hash(&password, 12)?).await?;
    let login = client
        .post(format!("{base_url}/api/auth/login"))
        .json(&json!({ "identifier": user_id, "password": password }))
        .send()
        .await?
        .error_for_status()?;
    let session = response_json(login).await;
    let access = session["token"].as_str().expect("access token missing");
    let refresh = session["refreshToken"]
        .as_str()
        .expect("refresh token missing");
    let endpoint = format!("{base_url}/api/audit/logs");

    assert_eq!(
        client.get(&endpoint).send().await?.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(&endpoint)
            .bearer_auth(refresh)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(&endpoint)
            .bearer_auth(access)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    for (role, approval, verified, status) in [
        ("guard", "approved", true, "active"),
        ("superadmin", "pending", true, "active"),
        ("superadmin", "rejected", true, "active"),
        ("superadmin", "approved", false, "active"),
        ("superadmin", "approved", true, "inactive"),
        ("superadmin", "approved", true, "suspended"),
    ] {
        sqlx::query("UPDATE users SET role = $1, approval_status = $2, verified = $3, status = $4 WHERE id = $5")
        .bind(role)
        .bind(approval)
        .bind(verified)
        .bind(status)
        .bind(&user_id)
        .execute(&db)
        .await?;
        assert_eq!(
            client
                .get(&endpoint)
                .bearer_auth(access)
                .send()
                .await?
                .status(),
            StatusCode::UNAUTHORIZED,
            "expected denial for {role} account with approval={approval}, verified={verified}, status={status}"
        );
    }

    assert_eq!(
        client
            .post(format!("{base_url}/api/auth/refresh"))
            .json(&json!({ "refreshToken": refresh }))
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .post(format!("{base_url}/api/auth/login"))
            .json(&json!({ "identifier": user_id, "password": password }))
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    sqlx::query("UPDATE users SET status = 'active', verified = true, consent_accepted_at = NULL WHERE id = $1")
        .bind(&user_id)
        .execute(&db)
        .await?;
    assert_eq!(
        client
            .get(&endpoint)
            .bearer_auth(access)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get(format!("{base_url}/api/legal/consent/status"))
            .bearer_auth(access)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    Ok(())
}

#[tokio::test]
async fn invalid_credentials_do_not_reveal_approval_state() -> Result<(), Box<dyn std::error::Error>>
{
    if !integration_enabled() {
        eprintln!("Skipping integration test. Set RUN_INTEGRATION_TESTS=true to run.");
        return Ok(());
    }

    let (base_url, db) = connect_fixture().await?;
    let client = Client::new();
    let password = Uuid::new_v4().to_string();
    let user_id = create_fixture_user(&db, "guard", &bcrypt::hash(&password, 12)?).await?;
    sqlx::query("UPDATE users SET approval_status = 'pending' WHERE id = $1")
        .bind(&user_id)
        .execute(&db)
        .await?;
    let absent_id = Uuid::new_v4().to_string();
    let wrong_password = Uuid::new_v4().to_string();
    let endpoint = format!("{base_url}/api/auth/login");

    let mut invalid_responses = Vec::new();
    for identifier in [&absent_id, &user_id] {
        let response = client
            .post(&endpoint)
            .json(&json!({ "identifier": identifier, "password": wrong_password }))
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        invalid_responses.push(response_json(response).await);
    }
    for field in ["status", "code", "error"] {
        assert_eq!(invalid_responses[0][field], invalid_responses[1][field]);
    }

    let pending = client
        .post(&endpoint)
        .json(&json!({ "identifier": user_id, "password": password }))
        .send()
        .await?;
    assert_eq!(pending.status(), StatusCode::FORBIDDEN);

    let (events, entries_with_sensitive_metadata) = sqlx::query_as::<_, (i64, i64)>(
        r#"SELECT COUNT(*), COUNT(*) FILTER (WHERE metadata ? 'identifier' OR metadata ? 'error')
           FROM audit_logs WHERE actor_user_id = $1 AND action_key = 'AUTH_LOGIN_ATTEMPT'"#,
    )
    .bind(&user_id)
    .fetch_one(&db)
    .await?;
    assert_eq!(events, 2);
    assert_eq!(entries_with_sensitive_metadata, 0);

    Ok(())
}

#[tokio::test]
async fn logout_and_password_changes_revoke_affected_sessions(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }

    let (base_url, db) = connect_fixture().await?;
    let password = format!("Fixture!{}", Uuid::new_v4());
    let guard = create_fixture_user(&db, "guard", &bcrypt::hash(&password, 12)?).await?;
    let admin = create_fixture_user(&db, "admin", "fixture-only").await?;
    let client = Client::new();
    let login = format!("{base_url}/api/auth/login");
    let refresh = format!("{base_url}/api/auth/refresh");
    let status = format!("{base_url}/api/legal/consent/status");
    let credentials = json!({ "identifier": guard, "password": password });

    let mut devices = Vec::new();
    for _ in 0..2 {
        devices.push(
            response_json(
                client
                    .post(&login)
                    .json(&credentials)
                    .send()
                    .await?
                    .error_for_status()?,
            )
            .await,
        );
    }
    let first_refresh = devices[0]["refreshToken"]
        .as_str()
        .expect("missing first session refresh");
    let second_access = devices[1]["token"]
        .as_str()
        .expect("missing second session access");
    let second_refresh = devices[1]["refreshToken"]
        .as_str()
        .expect("missing second session refresh");
    let refresh_request = json!({ "refreshToken": first_refresh });
    let (rotation_one, rotation_two) = tokio::join!(
        client.post(&refresh).json(&refresh_request).send(),
        client.post(&refresh).json(&refresh_request).send(),
    );
    let (one, two) = (rotation_one?, rotation_two?);
    let (winner, rejected) = if one.status().is_success() {
        (one, two)
    } else {
        (two, one)
    };
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    let rotated = response_json(winner.error_for_status()?).await;
    let rotated_access = rotated["token"].as_str().expect("missing rotated access");

    let consent = response_json(
        client
            .post(format!("{base_url}/api/legal/consent"))
            .bearer_auth(rotated_access)
            .json(&json!({
                "termsAccepted": true,
                "privacyAccepted": true,
                "acceptableUseAccepted": true,
            }))
            .send()
            .await?
            .error_for_status()?,
    )
    .await;
    assert!(consent["refreshToken"].is_null());
    let consent_access = consent["token"].as_str().expect("missing consent access");
    assert_eq!(
        client
            .get(&status)
            .bearer_auth(consent_access)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    client
        .post(format!("{base_url}/api/auth/logout"))
        .json(&refresh_request)
        .send()
        .await?
        .error_for_status()?;
    let revoked = sqlx::query_scalar::<_, i64>(
        "SELECT (metadata->>'sessionsRevoked')::BIGINT FROM audit_logs WHERE actor_user_id = $1 AND action_key = 'AUTH_LOGOUT'",
    )
    .bind(&guard)
    .fetch_one(&db)
    .await?;
    assert_eq!(revoked, 1);
    for token in [
        devices[0]["token"].as_str().unwrap(),
        rotated_access,
        consent_access,
    ] {
        assert_eq!(
            client
                .get(&status)
                .bearer_auth(token)
                .send()
                .await?
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        client
            .get(&status)
            .bearer_auth(second_access)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    let legacy_access = build_token("guard", &guard);
    assert_eq!(
        client
            .get(&status)
            .bearer_auth(&legacy_access)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    let changed_password = format!("Replacement!{}", Uuid::new_v4());
    let changed = response_json(
        client
            .post(format!("{base_url}/api/users/{guard}/password/change"))
            .bearer_auth(second_access)
            .json(&json!({ "currentPassword": password, "newPassword": changed_password }))
            .send()
            .await?
            .error_for_status()?,
    )
    .await;
    let replacement_access = changed["token"]
        .as_str()
        .expect("missing replacement access");
    let replacement_refresh = changed["refreshToken"]
        .as_str()
        .expect("missing replacement refresh");
    for token in [second_access, legacy_access.as_str()] {
        assert_eq!(
            client
                .get(&status)
                .bearer_auth(token)
                .send()
                .await?
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        client
            .post(&refresh)
            .json(&json!({"refreshToken": second_refresh}))
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(&status)
            .bearer_auth(replacement_access)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    let temporary_password = format!("Temporary!{}", Uuid::new_v4());
    client
        .post(format!("{base_url}/api/users/{guard}/password"))
        .bearer_auth(build_token("admin", &admin))
        .json(&json!({ "password": temporary_password }))
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(
        client
            .get(&status)
            .bearer_auth(replacement_access)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .post(&refresh)
            .json(&json!({"refreshToken": replacement_refresh}))
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let temporary_session = response_json(
        client
            .post(&login)
            .json(&json!({"identifier": guard, "password": temporary_password}))
            .send()
            .await?
            .error_for_status()?,
    )
    .await;
    assert_eq!(temporary_session["user"]["mustChangePassword"], true);
    Ok(())
}

#[tokio::test]
async fn superadmin_recovery_revokes_access_and_allows_sign_in(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (base_url, db) = connect_fixture().await?;
    let password = format!("Fixture!{}", Uuid::new_v4());
    let id = create_fixture_user(&db, "superadmin", &bcrypt::hash(&password, 12)?).await?;
    let client = Client::new();
    let login = format!("{base_url}/api/auth/login");
    let session = response_json(
        client
            .post(&login)
            .json(&json!({"identifier": id, "password": password}))
            .send()
            .await?
            .error_for_status()?,
    )
    .await;
    let code = format!("{:08}", rand::random::<u32>() % 100_000_000);
    let digest = format!("{:x}", Sha256::digest(code.as_bytes()));
    sqlx::query("INSERT INTO password_reset_tokens(user_id, token, expires_at) VALUES ($1, $2, NOW() + INTERVAL '10 minutes')")
        .bind(&id).bind(digest).execute(&db).await?;
    let email = format!("{id}@integration.local");
    let new_password = format!("Recovery!{}", Uuid::new_v4());
    client
        .post(format!("{base_url}/api/auth/reset-password"))
        .json(&json!({"email": email, "code": code, "new_password": new_password}))
        .send()
        .await?
        .error_for_status()?;
    let audit = format!("{base_url}/api/audit/logs");
    assert_eq!(
        client
            .get(&audit)
            .bearer_auth(session["token"].as_str().unwrap())
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .post(format!("{base_url}/api/auth/refresh"))
            .json(&json!({"refreshToken": session["refreshToken"]}))
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let recovered = response_json(
        client
            .post(&login)
            .json(&json!({"identifier": id, "password": new_password}))
            .send()
            .await?
            .error_for_status()?,
    )
    .await;
    assert_eq!(
        client
            .get(&audit)
            .bearer_auth(recovered["token"].as_str().unwrap())
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    Ok(())
}

#[tokio::test]
async fn sensitive_exports_and_audit_aliases_are_authorized_and_uncached(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (base_url, db) = connect_fixture().await?;
    let client = Client::new();
    for role in ["guard", "supervisor", "admin", "superadmin"] {
        let user = create_fixture_user(&db, role, "fixture-only").await?;
        let token = build_token(role, &user);
        for (path, allowed) in [
            ("/api/mdr/export", matches!(role, "admin" | "superadmin")),
            (
                "/api/mdr/resource-workbook/guards",
                matches!(role, "admin" | "superadmin"),
            ),
            ("/api/audit-logs", role == "superadmin"),
            ("/api/audit/logs/filter", role == "superadmin"),
        ] {
            let response = client
                .get(format!("{base_url}{path}"))
                .bearer_auth(&token)
                .send()
                .await?;
            assert_eq!(
                response.status(),
                if allowed {
                    StatusCode::OK
                } else {
                    StatusCode::FORBIDDEN
                },
                "{role} {path}"
            );
            assert_eq!(
                response
                    .headers()
                    .get(reqwest::header::CACHE_CONTROL)
                    .and_then(|value| value.to_str().ok()),
                Some("no-store"),
                "{role} {path}"
            );
        }
        if role == "superadmin" {
            let response = client
                .get(format!(
                    "{base_url}/api/audit/logs?page={}&page_size=100",
                    i64::MAX
                ))
                .bearer_auth(&token)
                .send()
                .await?
                .error_for_status()?;
            let payload = response_json(response).await;
            assert_eq!(payload["meta"]["page"], json!(i64::MAX));
            assert_eq!(payload["meta"]["has_more"], false);
            assert_eq!(payload["items"], json!([]));
        }
    }
    Ok(())
}

#[tokio::test]
async fn mdr_review_preserves_stored_workbook_and_limits_response(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (base_url, db) = connect_fixture().await?;
    let admin = create_fixture_user(&db, "admin", "fixture-only").await?;
    let batch = Uuid::new_v4().to_string();
    let row = Uuid::new_v4().to_string();
    let stored = json!({
        "resourceWorkbook": {
            "kind": "vehicles", "name": "Updated model", "detail": "Updated manufacturer",
            "revision": "internal fixture revision", "extra": "unneeded fixture field",
        },
        "previousName": "Previous model", "previousDetail": null, "reference": "Fixture 1",
        "internalNote": "unneeded fixture note",
    });
    sqlx::query("INSERT INTO mdr_import_batches (id, filename, report_month, uploaded_by) VALUES ($1, 'fixture.xlsx', '2026-12', $2)")
        .bind(&batch).bind(&admin).execute(&db).await?;
    sqlx::query("INSERT INTO mdr_staging_rows (id, batch_id, sheet_name, row_number, section, raw_payload) VALUES ($1, $2, 'Vehicles', 1, 'resource_workbook', $3)")
        .bind(&row).bind(&batch).bind(&stored).execute(&db).await?;
    let response = Client::new()
        .get(format!("{base_url}/api/mdr/batches/{batch}/review"))
        .bearer_auth(build_token("admin", &admin))
        .send()
        .await?
        .error_for_status()?;
    let review = response_json(response).await;
    assert_eq!(
        review["items"][0]["raw_payload"],
        json!({
            "resourceWorkbook": {"kind": "vehicles", "name": "Updated model", "detail": "Updated manufacturer"},
            "previousName": "Previous model", "previousDetail": null, "reference": "Fixture 1"
        })
    );
    let after: Value = sqlx::query_scalar("SELECT raw_payload FROM mdr_staging_rows WHERE id = $1")
        .bind(&row)
        .fetch_one(&db)
        .await?;
    assert_eq!(after, stored);
    Ok(())
}

#[tokio::test]
async fn mdr_clear_requires_permission_and_explicit_confirmation(
) -> Result<(), Box<dyn std::error::Error>> {
    if !integration_enabled() {
        return Ok(());
    }
    let (base_url, db) = connect_fixture().await?;
    let guard = create_fixture_user(&db, "guard", "fixture-only").await?;
    let admin = create_fixture_user(&db, "admin", "fixture-only").await?;
    let client = Client::new();
    let endpoint = format!("{base_url}/api/mdr/resources");
    let admin_token = build_token("admin", &admin);

    let missing_confirmation = client
        .delete(&endpoint)
        .bearer_auth(&admin_token)
        .send()
        .await?;
    assert_eq!(
        missing_confirmation.status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    let wrong_confirmation = client
        .delete(&endpoint)
        .bearer_auth(&admin_token)
        .json(&json!({"confirmation": "incomplete"}))
        .send()
        .await?;
    assert_eq!(wrong_confirmation.status(), StatusCode::BAD_REQUEST);
    let unauthorized = client
        .delete(&endpoint)
        .bearer_auth(build_token("guard", &guard))
        .json(&json!({"confirmation": "DELETE MDR RESOURCES"}))
        .send()
        .await?;
    assert_eq!(unauthorized.status(), StatusCode::FORBIDDEN);
    let guard_exists =
        sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)")
            .bind(&guard)
            .fetch_one(&db)
            .await?;
    assert!(guard_exists);
    Ok(())
}

#[tokio::test]
async fn audit_activity_window_uses_database_wall_clock() -> Result<(), Box<dyn std::error::Error>>
{
    if !integration_enabled() {
        eprintln!("Skipping integration test. Set RUN_INTEGRATION_TESTS=true to run.");
        return Ok(());
    }

    let (base_url, db) = connect_fixture().await?;
    let user_id = create_fixture_user(&db, "superadmin", "fixture-only").await?;
    let recent_id = Uuid::new_v4().to_string();
    let historical_id = Uuid::new_v4().to_string();

    sqlx::query(
        r#"INSERT INTO audit_logs (id, actor_user_id, action_key, entity_type, result, created_at)
           VALUES ($1, $3, 'fixture_recent_event', 'fixture', 'success', CURRENT_TIMESTAMP),
                  ($2, $3, 'fixture_historical_event', 'fixture', 'success',
                   CURRENT_TIMESTAMP - INTERVAL '3 days')"#,
    )
    .bind(&recent_id)
    .bind(&historical_id)
    .bind(&user_id)
    .execute(&db)
    .await?;

    let response = Client::new()
        .get(format!(
            "{base_url}/api/audit/user-activity/{user_id}?window_hours=1"
        ))
        .bearer_auth(build_token("superadmin", &user_id))
        .send()
        .await?
        .error_for_status()?;
    let activity = response_json(response).await;
    let timeline = activity["timeline"].as_array().expect("timeline missing");
    assert!(timeline.iter().any(|row| row["id"] == recent_id));
    assert!(timeline.iter().all(|row| row["id"] != historical_id));

    Ok(())
}
