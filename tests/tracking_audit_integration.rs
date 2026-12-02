use chrono::{Duration, Utc};
use jsonwebtoken::{encode, EncodingKey, Header};
use reqwest::{Client, StatusCode, Url};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::env;
use uuid::Uuid;

#[derive(Debug, Serialize)]
struct Claims {
    sub: String,
    email: String,
    role: String,
    legal_consent_accepted: bool,
    exp: i64,
    iat: i64,
}

fn integration_enabled() -> bool {
    env::var("RUN_INTEGRATION_TESTS")
        .map(|value| matches!(value.trim().to_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

async fn connect_fixture() -> Result<(String, PgPool), Box<dyn std::error::Error>> {
    let base_url =
        env::var("INTEGRATION_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:5000".to_string());
    let database_url = env::var("INTEGRATION_DATABASE_URL")?;
    let api = Url::parse(&base_url).map_err(|_| "Invalid fixture API URL")?;
    let database = Url::parse(&database_url).map_err(|_| "Invalid fixture database URL")?;
    let loopback = ["localhost", "127.0.0.1", "[::1]"];
    let local_api = api
        .host_str()
        .is_some_and(|host| loopback.contains(&host) || host == "fixtures-api");
    let local_database = database
        .host_str()
        .is_some_and(|host| loopback.contains(&host) || host == "fixtures-db");

    if api.scheme() != "http"
        || !local_api
        || !local_database
        || !database.path().ends_with("_fixture")
    {
        return Err("Use an isolated API and a local database ending in _fixture".into());
    }

    let db = PgPoolOptions::new()
        .max_connections(3)
        .connect(&database_url)
        .await?;
    Ok((base_url, db))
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
