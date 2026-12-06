use crate::error::{AppError, AppResult};
use axum::http::HeaderMap;
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock};
use tokio::sync::Semaphore;

#[derive(Debug, Deserialize, Clone, Copy)]
pub struct PaginationQuery {
    pub page: Option<i64>,
    pub page_size: Option<i64>,
}

pub fn resolve_pagination(
    query: PaginationQuery,
    default_size: i64,
    max_size: i64,
) -> (i64, i64, i64) {
    let page = query.page.unwrap_or(1).max(1);
    let requested_size = query.page_size.unwrap_or(default_size).max(1);
    let page_size = requested_size.min(max_size.max(1));
    let offset = (page - 1).saturating_mul(page_size);
    (page, page_size, offset)
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct TokenClaims {
    pub sub: String, // user_id
    pub email: String,
    pub role: String,
    #[serde(default)]
    pub legal_consent_accepted: bool,
    // Existing access tokens predate the purpose claim. Refresh tokens always carried it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_type: Option<String>,
    #[serde(default)]
    pub credential_epoch: i64,
    #[serde(default)]
    pub session_family: Option<String>,
    pub exp: i64, // expiration time
    pub iat: i64, // issued at time
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RefreshTokenClaims {
    pub sub: String,
    pub email: String,
    pub role: String,
    #[serde(default)]
    pub legal_consent_accepted: bool,
    pub token_type: String,
    pub jti: String,
    #[serde(default)]
    pub credential_epoch: i64,
    #[serde(default)]
    pub session_family: Option<String>,
    pub exp: i64,
    pub iat: i64,
}

fn jwt_secret() -> AppResult<String> {
    let secret = std::env::var("JWT_SECRET")
        .map(|value| value.trim().to_string())
        .map_err(|_| AppError::InternalServerError("JWT_SECRET must be set".to_string()))?;

    if secret.is_empty() {
        return Err(AppError::InternalServerError(
            "JWT_SECRET must not be empty".to_string(),
        ));
    }

    Ok(secret)
}

#[cfg(test)]
pub fn generate_access_token(
    user_id: &str,
    email: &str,
    role: &str,
    legal_consent_accepted: bool,
) -> AppResult<String> {
    generate_session_access_token(user_id, email, role, legal_consent_accepted, 0, None)
}

pub fn generate_session_access_token(
    user_id: &str,
    email: &str,
    role: &str,
    legal_consent_accepted: bool,
    credential_epoch: i64,
    session_family: Option<&str>,
) -> AppResult<String> {
    let secret = jwt_secret()?;
    let expiry_hours = std::env::var("JWT_EXPIRY_HOURS")
        .ok()
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|value| *value >= 1 && *value <= 168)
        .unwrap_or(24);

    let claims = TokenClaims {
        sub: user_id.to_string(),
        email: email.to_string(),
        role: role.to_string(),
        legal_consent_accepted,
        token_type: Some("access".to_string()),
        credential_epoch,
        session_family: session_family.map(str::to_owned),
        exp: (Utc::now() + Duration::hours(expiry_hours)).timestamp(),
        iat: Utc::now().timestamp(),
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_ref()),
    )
    .map_err(|e| AppError::InternalServerError(format!("Failed to generate token: {}", e)))
}

pub fn generate_refresh_token(
    user_id: &str,
    email: &str,
    role: &str,
    legal_consent_accepted: bool,
    credential_epoch: i64,
    session_family: &str,
) -> AppResult<String> {
    let secret = jwt_secret()?;
    let refresh_hours = std::env::var("JWT_REFRESH_EXPIRY_HOURS")
        .ok()
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|value| *value >= 24 && *value <= 24 * 30)
        .unwrap_or(24 * 7);

    let claims = RefreshTokenClaims {
        sub: user_id.to_string(),
        email: email.to_string(),
        role: role.to_string(),
        legal_consent_accepted,
        token_type: "refresh".to_string(),
        jti: uuid::Uuid::new_v4().to_string(),
        credential_epoch,
        session_family: Some(session_family.to_owned()),
        exp: (Utc::now() + Duration::hours(refresh_hours)).timestamp(),
        iat: Utc::now().timestamp(),
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_ref()),
    )
    .map_err(|e| AppError::InternalServerError(format!("Failed to generate refresh token: {}", e)))
}

fn token_validation() -> Validation {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.leeway = 0;
    validation
}

pub fn verify_token(token: &str) -> AppResult<TokenClaims> {
    let secret = jwt_secret()?;

    let mut claims = decode::<TokenClaims>(
        token,
        &DecodingKey::from_secret(secret.as_ref()),
        &token_validation(),
    )
    .map(|data| data.claims)
    .map_err(|_| AppError::Unauthorized("Invalid or expired access token".to_string()))?;
    if !matches!(claims.token_type.as_deref(), None | Some("access")) {
        return Err(AppError::Unauthorized(
            "Invalid access token type".to_string(),
        ));
    }

    claims.role = normalize_authenticated_role(&claims.role)?;

    Ok(claims)
}

pub fn verify_refresh_token(token: &str) -> AppResult<RefreshTokenClaims> {
    let secret = jwt_secret()?;

    let mut claims = decode::<RefreshTokenClaims>(
        token,
        &DecodingKey::from_secret(secret.as_ref()),
        &token_validation(),
    )
    .map(|data| data.claims)
    .map_err(|_| AppError::Unauthorized("Invalid or expired refresh token".to_string()))?;

    if claims.token_type != "refresh" {
        return Err(AppError::Unauthorized(
            "Invalid refresh token type".to_string(),
        ));
    }

    claims.role = normalize_authenticated_role(&claims.role)?;

    Ok(claims)
}

pub fn extract_bearer_token(headers: &HeaderMap) -> AppResult<String> {
    let auth_header = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| AppError::Unauthorized("Missing Authorization header".to_string()))?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or_else(|| AppError::Unauthorized("Invalid Authorization header format".to_string()))?;

    if token.is_empty() {
        return Err(AppError::Unauthorized("Missing bearer token".to_string()));
    }

    Ok(token.to_string())
}

fn extract_requester_with_proxy_trust(headers: &HeaderMap, trust_proxy_headers: bool) -> String {
    if !trust_proxy_headers {
        return "unknown-client".to_string();
    }

    headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.split(',').next())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .or_else(|| {
            headers
                .get("x-real-ip")
                .and_then(|value| value.to_str().ok())
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        })
        .or_else(|| {
            headers
                .get("cf-connecting-ip")
                .and_then(|value| value.to_str().ok())
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        })
        .unwrap_or_else(|| "unknown-client".to_string())
}

pub fn extract_requester(headers: &HeaderMap) -> String {
    let trust_proxy_headers = std::env::var("TRUST_PROXY_HEADERS")
        .map(|value| {
            matches!(
                value.trim().to_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false);

    extract_requester_with_proxy_trust(headers, trust_proxy_headers)
}

pub fn normalize_role(role: &str) -> String {
    role.trim().to_lowercase()
}

pub fn normalize_authenticated_role(role: &str) -> AppResult<String> {
    let normalized = normalize_role(role);

    match normalized.as_str() {
        "guard" | "supervisor" | "admin" | "superadmin" => Ok(normalized),
        // Explicit compatibility alias for legacy claims; all other unknown roles are rejected.
        "user" => Ok("guard".to_string()),
        _ => Err(AppError::Unauthorized("Unsupported token role".to_string())),
    }
}

pub fn role_rank(role: &str) -> Option<u8> {
    match normalize_role(role).as_str() {
        "guard" => Some(1),
        "supervisor" => Some(2),
        "admin" => Some(3),
        "superadmin" => Some(4),
        _ => None,
    }
}

pub fn role_permissions(role: &str) -> &'static [&'static str] {
    match normalize_role(role).as_str() {
        "superadmin" => &[
            "create_user",
            "update_user",
            "delete_user",
            "manage_guard_passwords",
            "approve_guard_registration",
            "manage_firearms",
            "allocate_firearm",
            "manage_armored_cars",
            "assign_vehicle_driver",
            "manage_missions",
            "manage_mdr",
            "manage_schedules",
            "view_analytics",
            "manage_trip_status",
            "view_support_tickets",
            "create_support_ticket",
            "manage_notifications",
            "create_operational_request",
            "view_operational_requests",
            "review_operational_requests",
            "fulfill_operational_requests",
            "view_merit",
            "manage_merit",
        ],
        "admin" => &[
            "create_user",
            "update_user",
            "delete_user",
            "approve_guard_registration",
            "manage_guard_passwords",
            "manage_firearms",
            "allocate_firearm",
            "manage_armored_cars",
            "assign_vehicle_driver",
            "manage_missions",
            "manage_mdr",
            "manage_schedules",
            "view_analytics",
            "manage_trip_status",
            "view_support_tickets",
            "create_support_ticket",
            "manage_notifications",
            "view_operational_requests",
            "review_operational_requests",
            "fulfill_operational_requests",
            "view_merit",
            "manage_merit",
        ],
        "supervisor" => &[
            "create_user",
            "update_user",
            "manage_firearms",
            "allocate_firearm",
            "manage_armored_cars",
            "assign_vehicle_driver",
            "manage_missions",
            "manage_schedules",
            "view_analytics",
            "manage_trip_status",
            "view_support_tickets",
            "create_support_ticket",
            "manage_notifications",
            "create_operational_request",
            "view_operational_requests",
            "view_merit",
            "manage_merit",
        ],
        "guard" => &[
            "create_support_ticket",
            "manage_notifications",
            "create_operational_request",
            "view_merit",
        ],
        _ => &[],
    }
}

pub fn has_permission(role: &str, permission: &str) -> bool {
    role_permissions(role).contains(&permission)
}

pub fn can_manage_role(actor_role: &str, target_role: &str) -> bool {
    match (role_rank(actor_role), role_rank(target_role)) {
        (Some(actor_rank), Some(target_rank)) => actor_rank > target_rank,
        _ => false,
    }
}

pub fn can_create_role(actor_role: &str, target_role: &str) -> bool {
    can_manage_role(actor_role, target_role)
}

pub fn require_min_role(headers: &HeaderMap, minimum_role: &str) -> AppResult<TokenClaims> {
    let token = extract_bearer_token(headers)?;
    let claims = verify_token(&token)?;

    let actor_rank = role_rank(&claims.role)
        .ok_or_else(|| AppError::Forbidden("Unknown account role".to_string()))?;
    let required_rank = role_rank(minimum_role)
        .ok_or_else(|| AppError::InternalServerError("Invalid RBAC policy role".to_string()))?;

    if actor_rank < required_rank {
        return Err(AppError::Forbidden(format!(
            "This action requires '{}' or higher role",
            minimum_role
        )));
    }

    Ok(claims)
}

pub fn require_self_or_min_role(
    headers: &HeaderMap,
    target_user_id: &str,
    minimum_role: &str,
) -> AppResult<TokenClaims> {
    let token = extract_bearer_token(headers)?;
    let claims = verify_token(&token)?;

    if claims.sub == target_user_id {
        return Ok(claims);
    }

    let actor_rank = role_rank(&claims.role)
        .ok_or_else(|| AppError::Forbidden("Unknown account role".to_string()))?;
    let required_rank = role_rank(minimum_role)
        .ok_or_else(|| AppError::InternalServerError("Invalid RBAC policy role".to_string()))?;

    if actor_rank < required_rank {
        return Err(AppError::Forbidden(format!(
            "This action requires '{}' role unless accessing your own account",
            minimum_role
        )));
    }

    Ok(claims)
}

pub fn generate_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

pub fn generate_confirmation_code() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    format!("{:06}", rng.gen_range(0..1000000))
}

async fn run_password_work<T: Send + 'static>(
    work: impl FnOnce() -> AppResult<T> + Send + 'static,
) -> AppResult<T> {
    static PASSWORD_WORK: OnceLock<Arc<Semaphore>> = OnceLock::new();
    let slots = PASSWORD_WORK.get_or_init(|| {
        let available = std::thread::available_parallelism().map_or(1, |count| count.get());
        Arc::new(Semaphore::new(available.clamp(1, 4)))
    });
    let permit = Arc::clone(slots)
        .acquire_owned()
        .await
        .map_err(|_| AppError::InternalServerError("Password worker unavailable".into()))?;

    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|error| AppError::InternalServerError(format!("Password worker failed: {error}")))?
}

pub async fn hash_password(password: &str) -> AppResult<String> {
    let hash_cost = std::env::var("BCRYPT_COST")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|value| *value >= 10 && *value <= 14)
        .unwrap_or(12);

    let password = password.to_owned();
    run_password_work(move || {
        bcrypt::hash(password, hash_cost)
            .map_err(|_| AppError::InternalServerError("Failed to hash password".into()))
    })
    .await
}

pub async fn verify_password(password: &str, hash: &str) -> AppResult<bool> {
    let password = password.to_owned();
    let hash = hash.to_owned();
    run_password_work(move || {
        bcrypt::verify(password, &hash)
            .map_err(|_| AppError::InternalServerError("Failed to verify password".into()))
    })
    .await
}

pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn validate_email(email: &str) -> AppResult<()> {
    let email_regex = Regex::new(
        r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$"
    ).unwrap();

    if !email_regex.is_match(email) {
        return Err(AppError::ValidationError(
            "Invalid email format".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_password_strength(password: &str) -> AppResult<()> {
    const MAX_PASSWORD_BYTES: usize = 72;

    if password.len() > MAX_PASSWORD_BYTES {
        return Err(AppError::ValidationError(format!(
            "Password must be at most {MAX_PASSWORD_BYTES} bytes"
        )));
    }

    let min_len = std::env::var("PASSWORD_MIN_LENGTH")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| (8..=128).contains(value))
        .unwrap_or(12);
    if min_len > MAX_PASSWORD_BYTES {
        return Err(AppError::InternalServerError(
            "PASSWORD_MIN_LENGTH exceeds the bcrypt input limit".into(),
        ));
    }

    if password.len() < min_len {
        return Err(AppError::ValidationError(format!(
            "Password must be at least {} characters",
            min_len
        )));
    }

    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_special = password.chars().any(|c| !c.is_ascii_alphanumeric());

    if !(has_upper && has_lower && has_digit && has_special) {
        return Err(AppError::ValidationError(
            "Password must include upper, lower, number, and special character".to_string(),
        ));
    }

    Ok(())
}

pub async fn send_confirmation_email(api_key: &str, to_email: &str, code: &str) -> AppResult<()> {
    let html_body = format!(
        r#"
        <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
            <div style="background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); padding: 40px; text-align: center; border-radius: 8px 8px 0 0;">
                <h1 style="color: white; margin: 0;">Davao Security & Investigation Agency</h1>
                <p style="color: rgba(255,255,255,0.9); margin: 10px 0 0 0;">Email Verification</p>
            </div>
            <div style="background: #f9f9f9; padding: 40px; border-radius: 0 0 8px 8px;">
                <h2 style="color: #333; margin-top: 0;">Verify Your Email Address</h2>
                <p style="color: #666; font-size: 16px; line-height: 1.6;">
                    Thank you for registering with Davao Security & Investigation Agency.
                    Please use the following verification code to confirm your email address:
                </p>
                <div style="background: white; border: 2px solid #667eea; border-radius: 8px; padding: 20px; text-align: center; margin: 30px 0;">
                    <code style="font-size: 32px; font-weight: bold; color: #667eea; letter-spacing: 2px;">{}</code>
                </div>
                <p style="color: #666; font-size: 14px;">
                    This code will expire in 10 minutes. If you did not request this verification code, please ignore this email.
                </p>
                <hr style="border: none; border-top: 1px solid #ddd; margin: 30px 0;">
                <p style="color: #999; font-size: 12px; margin: 0;">
                    © 2024 Davao Security & Investigation Agency. All rights reserved.
                </p>
            </div>
        </div>
        "#,
        code
    );

    send_auth_email(
        api_key,
        to_email,
        "Davao Security - Email Verification Code",
        html_body,
    )
    .await
}

pub(crate) async fn send_auth_email(
    api_key: &str,
    to_email: &str,
    subject: &str,
    html_body: String,
) -> AppResult<()> {
    static CLIENT: OnceLock<Result<reqwest::Client, reqwest::Error>> = OnceLock::new();
    let client = CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build()
        })
        .as_ref()
        .map_err(|_| AppError::InternalServerError("Email client unavailable".into()))?;
    let response = client
        .post("https://api.resend.com/emails")
        .header("Authorization", format!("Bearer {}", api_key))
        .json(&serde_json::json!({
            "from": "Sentinel DASIA <noreply@dasiasentinel.xyz>",
            "to": [to_email],
            "subject": subject,
            "html": html_body
        }))
        .send()
        .await
        .map_err(|_| AppError::InternalServerError("Email provider request failed".into()))?;

    if response.status().is_success() {
        Ok(())
    } else {
        Err(AppError::InternalServerError(format!(
            "Email provider returned {}",
            response.status()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        can_create_role, can_manage_role, extract_requester_with_proxy_trust, has_permission,
        normalize_authenticated_role, verify_refresh_token, verify_token, RefreshTokenClaims,
        TokenClaims,
    };
    use crate::error::AppError;
    use axum::http::{HeaderMap, HeaderValue};
    use chrono::{Duration, Utc};
    use jsonwebtoken::{encode, EncodingKey, Header};

    fn set_test_jwt_secret() {
        std::env::set_var("JWT_SECRET", "sentinel-test-jwt-secret");
    }

    fn issue_access_token_with_role(role: &str) -> String {
        issue_access_token(role, Duration::hours(2))
    }

    fn issue_access_token(role: &str, lifetime: Duration) -> String {
        set_test_jwt_secret();
        let now = Utc::now();
        let claims = TokenClaims {
            sub: "test-user-id".to_string(),
            email: "test@example.com".to_string(),
            role: role.to_string(),
            legal_consent_accepted: true,
            token_type: None,
            credential_epoch: 0,
            session_family: None,
            exp: (now + lifetime).timestamp(),
            iat: now.timestamp(),
        };

        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret("sentinel-test-jwt-secret".as_bytes()),
        )
        .expect("access token creation should succeed")
    }

    fn issue_refresh_token_with_role(role: &str) -> String {
        set_test_jwt_secret();
        let now = Utc::now();
        let claims = RefreshTokenClaims {
            sub: "test-user-id".to_string(),
            email: "test@example.com".to_string(),
            role: role.to_string(),
            legal_consent_accepted: true,
            token_type: "refresh".to_string(),
            jti: "test-jti".to_string(),
            credential_epoch: 0,
            session_family: None,
            exp: (now + Duration::hours(24)).timestamp(),
            iat: now.timestamp(),
        };

        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret("sentinel-test-jwt-secret".as_bytes()),
        )
        .expect("refresh token creation should succeed")
    }

    #[test]
    fn verify_token_rejects_unknown_or_malformed_roles() {
        let token = issue_access_token_with_role("  malformed-role  ");
        let error = verify_token(&token).expect_err("malformed role must be rejected");

        match error {
            AppError::Unauthorized(message) => {
                assert!(message.contains("Unsupported token role"));
            }
            other => panic!("expected unauthorized error, got: {other:?}"),
        }
    }

    #[test]
    fn verify_refresh_token_rejects_unknown_or_malformed_roles() {
        let token = issue_refresh_token_with_role("  malformed-role  ");
        let error = verify_refresh_token(&token)
            .expect_err("malformed role must be rejected for refresh tokens");

        match error {
            AppError::Unauthorized(message) => {
                assert!(message.contains("Unsupported token role"));
            }
            other => panic!("expected unauthorized error, got: {other:?}"),
        }
    }

    #[test]
    fn access_and_refresh_tokens_are_accepted_only_for_their_own_purpose() {
        set_test_jwt_secret();
        let access =
            super::generate_access_token("test-user-id", "test@example.com", "guard", true)
                .expect("access token issuance should succeed");
        let refresh = issue_refresh_token_with_role("guard");

        assert!(verify_token(&access).is_ok());
        assert!(verify_refresh_token(&refresh).is_ok());
        assert!(matches!(
            verify_token(&refresh),
            Err(AppError::Unauthorized(_))
        ));
        assert!(matches!(
            verify_refresh_token(&access),
            Err(AppError::Unauthorized(_))
        ));
    }

    #[test]
    fn recently_expired_access_token_is_rejected() {
        let expired = issue_access_token("guard", Duration::seconds(-5));
        assert!(matches!(
            verify_token(&expired),
            Err(AppError::Unauthorized(_))
        ));
    }

    #[test]
    fn verify_token_maps_legacy_user_role_claims_to_guard() {
        let token = issue_access_token_with_role("user");
        let claims = verify_token(&token).expect("legacy user role should map to guard");

        assert_eq!(claims.role, "guard");
    }

    #[test]
    fn verify_refresh_token_maps_legacy_user_role_claims_to_guard() {
        let token = issue_refresh_token_with_role("user");
        let claims = verify_refresh_token(&token)
            .expect("legacy user role should map to guard for refresh tokens");

        assert_eq!(claims.role, "guard");
    }

    #[test]
    fn normalize_authenticated_role_accepts_operational_roles() {
        assert_eq!(
            normalize_authenticated_role("  SUPERVISOR ").expect("role should be accepted"),
            "supervisor"
        );
        assert_eq!(
            normalize_authenticated_role("admin").expect("role should be accepted"),
            "admin"
        );
    }

    #[test]
    fn can_manage_role_enforces_strict_role_hierarchy() {
        let roles = ["guard", "supervisor", "admin", "superadmin"];

        for (actor_index, actor_role) in roles.iter().enumerate() {
            for (target_index, target_role) in roles.iter().enumerate() {
                assert_eq!(
                    can_manage_role(actor_role, target_role),
                    actor_index > target_index,
                    "unexpected decision for {actor_role} managing {target_role}"
                );
            }
        }
    }

    #[test]
    fn can_manage_role_normalizes_roles_and_denies_unknown_roles() {
        assert!(can_manage_role("  SUPERADMIN ", " Guard "));
        assert!(can_manage_role("ADMIN", "supervisor"));
        assert!(!can_manage_role("supervisor", " SUPERVISOR "));
        assert!(!can_manage_role("unknown", "guard"));
        assert!(!can_manage_role("superadmin", "unknown"));
    }

    #[test]
    fn supervisor_can_create_only_guard_accounts() {
        assert!(can_create_role("supervisor", "guard"));
        assert!(!can_create_role("supervisor", "supervisor"));
        assert!(!can_create_role("supervisor", "admin"));
        assert!(!can_create_role("supervisor", "superadmin"));
        assert!(!can_create_role("supervisor", "unknown"));
    }

    #[test]
    fn operational_request_permissions_follow_requester_and_reviewer_roles() {
        assert!(has_permission("guard", "create_operational_request"));
        assert!(has_permission("supervisor", "create_operational_request"));
        assert!(!has_permission("admin", "create_operational_request"));
        assert!(has_permission("superadmin", "create_operational_request"));

        assert!(!has_permission("supervisor", "review_operational_requests"));
        assert!(has_permission("admin", "review_operational_requests"));
        assert!(has_permission("superadmin", "review_operational_requests"));
    }

    #[test]
    fn superadmin_includes_admin_and_supervisor_permissions() {
        for role in ["admin", "supervisor"] {
            for permission in super::role_permissions(role) {
                assert!(
                    has_permission("superadmin", permission),
                    "Missing {role} permission: {permission}"
                );
            }
        }
    }

    #[test]
    fn only_admin_roles_can_approve_guard_registrations() {
        assert!(has_permission("admin", "approve_guard_registration"));
        assert!(has_permission("superadmin", "approve_guard_registration"));
        assert!(!has_permission("supervisor", "approve_guard_registration"));
        assert!(!has_permission("guard", "approve_guard_registration"));
    }

    #[test]
    fn extract_requester_ignores_proxy_headers_by_default() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.10, 198.51.100.7"),
        );

        assert_eq!(
            extract_requester_with_proxy_trust(&headers, false),
            "unknown-client"
        );
    }

    #[test]
    fn extract_requester_uses_proxy_headers_when_explicitly_enabled() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.10, 198.51.100.7"),
        );

        assert_eq!(
            extract_requester_with_proxy_trust(&headers, true),
            "203.0.113.10"
        );
    }
}
