use axum::{body::Body, extract::State, http::Request, middleware::Next, response::Response};
use sqlx::PgPool;
use std::sync::Arc;

use crate::{error::AppError, utils};

fn log_denied_access(path: &str, role: &str, reason: &str) {
    tracing::warn!(path = %path, role = %role, reason = %reason, "authorization denied");
}

pub fn has_tracking_access_role(role: &str) -> bool {
    matches!(
        utils::normalize_role(role).as_str(),
        "superadmin" | "admin" | "supervisor" | "guard"
    )
}

fn is_legal_bootstrap_path(path: &str) -> bool {
    path == "/api/logout"
        || path == "/api/auth/logout"
        || path == "/api/legal/consent"
        || path == "/api/legal/consent/status"
}

fn enforce_legal_consent(path: &str, claims: &utils::TokenClaims) -> Result<(), AppError> {
    if claims.legal_consent_accepted || is_legal_bootstrap_path(path) {
        return Ok(());
    }

    Err(AppError::Forbidden(
        "Legal consent required. Please accept Terms of Agreement to continue.".to_string(),
    ))
}

pub async fn validate_current_account(
    db: &PgPool,
    path: &str,
    claims: &utils::TokenClaims,
) -> Result<(), AppError> {
    let account = sqlx::query_as::<_, (String, bool)>(
        r#"SELECT role, consent_accepted_at IS NOT NULL
           FROM users
           WHERE id = $1 AND verified IS TRUE
             AND LOWER(BTRIM(COALESCE(status, 'active'))) = 'active'
             AND COALESCE(approval_status, 'approved') = 'approved'
             AND credential_epoch = $2
             AND ($3::VARCHAR IS NULL OR EXISTS (
                 SELECT 1 FROM refresh_token_sessions
                 WHERE user_id = $1 AND session_family = $3
                   AND revoked_at IS NULL AND expires_at > CURRENT_TIMESTAMP
             ))"#,
    )
    .bind(&claims.sub)
    .bind(claims.credential_epoch)
    .bind(claims.session_family.as_deref())
    .fetch_optional(db)
    .await
    .map_err(|error| {
        AppError::DatabaseError(format!("Failed to validate access account: {error}"))
    })?;

    let (role, consent_accepted) = account.ok_or_else(|| {
        AppError::Unauthorized("Account is no longer available for this session".to_string())
    })?;
    if utils::normalize_authenticated_role(&role)? != claims.role {
        return Err(AppError::Unauthorized(
            "Account permissions changed. Refresh the session to continue.".to_string(),
        ));
    }

    if !consent_accepted && !is_legal_bootstrap_path(path) {
        return Err(AppError::Forbidden(
            "Legal consent required. Please accept Terms of Agreement to continue.".to_string(),
        ));
    }
    enforce_legal_consent(path, claims)
}

pub async fn require_current_account(
    State(db): State<Arc<PgPool>>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    let token = utils::extract_bearer_token(req.headers())?;
    let claims = utils::verify_token(&token)?;
    validate_current_account(db.as_ref(), req.uri().path(), &claims).await?;
    Ok(next.run(req).await)
}

async fn authorize_permission(
    req: Request<Body>,
    next: Next,
    permission: &'static str,
) -> Result<Response, AppError> {
    let path = req.uri().path().to_string();
    let token = utils::extract_bearer_token(req.headers())?;
    let claims = utils::verify_token(&token)?;

    enforce_legal_consent(&path, &claims)?;

    if !utils::has_permission(&claims.role, permission) {
        log_denied_access(
            &path,
            &utils::normalize_role(&claims.role),
            &format!("missing permission {}", permission),
        );
        return Err(AppError::Forbidden(format!(
            "Missing required permission: {}",
            permission
        )));
    }

    Ok(next.run(req).await)
}

pub async fn require_authenticated(req: Request<Body>, next: Next) -> Result<Response, AppError> {
    let path = req.uri().path().to_string();
    let token = utils::extract_bearer_token(req.headers())?;
    let claims = utils::verify_token(&token)?;
    let _validated_role = utils::normalize_authenticated_role(&claims.role)?;
    enforce_legal_consent(&path, &claims)?;
    Ok(next.run(req).await)
}

pub async fn require_superadmin(req: Request<Body>, next: Next) -> Result<Response, AppError> {
    let path = req.uri().path().to_string();
    let token = utils::extract_bearer_token(req.headers())?;
    let claims = utils::verify_token(&token)?;
    enforce_legal_consent(&path, &claims)?;

    let role = utils::normalize_role(&claims.role);
    if role != "superadmin" {
        log_denied_access(&path, &role, "superadmin role required");
        return Err(AppError::Forbidden(
            "This endpoint is restricted to superadmin accounts".to_string(),
        ));
    }

    Ok(next.run(req).await)
}

pub async fn require_tracking_access(req: Request<Body>, next: Next) -> Result<Response, AppError> {
    let path = req.uri().path().to_string();
    let token = utils::extract_bearer_token(req.headers())?;
    let claims = utils::verify_token(&token)?;
    enforce_legal_consent(&path, &claims)?;

    let role = utils::normalize_role(&claims.role);
    if !has_tracking_access_role(&role) {
        log_denied_access(&path, &role, "tracking scope requires an operational role");
        return Err(AppError::Forbidden(
            "Tracking endpoints are limited to authenticated operational roles".to_string(),
        ));
    }

    Ok(next.run(req).await)
}

pub async fn require_manage_users(req: Request<Body>, next: Next) -> Result<Response, AppError> {
    authorize_permission(req, next, "create_user").await
}

pub async fn require_manage_guard_passwords(
    req: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    authorize_permission(req, next, "manage_guard_passwords").await
}

pub async fn require_guard_approval_management(
    req: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    authorize_permission(req, next, "approve_guard_registration").await
}

pub async fn require_firearm_management(
    req: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    authorize_permission(req, next, "manage_firearms").await
}

pub async fn require_firearm_allocation(
    req: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    authorize_permission(req, next, "allocate_firearm").await
}

pub async fn require_armored_car_management(
    req: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    authorize_permission(req, next, "manage_armored_cars").await
}

pub async fn require_mission_management(
    req: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    authorize_permission(req, next, "manage_missions").await
}

pub async fn require_mdr_management(req: Request<Body>, next: Next) -> Result<Response, AppError> {
    authorize_permission(req, next, "manage_mdr").await
}

pub async fn require_schedule_management(
    req: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    authorize_permission(req, next, "manage_schedules").await
}

pub async fn require_analytics_view(req: Request<Body>, next: Next) -> Result<Response, AppError> {
    authorize_permission(req, next, "view_analytics").await
}

pub async fn require_trip_management(req: Request<Body>, next: Next) -> Result<Response, AppError> {
    authorize_permission(req, next, "manage_trip_status").await
}

pub async fn require_notifications_management(
    req: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    authorize_permission(req, next, "manage_notifications").await
}

pub async fn require_operational_request_review(
    req: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    authorize_permission(req, next, "review_operational_requests").await
}

pub async fn require_operational_request_fulfillment(
    req: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    authorize_permission(req, next, "fulfill_operational_requests").await
}

pub async fn require_operational_request_creation(
    req: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    authorize_permission(req, next, "create_operational_request").await
}

pub async fn require_merit_view(req: Request<Body>, next: Next) -> Result<Response, AppError> {
    authorize_permission(req, next, "view_merit").await
}

pub async fn require_merit_manage(req: Request<Body>, next: Next) -> Result<Response, AppError> {
    authorize_permission(req, next, "manage_merit").await
}

#[cfg(test)]
mod tests {
    use super::has_tracking_access_role;

    #[test]
    fn tracking_access_includes_all_operational_roles() {
        assert!(has_tracking_access_role("superadmin"));
        assert!(has_tracking_access_role("admin"));
        assert!(has_tracking_access_role("supervisor"));
        assert!(has_tracking_access_role("guard"));
    }

    #[test]
    fn tracking_access_rejects_legacy_and_unknown_roles() {
        assert!(!has_tracking_access_role("user"));
        assert!(!has_tracking_access_role("guest"));
        assert!(!has_tracking_access_role("   "));
    }
}
