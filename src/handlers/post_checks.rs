use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    middleware::from_fn,
    routing::{delete, get, post, put},
    Json, Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};

use crate::{
    error::{AppError, AppResult},
    middleware::authz::require_authenticated,
    services::post_check_service::{lock_post_checks, reconcile_in_flight, trigger_manual_check},
    utils::{self, TokenClaims},
};

type Pool = State<Arc<PgPool>>;
type Time = DateTime<Utc>;

pub fn router() -> Router<Arc<PgPool>> {
    Router::new()
        .route("/api/post-checks/mine", get(mine))
        .route("/api/post-checks/manage", get(manage))
        .route("/api/post-checks/trigger", post(trigger))
        .route("/api/post-checks/:id/respond", post(respond))
        .route("/api/post-checks/:id/resolve", put(resolve))
        .route("/api/post-checks/sites/:site_id", put(configure))
        .route("/api/post-checks/exceptions", post(create_exception))
        .route("/api/post-checks/exceptions/:id", delete(revoke_exception))
        .route_layer(from_fn(require_authenticated))
}

fn database_error(error: sqlx::Error) -> AppError {
    AppError::DatabaseError(format!("Post checks: {error}"))
}

async fn actor(db: &PgPool, headers: &HeaderMap, minimum_role: &str) -> AppResult<TokenClaims> {
    let claims = utils::require_min_role(headers, minimum_role)?;
    let active: bool = sqlx::query_scalar(
        r#"SELECT EXISTS (
            SELECT 1 FROM users WHERE id = $1 AND LOWER(BTRIM(role)) = $2
              AND COALESCE(status, 'active') = 'active' AND verified = true
              AND COALESCE(approval_status, 'approved') = 'approved'
        )"#,
    )
    .bind(&claims.sub)
    .bind(utils::normalize_role(&claims.role))
    .fetch_one(db)
    .await
    .map_err(database_error)?;
    if !active {
        return Err(AppError::Forbidden("An active account is required.".into()));
    }
    Ok(claims)
}

fn can_configure(claims: &TokenClaims) -> bool {
    matches!(
        utils::normalize_role(&claims.role).as_str(),
        "admin" | "superadmin"
    )
}

fn require_guard(claims: &TokenClaims) -> AppResult<()> {
    if utils::normalize_role(&claims.role) != "guard" {
        return Err(AppError::Forbidden(
            "This action is for the assigned guard.".into(),
        ));
    }
    Ok(())
}

async fn begin_change(db: &PgPool) -> AppResult<(Transaction<'_, Postgres>, Time)> {
    let mut tx = db.begin().await.map_err(database_error)?;
    lock_post_checks(&mut tx).await.map_err(database_error)?;
    let now = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .map_err(database_error)?;
    Ok((tx, now))
}

async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: &str,
    action: &str,
    record_id: &str,
    details: serde_json::Value,
) -> AppResult<()> {
    sqlx::query(
        r#"INSERT INTO audit_logs (id, actor_user_id, action_key, entity_type, entity_id, result, metadata)
           VALUES ($1, $2, $3, 'post_checks', $4, 'success', $5)"#,
    )
    .bind(utils::generate_id())
    .bind(actor_id)
    .bind(action)
    .bind(record_id)
    .bind(details)
    .execute(&mut **tx)
    .await
    .map_err(database_error)?;
    Ok(())
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct Check {
    id: String,
    shift_id: String,
    guard_id: String,
    guard_name: String,
    site_id: String,
    site_name: String,
    shift_start_at: Option<Time>,
    shift_end_at: Option<Time>,
    sent_at: Time,
    due_at: Time,
    responded_at: Option<Time>,
    missed_at: Option<Time>,
    cancelled_at: Option<Time>,
    resolved_at: Option<Time>,
    resolved_by: Option<String>,
    resolved_by_name: Option<String>,
    method: Option<String>,
    outcome: Option<String>,
    notes: Option<String>,
}

impl Check {
    fn for_guard(mut self) -> Self {
        self.resolved_by = None;
        self.resolved_by_name = None;
        self.notes = None;
        self
    }
}

// Keep these field selections shared by the list and the mutation responses.
const CHECKS: &str = r#"
    SELECT p.id, p.shift_id, p.guard_id,
           COALESCE(NULLIF(u.full_name, ''), u.username, 'Guard account unavailable') AS guard_name,
           p.site_id, COALESCE(s.name, 'Post unavailable') AS site_name,
           p.shift_start_time AS shift_start_at, p.shift_end_time AS shift_end_at,
           p.sent_at, p.due_at, p.responded_at, p.missed_at, p.cancelled_at,
           p.resolved_at, p.resolved_by, COALESCE(NULLIF(reviewer.full_name, ''), reviewer.username) AS resolved_by_name,
           p.method, p.outcome, p.notes
    FROM post_checks p
    LEFT JOIN users u ON u.id = p.guard_id
    LEFT JOIN users reviewer ON reviewer.id = p.resolved_by
    LEFT JOIN client_sites s ON s.id = p.site_id
    LEFT JOIN post_check_sites c ON c.site_id = p.site_id
    WHERE p.sent_at IS NOT NULL
"#;

async fn mine(State(db): Pool, headers: HeaderMap) -> AppResult<Json<serde_json::Value>> {
    let guard = actor(&db, &headers, "guard").await?;
    require_guard(&guard)?;
    let query = format!(
        "{CHECKS} AND p.guard_id = $1 AND p.sent_at >= NOW() - INTERVAL '7 days' ORDER BY p.sent_at DESC"
    );
    let checks = sqlx::query_as::<_, Check>(&query)
        .bind(guard.sub)
        .fetch_all(db.as_ref())
        .await
        .map_err(database_error)?
        .into_iter()
        .map(Check::for_guard)
        .collect::<Vec<_>>();
    Ok(Json(serde_json::json!({ "checks": checks })))
}

async fn get_check(tx: &mut Transaction<'_, Postgres>, id: &str) -> AppResult<Check> {
    let query = format!("{CHECKS} AND p.id = $1");
    sqlx::query_as(&query)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(database_error)?
        .ok_or_else(|| AppError::NotFound("Post check unavailable.".into()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManualCheck {
    shift_id: String,
    guard_id: String,
    site_id: String,
    request_id: uuid::Uuid,
}

async fn trigger(
    State(db): Pool,
    headers: HeaderMap,
    Json(request): Json<ManualCheck>,
) -> AppResult<Json<Check>> {
    let admin = actor(&db, &headers, "admin").await?;
    let (mut tx, now) = begin_change(&db).await?;
    let id = request.request_id.to_string();
    if trigger_manual_check(
        &mut tx,
        now,
        &request.shift_id,
        &request.guard_id,
        &request.site_id,
        &id,
        &admin.sub,
    )
    .await?
    {
        audit(
            &mut tx,
            &admin.sub,
            "POST_CHECK_MANUALLY_TRIGGERED",
            &id,
            serde_json::json!({ "shiftId": request.shift_id, "guardId": request.guard_id, "siteId": request.site_id }),
        )
        .await?;
    }
    let check = get_check(&mut tx, &id).await?;
    tx.commit().await.map_err(database_error)?;
    Ok(Json(check))
}

async fn respond(
    State(db): Pool,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult<Json<Check>> {
    let guard = actor(&db, &headers, "guard").await?;
    require_guard(&guard)?;
    let (mut tx, now) = begin_change(&db).await?;
    let check = get_check(&mut tx, &id).await?;
    if check.guard_id != guard.sub {
        return Err(AppError::NotFound("Post check unavailable.".into()));
    }
    if check.responded_at.is_none() {
        reconcile_in_flight(&mut tx, now)
            .await
            .map_err(database_error)?;
        if get_check(&mut tx, &id).await?.cancelled_at.is_some() {
            tx.commit().await.map_err(database_error)?;
            return Err(AppError::Conflict("This post check was cancelled.".into()));
        }
        sqlx::query("UPDATE post_checks SET responded_at = $2 WHERE id = $1")
            .bind(&id)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(database_error)?;
        sqlx::query("UPDATE notifications SET read = true, updated_at = $2 WHERE id = $1 AND type = 'post_check_prompt'")
            .bind(&id)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(database_error)?;
        audit(
            &mut tx,
            &guard.sub,
            "POST_CHECK_RESPONDED",
            &id,
            serde_json::json!({ "late": now > check.due_at }),
        )
        .await?;
    }
    let check = get_check(&mut tx, &id).await?.for_guard();
    tx.commit().await.map_err(database_error)?;
    Ok(Json(check))
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct Site {
    id: String,
    name: String,
    enabled: bool,
    response_minutes: i32,
    supervisor_id: Option<String>,
}

#[derive(Serialize, sqlx::FromRow)]
struct Supervisor {
    id: String,
    name: String,
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct Shift {
    id: String,
    guard_id: String,
    guard_name: String,
    site_id: String,
    site_name: String,
    start_at: Time,
    end_at: Time,
    phone_last_seen_at: Option<Time>,
    guard_last_verified_at: Option<Time>,
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct Exception {
    id: String,
    shift_id: String,
    kind: String,
    starts_at: Time,
    ends_at: Time,
}

const SUPERVISORS: &str = r#"
    SELECT id, COALESCE(NULLIF(full_name, ''), username) AS name FROM users
    WHERE LOWER(BTRIM(role)) = 'supervisor' AND verified = true
      AND COALESCE(status, 'active') = 'active'
      AND COALESCE(approval_status, 'approved') = 'approved'
"#;

async fn manage(State(db): Pool, headers: HeaderMap) -> AppResult<Json<serde_json::Value>> {
    let manager = actor(&db, &headers, "supervisor").await?;
    let admin = can_configure(&manager);
    let check_query = format!(
        "{CHECKS}
         AND ($2 OR c.supervisor_id = $1)
         AND ((p.missed_at IS NOT NULL AND p.resolved_at IS NULL) OR p.sent_at >= NOW() - INTERVAL '7 days')
         ORDER BY (p.missed_at IS NOT NULL AND p.resolved_at IS NULL) DESC, p.sent_at DESC"
    );
    let checks = sqlx::query_as::<_, Check>(&check_query)
        .bind(&manager.sub)
        .bind(admin)
        .fetch_all(db.as_ref())
        .await
        .map_err(database_error)?;

    let sites = sqlx::query_as::<_, Site>(
        r#"SELECT s.id, s.name, COALESCE(c.enabled, false) AS enabled,
                  COALESCE(c.response_minutes, 5) AS response_minutes, c.supervisor_id
           FROM client_sites s LEFT JOIN post_check_sites c ON c.site_id = s.id
           WHERE s.is_active AND ($2 OR (c.enabled AND c.supervisor_id = $1))
           ORDER BY s.name, s.id"#,
    )
    .bind(&manager.sub)
    .bind(admin)
    .fetch_all(db.as_ref())
    .await
    .map_err(database_error)?;

    let supervisors = if admin {
        sqlx::query_as::<_, Supervisor>(&format!("{SUPERVISORS} ORDER BY name, id"))
            .fetch_all(db.as_ref())
            .await
            .map_err(database_error)?
    } else {
        Vec::new()
    };

    let shifts = sqlx::query_as::<_, Shift>(
        r#"SELECT a.shift_id AS id, a.guard_id, a.site_id,
                  COALESCE(NULLIF(u.full_name, ''), u.username) AS guard_name,
                  s.name AS site_name, a.start_time AS start_at, a.end_time AS end_at,
                  o.recorded_at AS phone_last_seen_at,
                  (SELECT MAX(p.resolved_at) FROM post_checks p
                   WHERE p.shift_id = a.shift_id AND p.site_id = a.site_id AND p.guard_id = a.guard_id
                     AND p.sent_at >= a.start_time AND p.sent_at < a.end_time
                     AND p.outcome = 'confirmed_present') AS guard_last_verified_at
           FROM post_check_assignments a
           JOIN users u ON u.id = a.guard_id
           JOIN client_sites s ON s.id = a.site_id
           LEFT JOIN post_check_site_observations o ON o.shift_id = a.shift_id
             AND o.guard_id = a.guard_id AND o.site_id = a.site_id
             AND o.recorded_at >= a.start_time AND o.recorded_at < a.end_time
           WHERE ($2 OR a.supervisor_id = $1) AND a.end_time > NOW()
             AND a.start_time < NOW() + INTERVAL '14 days'
           ORDER BY a.start_time, a.shift_id"#,
    )
    .bind(&manager.sub)
    .bind(admin)
    .fetch_all(db.as_ref())
    .await
    .map_err(database_error)?;

    let exceptions = sqlx::query_as::<_, Exception>(
        r#"SELECT e.id, e.shift_id, e.kind, e.starts_at, e.ends_at
           FROM post_check_exceptions e JOIN post_check_assignments a
             ON a.shift_id = e.shift_id AND a.guard_id = e.guard_id AND a.site_id = e.site_id
           WHERE ($2 OR a.supervisor_id = $1) AND e.revoked_at IS NULL AND e.ends_at > NOW()
           ORDER BY e.starts_at, e.id"#,
    )
    .bind(&manager.sub)
    .bind(admin)
    .fetch_all(db.as_ref())
    .await
    .map_err(database_error)?;
    Ok(Json(serde_json::json!({
        "checks": checks,
        "sites": sites,
        "supervisors": supervisors,
        "shifts": shifts,
        "exceptions": exceptions,
        "canConfigure": admin,
    })))
}

#[derive(Deserialize)]
struct Resolution {
    method: String,
    outcome: String,
    notes: Option<String>,
}

async fn resolve(
    State(db): Pool,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(resolution): Json<Resolution>,
) -> AppResult<Json<Check>> {
    let manager = actor(&db, &headers, "supervisor").await?;
    if !matches!(
        resolution.method.as_str(),
        "phone" | "site_contact" | "in_person"
    ) || !matches!(
        resolution.outcome.as_str(),
        "confirmed_present" | "confirmed_away" | "unable_to_verify"
    ) {
        return Err(AppError::BadRequest(
            "Choose a verification method and outcome.".into(),
        ));
    }
    let notes = resolution
        .notes
        .as_deref()
        .map(str::trim)
        .filter(|notes| !notes.is_empty());
    if notes.is_some_and(|notes| notes.chars().count() > 1000) {
        return Err(AppError::BadRequest(
            "Keep notes within 1,000 characters.".into(),
        ));
    }
    let (mut tx, now) = begin_change(&db).await?;
    let allowed: bool = sqlx::query_scalar(
        r#"SELECT EXISTS (
            SELECT 1 FROM post_checks p LEFT JOIN post_check_sites c ON c.site_id = p.site_id
            WHERE p.id = $1 AND p.sent_at IS NOT NULL AND ($3 OR c.supervisor_id = $2)
        )"#,
    )
    .bind(&id)
    .bind(&manager.sub)
    .bind(can_configure(&manager))
    .fetch_one(&mut *tx)
    .await
    .map_err(database_error)?;
    if !allowed {
        return Err(AppError::NotFound("Post check unavailable.".into()));
    }
    reconcile_in_flight(&mut tx, now)
        .await
        .map_err(database_error)?;
    let check = get_check(&mut tx, &id).await?;
    if check.missed_at.is_none() || check.cancelled_at.is_some() {
        tx.commit().await.map_err(database_error)?;
        return Err(AppError::Conflict(
            "Only missed post checks need follow-up.".into(),
        ));
    }
    if check.resolved_at.is_some() {
        if check.resolved_by.as_deref() == Some(manager.sub.as_str())
            && check.method.as_deref() == Some(resolution.method.as_str())
            && check.outcome.as_deref() == Some(resolution.outcome.as_str())
            && check.notes.as_deref() == notes
        {
            tx.commit().await.map_err(database_error)?;
            return Ok(Json(check));
        }
        return Err(AppError::Conflict(
            "This follow-up was already recorded.".into(),
        ));
    }
    sqlx::query(
        "UPDATE post_checks SET resolved_at = $2, resolved_by = $3, method = $4, outcome = $5, notes = $6 WHERE id = $1",
    )
    .bind(&id)
    .bind(now)
    .bind(&manager.sub)
    .bind(&resolution.method)
    .bind(&resolution.outcome)
    .bind(notes)
    .execute(&mut *tx)
    .await
    .map_err(database_error)?;
    audit(
        &mut tx,
        &manager.sub,
        "POST_CHECK_FOLLOW_UP_RECORDED",
        &id,
        serde_json::json!({ "method": resolution.method, "outcome": resolution.outcome }),
    )
    .await?;
    let check = get_check(&mut tx, &id).await?;
    tx.commit().await.map_err(database_error)?;
    Ok(Json(check))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SiteSettings {
    enabled: bool,
    response_minutes: i32,
    supervisor_id: Option<String>,
}

async fn configure(
    State(db): Pool,
    headers: HeaderMap,
    Path(site_id): Path<String>,
    Json(settings): Json<SiteSettings>,
) -> AppResult<Json<Site>> {
    let admin = actor(&db, &headers, "admin").await?;
    if !(2..=30).contains(&settings.response_minutes) {
        return Err(AppError::BadRequest(
            "Set a response window of 2 to 30 minutes.".into(),
        ));
    }
    if settings.enabled && settings.supervisor_id.is_none() {
        return Err(AppError::BadRequest(
            "Assign a supervisor before enabling post checks.".into(),
        ));
    }
    let (mut tx, now) = begin_change(&db).await?;
    let name: String =
        sqlx::query_scalar("SELECT name FROM client_sites WHERE id = $1 AND is_active")
            .bind(&site_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(database_error)?
            .ok_or_else(|| AppError::NotFound("Active post unavailable.".into()))?;
    if let Some(supervisor) = settings.supervisor_id.as_deref() {
        let query = format!("{SUPERVISORS} AND id = $1");
        if sqlx::query_as::<_, Supervisor>(&query)
            .bind(supervisor)
            .fetch_optional(&mut *tx)
            .await
            .map_err(database_error)?
            .is_none()
        {
            return Err(AppError::BadRequest("Choose an active supervisor.".into()));
        }
    }
    reconcile_in_flight(&mut tx, now)
        .await
        .map_err(database_error)?;
    let result = sqlx::query(
        r#"INSERT INTO post_check_sites (site_id, enabled, response_minutes, supervisor_id)
           VALUES ($1, $2, $3, $4)
           ON CONFLICT (site_id) DO UPDATE SET enabled = EXCLUDED.enabled,
              response_minutes = EXCLUDED.response_minutes, supervisor_id = EXCLUDED.supervisor_id,
              updated_at = $5
           WHERE (post_check_sites.enabled, post_check_sites.response_minutes, post_check_sites.supervisor_id)
             IS DISTINCT FROM (EXCLUDED.enabled, EXCLUDED.response_minutes, EXCLUDED.supervisor_id)"#,
    )
    .bind(&site_id)
    .bind(settings.enabled)
    .bind(settings.response_minutes)
    .bind(&settings.supervisor_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(database_error)?;
    if result.rows_affected() > 0 {
        if !settings.enabled {
            // Reconcile against the disabled policy before returning success.
            reconcile_in_flight(&mut tx, now)
                .await
                .map_err(database_error)?;
        }
        audit(
            &mut tx,
            &admin.sub,
            "POST_CHECK_SITE_CONFIGURED",
            &site_id,
            serde_json::json!({ "enabled": settings.enabled, "responseMinutes": settings.response_minutes, "supervisorId": settings.supervisor_id }),
        )
        .await?;
    }
    tx.commit().await.map_err(database_error)?;
    Ok(Json(Site {
        id: site_id,
        name,
        enabled: settings.enabled,
        response_minutes: settings.response_minutes,
        supervisor_id: settings.supervisor_id,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExceptionInput {
    shift_id: String,
    kind: String,
    starts_at: Time,
    ends_at: Time,
}

#[derive(sqlx::FromRow)]
struct Assignment {
    guard_id: String,
    site_id: String,
    start_time: Time,
    end_time: Time,
}

async fn create_exception(
    State(db): Pool,
    headers: HeaderMap,
    Json(input): Json<ExceptionInput>,
) -> AppResult<Json<Exception>> {
    let manager = actor(&db, &headers, "supervisor").await?;
    if !matches!(input.kind.as_str(), "break" | "patrol" | "relief") {
        return Err(AppError::BadRequest(
            "Choose a break, patrol, or relief handoff.".into(),
        ));
    }
    let (mut tx, now) = begin_change(&db).await?;
    let assignment: Assignment = sqlx::query_as(
        r#"SELECT guard_id, site_id, start_time, end_time FROM post_check_assignments
           WHERE shift_id = $1 AND ($3 OR supervisor_id = $2)"#,
    )
    .bind(&input.shift_id)
    .bind(&manager.sub)
    .bind(can_configure(&manager))
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_error)?
    .ok_or_else(|| AppError::NotFound("Pilot shift unavailable.".into()))?;
    let duplicate = sqlx::query_as::<_, Exception>(
        r#"SELECT id, shift_id, kind, starts_at, ends_at FROM post_check_exceptions
           WHERE shift_id = $1 AND guard_id = $2 AND site_id = $3 AND kind = $4
             AND starts_at = $5 AND ends_at = $6 AND revoked_at IS NULL"#,
    )
    .bind(&input.shift_id)
    .bind(&assignment.guard_id)
    .bind(&assignment.site_id)
    .bind(&input.kind)
    .bind(input.starts_at)
    .bind(input.ends_at)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_error)?;
    if let Some(exception) = duplicate {
        return Ok(Json(exception));
    }
    if input.starts_at < assignment.start_time
        || input.ends_at > assignment.end_time
        || input.starts_at >= input.ends_at
        || input.ends_at <= now
    {
        return Err(AppError::BadRequest(
            "Choose a time window within the shift that has yet to end.".into(),
        ));
    }
    let exception = sqlx::query_as::<_, Exception>(
        r#"INSERT INTO post_check_exceptions (id, shift_id, guard_id, site_id, kind, starts_at, ends_at, created_by, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
           RETURNING id, shift_id, kind, starts_at, ends_at"#,
    )
    .bind(utils::generate_id())
    .bind(&input.shift_id)
    .bind(&assignment.guard_id)
    .bind(&assignment.site_id)
    .bind(&input.kind)
    .bind(input.starts_at)
    .bind(input.ends_at)
    .bind(&manager.sub)
    .bind(now)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_error)?;
    reconcile_in_flight(&mut tx, now)
        .await
        .map_err(database_error)?;
    audit(
        &mut tx,
        &manager.sub,
        "POST_CHECK_EXCEPTION_RECORDED",
        &exception.id,
        serde_json::json!({ "shiftId": exception.shift_id, "kind": exception.kind, "startsAt": exception.starts_at, "endsAt": exception.ends_at }),
    )
    .await?;
    tx.commit().await.map_err(database_error)?;
    Ok(Json(exception))
}

async fn revoke_exception(
    State(db): Pool,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    let manager = actor(&db, &headers, "supervisor").await?;
    let (mut tx, now) = begin_change(&db).await?;
    let revoked: Option<Time> = sqlx::query_scalar(
        r#"SELECT e.revoked_at FROM post_check_exceptions e
           LEFT JOIN post_check_sites c ON c.site_id = e.site_id
           WHERE e.id = $1 AND ($3 OR c.supervisor_id = $2)"#,
    )
    .bind(&id)
    .bind(&manager.sub)
    .bind(can_configure(&manager))
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_error)?
    .ok_or_else(|| AppError::NotFound("Post check exception unavailable.".into()))?;
    if revoked.is_none() {
        reconcile_in_flight(&mut tx, now)
            .await
            .map_err(database_error)?;
        sqlx::query("UPDATE post_check_exceptions SET revoked_at = $2 WHERE id = $1")
            .bind(&id)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(database_error)?;
        audit(
            &mut tx,
            &manager.sub,
            "POST_CHECK_EXCEPTION_REVOKED",
            &id,
            serde_json::json!({}),
        )
        .await?;
    }
    tx.commit().await.map_err(database_error)?;
    Ok(StatusCode::NO_CONTENT)
}
