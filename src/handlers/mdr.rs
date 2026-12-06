use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::json;
use sqlx::{PgExecutor, PgPool};
use std::sync::Arc;

use crate::{
    error::{AppError, AppResult},
    models::{MdrImportBatch, MdrStagingRow},
    services::{
        mdr_data_cleansing, mdr_import_service, mdr_resource_service, mdr_workbook_service,
    },
    utils,
};

async fn insert_mdr_audit_event<'e>(
    executor: impl PgExecutor<'e>,
    actor_user_id: Option<&str>,
    action_key: &str,
    entity_type: &str,
    entity_id: &str,
    result: &str,
    reason: Option<&str>,
    metadata: serde_json::Value,
) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO audit_logs (id, actor_user_id, action_key, entity_type, entity_id, result, reason, metadata) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(utils::generate_id())
    .bind(actor_user_id)
    .bind(action_key)
    .bind(entity_type)
    .bind(entity_id)
    .bind(result)
    .bind(reason)
    .bind(metadata)
    .execute(executor)
    .await
    .map_err(|error| AppError::DatabaseError(format!("Failed to record MDR audit event: {error}")))?;
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MdrImportRequest {
    pub filename: String,
    pub report_month: String,
    pub branch: Option<String>,
    pub sheets: MdrSheets,
    pub resource_rows: Option<Vec<mdr_workbook_service::ResourceRow>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MdrSheets {
    pub main_roster: Vec<MdrRowInput>,
    pub supplementary: Vec<MdrRowInput>,
    pub pull_out: Vec<MdrRowInput>,
    pub returned_firearms: Vec<MdrRowInput>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MdrRowInput {
    pub sheet_name: String,
    pub row_number: i32,
    pub section: Option<String>,
    pub client_number: Option<i32>,
    pub client_name: Option<String>,
    pub client_address: Option<String>,
    pub guard_number: Option<i32>,
    pub guard_name: Option<String>,
    pub contact_number: Option<String>,
    pub license_number: Option<String>,
    pub license_expiry: Option<String>,
    pub firearm_kind: Option<String>,
    pub firearm_make: Option<String>,
    pub caliber: Option<String>,
    pub serial_number: Option<String>,
    pub firearm_validity: Option<String>,
    pub actual_ammo: Option<String>,
    pub ammo_count: Option<String>,
    pub lic_reg_name: Option<String>,
    pub pullout_status: Option<String>,
    pub fa_remarks: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolveRequest {
    pub match_status: String,
    pub matched_guard_id: Option<String>,
    pub matched_firearm_id: Option<String>,
    pub matched_client_id: Option<String>,
    pub resolution_note: Option<String>,
}

fn name_format_flags(
    raw_value: Option<&str>,
    cleaned_value: Option<&str>,
) -> Vec<serde_json::Value> {
    let Some(raw_value) = raw_value else {
        return Vec::new();
    };

    if raw_value.trim().is_empty() || cleaned_value.is_none() || raw_value.contains(',') {
        return Vec::new();
    }

    vec![json!({
        "field": "guardName",
        "code": "name_order_not_inferred",
        "message": "Name order was retained because no surname/given-name separator was supplied. Review before changing its order."
    })]
}

/// POST /api/mdr/import
pub async fn import_mdr(
    State(pool): State<Arc<PgPool>>,
    headers: axum::http::HeaderMap,
    Json(body): Json<MdrImportRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let claims =
        utils::extract_bearer_token(&headers).and_then(|token| utils::verify_token(&token))?;

    let all_rows: Vec<&MdrRowInput> = body
        .sheets
        .main_roster
        .iter()
        .chain(body.sheets.supplementary.iter())
        .chain(body.sheets.pull_out.iter())
        .chain(body.sheets.returned_firearms.iter())
        .collect();

    if let Some(rows) = body.resource_rows {
        if !all_rows.is_empty() {
            return Err(AppError::BadRequest(
                "Upload a resource workbook and an MDR roster separately.".into(),
            ));
        }
        return mdr_workbook_service::stage(
            pool.as_ref(),
            &claims.sub,
            &body.filename,
            &body.report_month,
            rows,
        )
        .await
        .map(Json);
    }

    if all_rows.iter().any(|row| {
        mdr_data_cleansing::normalize_optional_text(row.section.as_deref())
            .is_some_and(|value| value.eq_ignore_ascii_case(mdr_workbook_service::SECTION))
    }) {
        return Err(AppError::BadRequest(
            "Resource rows must come from a People & Resources workbook.".into(),
        ));
    }

    let total_rows = i32::try_from(all_rows.len())
        .map_err(|_| AppError::BadRequest("MDR import has too many rows".into()))?;
    let batch_id = utils::generate_id();
    let mut tx = pool
        .begin()
        .await
        .map_err(|error| AppError::DatabaseError(error.to_string()))?;
    sqlx::query(
        "INSERT INTO mdr_import_batches (id, filename, report_month, branch, uploaded_by, status, total_rows) VALUES ($1, $2, $3, $4, $5, 'staging', $6)",
    )
    .bind(&batch_id)
    .bind(&body.filename)
    .bind(&body.report_month)
    .bind(&body.branch)
    .bind(&claims.sub)
    .bind(total_rows)
    .execute(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create batch: {}", e)))?;

    for row in &all_rows {
        let row_id = utils::generate_id();
        let raw_payload = json!({
            "section": &row.section,
            "clientNumber": row.client_number,
            "clientName": &row.client_name,
            "clientAddress": &row.client_address,
            "guardNumber": row.guard_number,
            "guardName": &row.guard_name,
            "contactNumber": &row.contact_number,
            "licenseNumber": &row.license_number,
            "licenseExpiry": &row.license_expiry,
            "firearmKind": &row.firearm_kind,
            "firearmMake": &row.firearm_make,
            "caliber": &row.caliber,
            "serialNumber": &row.serial_number,
            "firearmValidity": &row.firearm_validity,
            "actualAmmo": &row.actual_ammo,
            "ammoCount": &row.ammo_count,
            "licRegName": &row.lic_reg_name,
            "pulloutStatus": &row.pullout_status,
            "faRemarks": &row.fa_remarks,
        });
        let section = mdr_data_cleansing::normalize_optional_text(row.section.as_deref())
            .map(|value| value.to_lowercase());
        let client_name = mdr_data_cleansing::normalize_optional_text(row.client_name.as_deref());
        let client_address =
            mdr_data_cleansing::normalize_optional_text(row.client_address.as_deref());
        let guard_name = mdr_data_cleansing::normalize_name(row.guard_name.as_deref());
        let contact_number = mdr_data_cleansing::normalize_phone(row.contact_number.as_deref());
        let license_number =
            mdr_data_cleansing::normalize_identifier(row.license_number.as_deref());
        let license_expiry = mdr_data_cleansing::normalize_date(row.license_expiry.as_deref());
        let firearm_kind = mdr_data_cleansing::normalize_optional_text(row.firearm_kind.as_deref());
        let firearm_make = mdr_data_cleansing::normalize_firearm_make(row.firearm_make.as_deref());
        let caliber = mdr_data_cleansing::normalize_optional_text(row.caliber.as_deref());
        let serial_number = mdr_data_cleansing::normalize_identifier(row.serial_number.as_deref());
        let firearm_validity = mdr_data_cleansing::normalize_date(row.firearm_validity.as_deref());
        let actual_ammo = mdr_data_cleansing::normalize_optional_text(row.actual_ammo.as_deref());
        let ammo_count = mdr_data_cleansing::normalize_optional_text(row.ammo_count.as_deref());
        let lic_reg_name = mdr_data_cleansing::normalize_name(row.lic_reg_name.as_deref());
        let pullout_status =
            mdr_data_cleansing::normalize_optional_text(row.pullout_status.as_deref());
        let fa_remarks = mdr_data_cleansing::normalize_optional_text(row.fa_remarks.as_deref());
        let mut cleansing_changes = Vec::new();

        for (field, original, cleaned) in [
            ("section", row.section.as_deref(), section.as_deref()),
            (
                "clientName",
                row.client_name.as_deref(),
                client_name.as_deref(),
            ),
            (
                "clientAddress",
                row.client_address.as_deref(),
                client_address.as_deref(),
            ),
            (
                "guardName",
                row.guard_name.as_deref(),
                guard_name.as_deref(),
            ),
            (
                "contactNumber",
                row.contact_number.as_deref(),
                contact_number.as_deref(),
            ),
            (
                "licenseNumber",
                row.license_number.as_deref(),
                license_number.as_deref(),
            ),
            (
                "licenseExpiry",
                row.license_expiry.as_deref(),
                license_expiry.as_deref(),
            ),
            (
                "firearmKind",
                row.firearm_kind.as_deref(),
                firearm_kind.as_deref(),
            ),
            (
                "firearmMake",
                row.firearm_make.as_deref(),
                firearm_make.as_deref(),
            ),
            ("caliber", row.caliber.as_deref(), caliber.as_deref()),
            (
                "serialNumber",
                row.serial_number.as_deref(),
                serial_number.as_deref(),
            ),
            (
                "firearmValidity",
                row.firearm_validity.as_deref(),
                firearm_validity.as_deref(),
            ),
            (
                "actualAmmo",
                row.actual_ammo.as_deref(),
                actual_ammo.as_deref(),
            ),
            (
                "ammoCount",
                row.ammo_count.as_deref(),
                ammo_count.as_deref(),
            ),
            (
                "licRegName",
                row.lic_reg_name.as_deref(),
                lic_reg_name.as_deref(),
            ),
            (
                "pulloutStatus",
                row.pullout_status.as_deref(),
                pullout_status.as_deref(),
            ),
            (
                "faRemarks",
                row.fa_remarks.as_deref(),
                fa_remarks.as_deref(),
            ),
        ] {
            mdr_data_cleansing::record_change(&mut cleansing_changes, field, original, cleaned);
        }
        let quality_flags = name_format_flags(row.guard_name.as_deref(), guard_name.as_deref());
        let initial_match_status = if row
            .section
            .as_deref()
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("armored"))
        {
            "ignored"
        } else {
            "pending"
        };
        sqlx::query(
            r#"INSERT INTO mdr_staging_rows (
                id, batch_id, sheet_name, row_number, section,
                client_number, client_name, client_address,
                guard_number, guard_name, contact_number,
                license_number, license_expiry,
                firearm_kind, firearm_make, caliber, serial_number, firearm_validity,
                actual_ammo, ammo_count, lic_reg_name,
                pullout_status, fa_remarks, match_status,
                raw_payload, cleansing_changes, quality_flags, cleansed_at
            ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8,
                $9, $10, $11,
                $12, $13,
                $14, $15, $16, $17, $18,
                $19, $20, $21,
                $22, $23, $24,
                $25, $26, $27, NOW()
            )"#,
        )
        .bind(&row_id)
        .bind(&batch_id)
        .bind(&row.sheet_name)
        .bind(row.row_number)
        .bind(&section)
        .bind(row.client_number)
        .bind(&client_name)
        .bind(&client_address)
        .bind(row.guard_number)
        .bind(&guard_name)
        .bind(&contact_number)
        .bind(&license_number)
        .bind(&license_expiry)
        .bind(&firearm_kind)
        .bind(&firearm_make)
        .bind(&caliber)
        .bind(&serial_number)
        .bind(&firearm_validity)
        .bind(&actual_ammo)
        .bind(&ammo_count)
        .bind(&lic_reg_name)
        .bind(&pullout_status)
        .bind(&fa_remarks)
        .bind(initial_match_status)
        .bind(raw_payload)
        .bind(serde_json::to_value(cleansing_changes).map_err(|error| {
            AppError::InternalServerError(format!(
                "Failed to serialize MDR cleansing changes: {}",
                error
            ))
        })?)
        .bind(serde_json::Value::Array(quality_flags))
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to insert staging row: {}", e)))?;
    }

    let summary = mdr_import_service::match_staging_rows(&mut tx, &batch_id).await?;

    insert_mdr_audit_event(
        &mut *tx,
        Some(&claims.sub),
        "mdr.batch.import",
        "mdr_import_batch",
        &batch_id,
        "success",
        None,
        json!({
            "filename": body.filename,
            "reportMonth": body.report_month,
            "branch": body.branch,
            "totalRows": summary.total,
            "matched": summary.matched,
            "new": summary.new_rows,
            "ambiguous": summary.ambiguous,
            "errors": summary.errors,
        }),
    )
    .await?;
    tx.commit()
        .await
        .map_err(|error| AppError::DatabaseError(error.to_string()))?;

    Ok(Json(json!({
        "batchId": batch_id,
        "totalRows": summary.total,
        "preview": {
            "matched": summary.matched,
            "new": summary.new_rows,
            "ambiguous": summary.ambiguous,
            "errors": summary.errors,
            "pending": 0,
        }
    })))
}

pub async fn export_resource_workbook(
    State(pool): State<Arc<PgPool>>,
    Path(kind): Path<mdr_workbook_service::ResourceKind>,
) -> AppResult<impl IntoResponse> {
    let records = mdr_workbook_service::export(pool.as_ref(), kind).await?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(records),
    ))
}

/// GET /api/mdr/export
pub async fn export_current_resources(
    State(pool): State<Arc<PgPool>>,
    headers: axum::http::HeaderMap,
) -> AppResult<axum::response::Response> {
    let claims = utils::require_min_role(&headers, "admin")?;
    let export = mdr_resource_service::export_current_resources(pool.as_ref()).await?;

    if insert_mdr_audit_event(
        pool.as_ref(),
        Some(&claims.sub),
        "mdr.resources.export",
        "mdr_resources",
        "current",
        "success",
        None,
        json!({
            "guards": export.counts.guards,
            "firearms": export.counts.firearms,
            "vehicles": export.counts.vehicles,
        }),
    )
    .await
    .is_err()
    {
        tracing::warn!(
            action = "mdr.resources.export",
            "Failed to record MDR audit event"
        );
    }

    Ok((
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                axum::http::header::CONTENT_DISPOSITION,
                "attachment; filename=\"sentinel-mdr-resources.csv\"",
            ),
        ],
        export.csv,
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmResourceClear {
    confirmation: String,
}

/// DELETE /api/mdr/resources
pub async fn clear_current_resources(
    State(pool): State<Arc<PgPool>>,
    headers: axum::http::HeaderMap,
    Json(payload): Json<ConfirmResourceClear>,
) -> AppResult<Json<serde_json::Value>> {
    let claims = utils::require_min_role(&headers, "admin")?;
    if payload.confirmation != "DELETE MDR RESOURCES" {
        return Err(AppError::BadRequest(
            "The MDR resource confirmation did not match".to_string(),
        ));
    }
    let counts = mdr_resource_service::clear_current_resources(pool.as_ref(), &claims.sub).await?;

    Ok(Json(json!({
        "status": "cleared",
        "deleted": {
            "guards": counts.guards,
            "firearms": counts.firearms,
            "vehicles": counts.vehicles,
        }
    })))
}

/// GET /api/mdr/batches
pub async fn get_batches(
    State(pool): State<Arc<PgPool>>,
    Query(pagination): Query<utils::PaginationQuery>,
) -> AppResult<Json<serde_json::Value>> {
    let (page, page_size, offset) = utils::resolve_pagination(pagination, 20, 100);

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mdr_import_batches")
        .fetch_one(pool.as_ref())
        .await
        .map_err(|e| AppError::DatabaseError(e.to_string()))?;

    let items = sqlx::query_as::<_, MdrImportBatch>(
        r#"
        SELECT
            mib.*,
            (
                SELECT COUNT(*)::INT
                FROM mdr_staging_rows msr
                WHERE msr.batch_id = mib.id
                  AND msr.match_status = 'pending'
            ) AS pending_rows
        FROM mdr_import_batches mib
        ORDER BY mib.created_at DESC
        LIMIT $1 OFFSET $2
        "#,
    )
    .bind(page_size)
    .bind(offset)
    .fetch_all(pool.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(e.to_string()))?;

    Ok(Json(json!({
        "total": total,
        "page": page,
        "pageSize": page_size,
        "items": items
    })))
}

/// GET /api/mdr/batches/:id
pub async fn get_batch_by_id(
    State(pool): State<Arc<PgPool>>,
    Path(id): Path<String>,
) -> AppResult<Json<MdrImportBatch>> {
    let batch = sqlx::query_as::<_, MdrImportBatch>(
        r#"
        SELECT
            mib.*,
            (
                SELECT COUNT(*)::INT
                FROM mdr_staging_rows msr
                WHERE msr.batch_id = mib.id
                  AND msr.match_status = 'pending'
            ) AS pending_rows
        FROM mdr_import_batches mib
        WHERE mib.id = $1
        "#,
    )
    .bind(&id)
    .fetch_optional(pool.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Batch not found".to_string()))?;

    Ok(Json(batch))
}

fn workbook_review_payload(
    section: Option<&str>,
    payload: Option<&serde_json::Value>,
) -> Option<serde_json::Value> {
    if section != Some("resource_workbook") {
        return None;
    }
    let payload = payload?;
    let resource = payload.get("resourceWorkbook")?;
    let kind: mdr_workbook_service::ResourceKind =
        serde_json::from_value(resource.get("kind")?.clone()).ok()?;
    Some(json!({
        "resourceWorkbook": {
            "kind": kind,
            "name": resource.get("name")?.as_str()?,
            "detail": resource.get("detail").and_then(serde_json::Value::as_str),
        },
        "reference": payload.get("reference").and_then(serde_json::Value::as_str),
        "previousName": payload.get("previousName").and_then(serde_json::Value::as_str),
        "previousDetail": payload.get("previousDetail").and_then(serde_json::Value::as_str),
    }))
}

/// GET /api/mdr/batches/:id/review
pub async fn get_batch_review(
    State(pool): State<Arc<PgPool>>,
    Path(id): Path<String>,
    Query(pagination): Query<utils::PaginationQuery>,
) -> AppResult<Json<serde_json::Value>> {
    let (page, page_size, offset) = utils::resolve_pagination(pagination, 50, 200);

    let total: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM mdr_staging_rows WHERE batch_id = $1")
            .bind(&id)
            .fetch_one(pool.as_ref())
            .await
            .map_err(|e| AppError::DatabaseError(e.to_string()))?;

    let mut items = sqlx::query_as::<_, MdrStagingRow>(
        "SELECT * FROM mdr_staging_rows WHERE batch_id = $1 ORDER BY
         CASE WHEN section = 'resource_workbook' AND match_status = 'matched' THEN 0 ELSE 1 END,
         row_number LIMIT $2 OFFSET $3",
    )
    .bind(&id)
    .bind(page_size)
    .bind(offset)
    .fetch_all(pool.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(e.to_string()))?;

    for item in &mut items {
        item.raw_payload =
            workbook_review_payload(item.section.as_deref(), item.raw_payload.as_ref());
    }

    Ok(Json(json!({
        "total": total,
        "page": page,
        "pageSize": page_size,
        "items": items
    })))
}

#[cfg(test)]
mod tests {
    use super::{
        commit_batch, import_mdr, json, reject_batch, resolve_staging_row, workbook_review_payload,
        MdrImportRequest, ResolveRequest,
    };
    use crate::{error::AppError, utils};
    use axum::{
        extract::{Path, State},
        http::{header, HeaderMap, StatusCode},
        Json,
    };
    use sqlx::PgPool;
    use std::sync::Arc;

    #[test]
    fn batch_review_exposes_only_display_fields_from_workbook_payload() {
        let staged = json!({
            "resourceWorkbook": {
                "kind": "vehicles",
                "id": "fixture-id",
                "revision": "fixture-revision",
                "name": "Updated vehicle model",
                "detail": "Updated manufacturer",
                "extra": "Unneeded source field"
            },
            "reference": "Fixture vehicle reference",
            "previousName": "Previous vehicle model",
            "previousDetail": null,
            "internalNote": "Unneeded source note",
        });
        assert_eq!(
            workbook_review_payload(Some("resource_workbook"), Some(&staged)),
            Some(json!({
                "resourceWorkbook": {
                    "kind": "vehicles",
                    "name": "Updated vehicle model",
                    "detail": "Updated manufacturer",
                },
                "reference": "Fixture vehicle reference",
                "previousName": "Previous vehicle model",
                "previousDetail": null,
            }))
        );
        assert_eq!(
            workbook_review_payload(Some("main_roster"), Some(&staged)),
            None
        );
    }

    fn roster_import(sheets: serde_json::Value) -> Json<MdrImportRequest> {
        Json(
            serde_json::from_value(json!({
                "filename": "fictional-roster.xlsx",
                "reportMonth": "2030-01",
                "sheets": {
                    "mainRoster": sheets,
                    "supplementary": [],
                    "pullOut": [],
                    "returnedFirearms": [],
                },
            }))
            .unwrap(),
        )
    }

    fn ignore_roster_row() -> Json<ResolveRequest> {
        Json(ResolveRequest {
            match_status: "ignored".to_string(),
            matched_guard_id: None,
            matched_firearm_id: None,
            matched_client_id: None,
            resolution_note: Some("Reviewed fictional row".to_string()),
        })
    }

    #[sqlx::test(migrations = false)]
    #[ignore = "requires an isolated PostgreSQL instance"]
    async fn mdr_roster_mutations_preserve_atomicity_and_terminal_state(pool: PgPool) {
        crate::db::run_migrations(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO users (id, email, username, password, role, full_name, phone_number)
             VALUES ('mdr-operator', 'operator@example.test', 'operator', 'fixture',
                     'superadmin', 'Fixture Operator', '0000000000')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let token = utils::generate_access_token(
            "mdr-operator",
            "operator@example.test",
            "superadmin",
            true,
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        let state = State(Arc::new(pool.clone()));

        let valid_row = json!({"sheetName": "Main", "rowNumber": 1});
        let invalid_row = json!({"sheetName": "x".repeat(51), "rowNumber": 2});
        assert!(matches!(
            import_mdr(
                state.clone(),
                headers.clone(),
                roster_import(json!([valid_row, invalid_row]))
            )
            .await,
            Err(AppError::DatabaseError(_))
        ));
        let counts = || async {
            sqlx::query_as::<_, (i64, i64)>(
                "SELECT (SELECT COUNT(*) FROM mdr_import_batches),
                        (SELECT COUNT(*) FROM mdr_staging_rows)",
            )
            .fetch_one(&pool)
            .await
            .unwrap()
        };
        assert_eq!(counts().await, (0, 0));

        sqlx::query(
            "ALTER TABLE audit_logs ADD CONSTRAINT fictional_mdr_import_audit_block
             CHECK (action_key <> 'mdr.batch.import')",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert!(matches!(
            import_mdr(
                state.clone(),
                headers.clone(),
                roster_import(json!([valid_row]))
            )
            .await,
            Err(AppError::DatabaseError(_))
        ));
        assert_eq!(counts().await, (0, 0));
        sqlx::query("ALTER TABLE audit_logs DROP CONSTRAINT fictional_mdr_import_audit_block")
            .execute(&pool)
            .await
            .unwrap();

        let Json(imported) = import_mdr(
            state.clone(),
            headers.clone(),
            roster_import(json!([valid_row])),
        )
        .await
        .unwrap();
        let batch_id = imported["batchId"].as_str().unwrap().to_string();
        let row_id: String =
            sqlx::query_scalar("SELECT id FROM mdr_staging_rows WHERE batch_id = $1")
                .bind(&batch_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        let (status, Json(blocked)) =
            commit_batch(state.clone(), headers.clone(), Path(batch_id.clone()))
                .await
                .unwrap();
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(blocked["reason"], "unresolved_rows");
        assert_eq!(blocked["unresolved"]["errors"], 1);

        sqlx::query(
            "ALTER TABLE audit_logs ADD CONSTRAINT fictional_mdr_audit_block
             CHECK (action_key NOT IN ('mdr.row.resolve', 'mdr.batch.reject'))",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert!(matches!(
            resolve_staging_row(
                state.clone(),
                headers.clone(),
                Path(row_id.clone()),
                ignore_roster_row()
            )
            .await,
            Err(AppError::DatabaseError(_))
        ));
        assert!(matches!(
            reject_batch(state.clone(), headers.clone(), Path(batch_id.clone())).await,
            Err(AppError::DatabaseError(_))
        ));
        let read_state = || async {
            sqlx::query_as::<_, (String, String, i32)>(
                "SELECT b.status, r.match_status, b.error_rows
                 FROM mdr_import_batches b JOIN mdr_staging_rows r ON r.batch_id = b.id
                 WHERE b.id = $1",
            )
            .bind(&batch_id)
            .fetch_one(&pool)
            .await
            .unwrap()
        };
        assert_eq!(
            read_state().await,
            ("reviewing".to_string(), "error".to_string(), 1)
        );
        sqlx::query("ALTER TABLE audit_logs DROP CONSTRAINT fictional_mdr_audit_block")
            .execute(&pool)
            .await
            .unwrap();

        let (resolved, rejected) = tokio::join!(
            resolve_staging_row(
                state.clone(),
                headers.clone(),
                Path(row_id),
                ignore_roster_row()
            ),
            reject_batch(state.clone(), headers.clone(), Path(batch_id.clone())),
        );
        assert!(rejected.is_ok());
        let (batch_status, row_status, errors) = read_state().await;
        assert_eq!(batch_status, "rejected");
        match resolved {
            Ok(_) => assert_eq!((row_status.as_str(), errors), ("ignored", 0)),
            Err(AppError::BadRequest(_)) => assert_eq!((row_status.as_str(), errors), ("error", 1)),
            Err(error) => panic!("Unexpected resolution result: {error}"),
        }

        let Json(imported) = import_mdr(
            state.clone(),
            headers.clone(),
            roster_import(json!([valid_row])),
        )
        .await
        .unwrap();
        let batch_id = imported["batchId"].as_str().unwrap().to_string();
        let row_id: String =
            sqlx::query_scalar("SELECT id FROM mdr_staging_rows WHERE batch_id = $1")
                .bind(&batch_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        let Json(resolved) = resolve_staging_row(
            state.clone(),
            headers.clone(),
            Path(row_id.clone()),
            ignore_roster_row(),
        )
        .await
        .unwrap();
        assert_eq!(resolved["status"], "resolved");
        let (status, Json(committed)) =
            commit_batch(state.clone(), headers.clone(), Path(batch_id.clone()))
                .await
                .unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(committed["status"], "committed");
        assert!(matches!(
            resolve_staging_row(state, headers, Path(row_id), ignore_roster_row()).await,
            Err(AppError::BadRequest(_))
        ));
        let events: Vec<String> = sqlx::query_scalar(
            "SELECT action_key FROM audit_logs WHERE entity_id = $1
             AND actor_user_id = 'mdr-operator' ORDER BY action_key",
        )
        .bind(&batch_id)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(events, ["mdr.batch.commit", "mdr.batch.import"]);
    }
}

/// PATCH /api/mdr/staging/:id/resolve
pub async fn resolve_staging_row(
    State(pool): State<Arc<PgPool>>,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<ResolveRequest>,
) -> AppResult<Json<serde_json::Value>> {
    if !matches!(body.match_status.as_str(), "matched" | "new" | "ignored") {
        return Err(AppError::BadRequest(
            "match_status must be 'matched', 'new', or 'ignored'".to_string(),
        ));
    }

    let resolution_note = body
        .resolution_note
        .as_deref()
        .map(str::trim)
        .filter(|note| !note.is_empty())
        .map(str::to_string);

    if resolution_note
        .as_deref()
        .is_some_and(|note| note.len() > 500)
    {
        return Err(AppError::BadRequest(
            "resolution_note must be 500 characters or fewer".to_string(),
        ));
    }

    let mut tx = pool
        .begin()
        .await
        .map_err(|error| AppError::DatabaseError(error.to_string()))?;
    // Commit and rejection also lock the batch before changing its state.
    let (batch_id, batch_status): (String, String) = sqlx::query_as(
        "SELECT b.id, b.status FROM mdr_staging_rows r
         JOIN mdr_import_batches b ON b.id = r.batch_id
         WHERE r.id = $1 FOR UPDATE OF b",
    )
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Staging row not found".into()))?;

    let (previous_status, validation_errors, section): (
        String,
        Option<serde_json::Value>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT match_status, validation_errors, section FROM mdr_staging_rows
         WHERE id = $1 AND batch_id = $2 FOR UPDATE",
    )
    .bind(&id)
    .bind(&batch_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Staging row not found".into()))?;
    if section.as_deref() == Some(mdr_workbook_service::SECTION) {
        return Err(AppError::BadRequest(
            "Edit the Excel workbook and upload it again to revise resource changes.".into(),
        ));
    }

    if !matches!(batch_status.as_str(), "staging" | "reviewing") {
        return Err(AppError::BadRequest(
            "Only staging or reviewing batches can be resolved".to_string(),
        ));
    }

    if previous_status == "error" && resolution_note.is_none() {
        return Err(AppError::BadRequest(
            "A resolution note is required when resolving an error row".to_string(),
        ));
    }

    let (matched_guard_id, matched_firearm_id, matched_client_id, next_errors) =
        if body.match_status == "ignored" {
            (None, None, None, validation_errors)
        } else {
            (
                body.matched_guard_id.as_deref(),
                body.matched_firearm_id.as_deref(),
                body.matched_client_id.as_deref(),
                None,
            )
        };

    sqlx::query(
        "UPDATE mdr_staging_rows SET match_status = $1, matched_guard_id = $2, matched_firearm_id = $3, matched_client_id = $4, validation_errors = $5 WHERE id = $6",
    )
    .bind(&body.match_status)
    .bind(matched_guard_id)
    .bind(matched_firearm_id)
    .bind(matched_client_id)
    .bind(&next_errors)
    .bind(&id)
    .execute(&mut *tx)
    .await
    .map_err(|e| AppError::DatabaseError(e.to_string()))?;

    mdr_import_service::refresh_batch_statistics(&mut tx, &batch_id).await?;

    let actor_claims = utils::extract_bearer_token(&headers)
        .ok()
        .and_then(|token| utils::verify_token(&token).ok());

    insert_mdr_audit_event(
        &mut *tx,
        actor_claims.as_ref().map(|claims| claims.sub.as_str()),
        "mdr.row.resolve",
        "mdr_staging_row",
        &id,
        "success",
        resolution_note.as_deref(),
        json!({
            "batchId": batch_id,
            "previousStatus": previous_status,
            "matchStatus": body.match_status,
            "matchedGuardId": matched_guard_id,
            "matchedFirearmId": matched_firearm_id,
            "matchedClientId": matched_client_id,
        }),
    )
    .await?;
    tx.commit()
        .await
        .map_err(|error| AppError::DatabaseError(error.to_string()))?;

    Ok(Json(json!({ "status": "resolved" })))
}

/// POST /api/mdr/batches/:id/commit
pub async fn commit_batch(
    State(pool): State<Arc<PgPool>>,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let claims = utils::require_min_role(&headers, "superadmin")?;
    let outcome = mdr_import_service::commit_batch(pool.as_ref(), &id, &claims.sub).await?;
    match outcome {
        mdr_import_service::CommitOutcome::Blocked(unresolved) => Ok((
            StatusCode::CONFLICT,
            Json(json!({
                "status": "blocked",
                "reason": "unresolved_rows",
                "message": "Commit blocked: resolve all pending, ambiguous, and error rows first.",
                "unresolved": unresolved
            })),
        )),
        mdr_import_service::CommitOutcome::Committed(summary) => Ok((
            StatusCode::OK,
            Json(json!({
                "status": "committed",
                "summary": summary
            })),
        )),
    }
}

/// POST /api/mdr/batches/:id/reject
pub async fn reject_batch(
    State(pool): State<Arc<PgPool>>,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let claims = utils::require_min_role(&headers, "superadmin")?;
    let mut tx = pool
        .begin()
        .await
        .map_err(|error| AppError::DatabaseError(error.to_string()))?;
    mdr_import_service::reject_batch(&mut tx, &id).await?;
    insert_mdr_audit_event(
        &mut *tx,
        Some(&claims.sub),
        "mdr.batch.reject",
        "mdr_import_batch",
        &id,
        "success",
        None,
        json!({}),
    )
    .await?;
    tx.commit()
        .await
        .map_err(|error| AppError::DatabaseError(error.to_string()))?;
    Ok(Json(json!({ "status": "rejected" })))
}

/// GET /api/mdr/batches/:id/compliance-report
pub async fn get_batch_compliance_report(
    State(pool): State<Arc<PgPool>>,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let batch = sqlx::query_as::<_, MdrImportBatch>(
        r#"
        SELECT
            mib.*,
            (
                SELECT COUNT(*)::INT
                FROM mdr_staging_rows msr
                WHERE msr.batch_id = mib.id
                  AND msr.match_status = 'pending'
            ) AS pending_rows
        FROM mdr_import_batches mib
        WHERE mib.id = $1
        "#,
    )
    .bind(&id)
    .fetch_optional(pool.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Batch not found".to_string()))?;

    let status_breakdown = sqlx::query_as::<_, (String, i64)>(
        "SELECT match_status, COUNT(*)::BIGINT FROM mdr_staging_rows WHERE batch_id = $1 GROUP BY match_status ORDER BY match_status",
    )
    .bind(&id)
    .fetch_all(pool.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(e.to_string()))?;

    let section_breakdown = sqlx::query_as::<_, (Option<String>, i64)>(
        "SELECT section, COUNT(*)::BIGINT FROM mdr_staging_rows WHERE batch_id = $1 GROUP BY section ORDER BY section",
    )
    .bind(&id)
    .fetch_all(pool.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(e.to_string()))?;

    let validation_issue_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM mdr_staging_rows WHERE batch_id = $1 AND validation_errors IS NOT NULL AND jsonb_typeof(validation_errors) = 'array' AND jsonb_array_length(validation_errors) > 0",
    )
    .bind(&id)
    .fetch_one(pool.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(e.to_string()))?;

    let audit_events = sqlx::query_as::<_, (String, String, String, Option<String>)>(
        "SELECT action_key, result, created_at::TEXT, reason FROM audit_logs WHERE entity_type = 'mdr_import_batch' AND entity_id = $1 ORDER BY created_at DESC LIMIT 20",
    )
    .bind(&id)
    .fetch_all(pool.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(e.to_string()))?;

    Ok(Json(json!({
        "batch": batch,
        "statusBreakdown": status_breakdown
            .into_iter()
            .map(|(status, count)| json!({ "status": status, "count": count }))
            .collect::<Vec<_>>(),
        "sectionBreakdown": section_breakdown
            .into_iter()
            .map(|(section, count)| json!({ "section": section.unwrap_or_else(|| "unclassified".to_string()), "count": count }))
            .collect::<Vec<_>>(),
        "validationIssueCount": validation_issue_count,
        "auditEvents": audit_events
            .into_iter()
            .map(|(action_key, result, created_at, reason)| {
                json!({
                    "actionKey": action_key,
                    "result": result,
                    "createdAt": created_at,
                    "reason": reason
                })
            })
            .collect::<Vec<_>>()
    })))
}

/// GET /api/mdr/ops-health
pub async fn get_mdr_ops_health(
    State(pool): State<Arc<PgPool>>,
) -> AppResult<Json<serde_json::Value>> {
    let reviewing_batches: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM mdr_import_batches WHERE status = 'reviewing'",
    )
    .fetch_one(pool.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(e.to_string()))?;

    let stale_reviewing_batches: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM mdr_import_batches WHERE status = 'reviewing' AND created_at < NOW() - INTERVAL '24 hours'",
    )
    .fetch_one(pool.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(e.to_string()))?;

    let pending_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM mdr_staging_rows WHERE match_status = 'pending'",
    )
    .fetch_one(pool.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(e.to_string()))?;

    let failed_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM mdr_staging_rows WHERE match_status = 'error'",
    )
    .fetch_one(pool.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(e.to_string()))?;

    let rejected_last_7d: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM mdr_import_batches WHERE status = 'rejected' AND created_at >= NOW() - INTERVAL '7 days'",
    )
    .fetch_one(pool.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(e.to_string()))?;

    let last_committed_at: Option<String> = sqlx::query_scalar(
        "SELECT MAX(committed_at)::TEXT FROM mdr_import_batches WHERE status = 'committed'",
    )
    .fetch_one(pool.as_ref())
    .await
    .map_err(|e| AppError::DatabaseError(e.to_string()))?;

    Ok(Json(json!({
        "reviewingBatches": reviewing_batches,
        "staleReviewingBatches24h": stale_reviewing_batches,
        "pendingRows": pending_rows,
        "errorRows": failed_rows,
        "rejectedBatchesLast7d": rejected_last_7d,
        "lastCommittedAt": last_committed_at,
    })))
}
