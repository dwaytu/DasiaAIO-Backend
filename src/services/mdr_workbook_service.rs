use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use std::collections::HashSet;

use crate::{
    error::{AppError, AppResult},
    utils,
};

pub const SECTION: &str = "resource_workbook";

macro_rules! snapshot_query {
    ($projection:literal, $lock:literal) => {
        concat!(
            "SELECT id, name, detail, reference, context, extra, 'v1-' || md5(jsonb_build_array(id, name, detail, scope)::text) AS revision FROM (",
            $projection,
            " AND ($1::text IS NULL OR id = $1)",
            $lock,
            ") AS resource ORDER BY name, id"
        )
    };
    ($projection:literal, $lock:expr, choose) => {{
        if $lock {
            snapshot_query!($projection, " FOR UPDATE")
        } else {
            snapshot_query!($projection, "")
        }
    }};
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Guards,
    Accounts,
    Firearms,
    Vehicles,
    ClientSites,
}

impl ResourceKind {
    fn directory(self) -> &'static str {
        match self {
            Self::Guards => "Guards",
            Self::Accounts => "Accounts",
            Self::Firearms => "Firearms",
            Self::Vehicles => "Vehicles",
            Self::ClientSites => "Client Sites",
        }
    }

    // Each projection exposes only workbook fields. User queries never select credentials.
    fn snapshot_query(self, lock: bool) -> &'static str {
        match self {
            Self::Guards => snapshot_query!("SELECT id, full_name AS name, NULL::text AS detail, username AS reference, COALESCE(status, '') AS context, guard_code AS extra, LOWER(BTRIM(role)) AS scope FROM users WHERE LOWER(BTRIM(role)) IN ('guard', 'user')", lock, choose),
            Self::Accounts => snapshot_query!("SELECT id, full_name AS name, NULL::text AS detail, username AS reference, CASE WHEN LOWER(BTRIM(role)) = 'user' THEN 'guard' ELSE role END AS context, email AS extra, LOWER(BTRIM(role)) AS scope FROM users WHERE LOWER(BTRIM(role)) IN ('admin', 'superadmin', 'supervisor', 'guard', 'user')", lock, choose),
            Self::Firearms => snapshot_query!("SELECT id, model AS name, NULL::text AS detail, serial_number AS reference, COALESCE(status, '') AS context, caliber AS extra, name AS scope FROM firearms WHERE TRUE", lock, choose),
            Self::Vehicles => snapshot_query!("SELECT id, model AS name, manufacturer AS detail, license_plate AS reference, COALESCE(status, '') AS context, plate_number AS extra, '' AS scope FROM armored_cars WHERE TRUE", lock, choose),
            Self::ClientSites => snapshot_query!("SELECT id, name, address AS detail, CONCAT(latitude, ', ', longitude) AS reference, 'Active' AS context, NULL::text AS extra, '' AS scope FROM client_sites WHERE is_active", lock, choose),
        }
    }
}

#[derive(sqlx::FromRow, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceRecord {
    id: String,
    name: String,
    detail: Option<String>,
    reference: String,
    context: String,
    extra: Option<String>,
    revision: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceRow {
    kind: ResourceKind,
    id: String,
    revision: String,
    name: String,
    detail: Option<String>,
    row_number: i32,
}

fn db_error(error: sqlx::Error) -> AppError {
    AppError::DatabaseError(error.to_string())
}

pub async fn export(pool: &PgPool, kind: ResourceKind) -> AppResult<Vec<ResourceRecord>> {
    sqlx::query_as(kind.snapshot_query(false))
        .bind(Option::<&str>::None)
        .fetch_all(pool)
        .await
        .map_err(db_error)
}

async fn current(
    connection: &mut PgConnection,
    row: &ResourceRow,
    lock: bool,
) -> AppResult<ResourceRecord> {
    let record: Option<ResourceRecord> = sqlx::query_as(row.kind.snapshot_query(lock))
        .bind(&row.id)
        .fetch_optional(connection)
        .await
        .map_err(db_error)?;
    record.filter(|record| record.revision == row.revision).ok_or_else(|| {
        AppError::BadRequest(format!(
            "{} row {} no longer matches the exported record. Download a fresh Excel file and reapply your edits.",
            row.kind.directory(), row.row_number
        ))
    })
}

fn validate_values(row: &mut ResourceRow, record: &ResourceRecord) -> AppResult<()> {
    if row.detail.is_none() && record.detail.as_deref() == Some("") {
        row.detail = record.detail.clone();
    }
    if row.name != record.name {
        row.name = row.name.trim().to_string();
    }
    if row.detail != record.detail {
        row.detail = row
            .detail
            .take()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
    }
    let valid_detail = match row.kind {
        ResourceKind::Vehicles => {
            row.detail == record.detail
                || row
                    .detail
                    .as_ref()
                    .is_some_and(|value| value.chars().count() <= 255)
        }
        ResourceKind::ClientSites => {
            row.detail == record.detail
                || row
                    .detail
                    .as_ref()
                    .is_none_or(|value| value.chars().count() <= 2000)
        }
        _ => row.detail.is_none(),
    };
    if (row.name != record.name && (row.name.is_empty() || row.name.chars().count() > 255))
        || !valid_detail
    {
        return Err(AppError::BadRequest(format!(
            "{} row {} contains an invalid name, model, manufacturer or address. Check the editable columns.",
            row.kind.directory(), row.row_number
        )));
    }
    Ok(())
}

pub async fn stage(
    pool: &PgPool,
    actor: &str,
    filename: &str,
    report_month: &str,
    rows: Vec<ResourceRow>,
) -> AppResult<serde_json::Value> {
    let kind = rows
        .first()
        .map(|row| row.kind)
        .ok_or_else(|| AppError::BadRequest("The resource workbook has no records.".into()))?;
    if rows.len() > 11_997 {
        return Err(AppError::BadRequest(
            "Split this resource workbook into smaller files.".into(),
        ));
    }
    let batch_id = utils::generate_id();
    let total = rows.len() as i32;
    let mut tx = pool.begin().await.map_err(db_error)?;
    sqlx::query("INSERT INTO mdr_import_batches (id, filename, report_month, uploaded_by, status, total_rows, matched_rows, new_rows, ambiguous_rows, error_rows, notes) VALUES ($1, $2, $3, $4, 'reviewing', $5, 0, 0, 0, 0, $6)")
        .bind(&batch_id).bind(filename).bind(report_month).bind(actor).bind(total).bind(SECTION)
        .execute(&mut *tx).await.map_err(db_error)?;

    let mut seen = HashSet::new();
    let mut changed = 0;
    for mut row in rows {
        if row.kind != kind
            || row.id.is_empty()
            || row.id.len() > 36
            || row.row_number < 4
            || !seen.insert(row.id.clone())
        {
            return Err(AppError::BadRequest(format!(
                "Invalid or duplicate record in workbook row {}. Keep the original Record ID column and use one resource tab per workbook.",
                row.row_number
            )));
        }
        let record = current(&mut tx, &row, false).await?;
        validate_values(&mut row, &record)?;
        let modified = record.name != row.name || record.detail != row.detail;
        changed += i32::from(modified);
        let payload = json!({
            "resourceWorkbook": &row,
            "reference": record.reference,
            "previousName": record.name,
            "previousDetail": record.detail,
        });
        sqlx::query("INSERT INTO mdr_staging_rows (id, batch_id, sheet_name, row_number, section, match_status, raw_payload) VALUES ($1, $2, $3, $4, $5, $6, $7)")
            .bind(utils::generate_id()).bind(&batch_id).bind(kind.directory()).bind(row.row_number)
            .bind(SECTION).bind(if modified { "matched" } else { "ignored" }).bind(payload)
            .execute(&mut *tx).await.map_err(db_error)?;
    }
    sqlx::query("UPDATE mdr_import_batches SET matched_rows = $1 WHERE id = $2")
        .bind(changed)
        .bind(&batch_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(json!({
        "batchId": batch_id,
        "totalRows": total,
        "preview": { "matched": changed, "new": 0, "ambiguous": 0, "errors": 0, "pending": 0 }
    }))
}

pub async fn apply(
    connection: &mut PgConnection,
    payload: &serde_json::Value,
) -> AppResult<ResourceKind> {
    let mut row: ResourceRow = serde_json::from_value(payload["resourceWorkbook"].clone())
        .map_err(|_| AppError::BadRequest("Invalid staged resource workbook row.".into()))?;
    let record = current(connection, &row, true).await?;
    validate_values(&mut row, &record)?;
    let update = match row.kind {
        ResourceKind::Guards | ResourceKind::Accounts =>
            sqlx::query("UPDATE users SET full_name = $2, updated_at = CURRENT_TIMESTAMP WHERE id = $1").bind(&row.id).bind(&row.name),
        ResourceKind::Firearms =>
            sqlx::query("UPDATE firearms SET model = $2, name = $2, updated_at = CURRENT_TIMESTAMP WHERE id = $1").bind(&row.id).bind(&row.name),
        ResourceKind::Vehicles =>
            sqlx::query("UPDATE armored_cars SET model = $2, manufacturer = $3, updated_at = CURRENT_TIMESTAMP WHERE id = $1").bind(&row.id).bind(&row.name).bind(&row.detail),
        ResourceKind::ClientSites =>
            sqlx::query("UPDATE client_sites SET name = $2, address = $3, updated_at = CURRENT_TIMESTAMP WHERE id = $1").bind(&row.id).bind(&row.name).bind(&row.detail),
    };
    update.execute(connection).await.map_err(db_error)?;
    Ok(row.kind)
}
