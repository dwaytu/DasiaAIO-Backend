use axum::{
    extract::{Query, State},
    http::HeaderMap,
    Json,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool, Row};
use std::sync::Arc;

use crate::{
    error::{AppError, AppResult},
    utils,
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DtrQuery {
    pub guard_id: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub site: Option<String>,
    pub status: Option<String>,
    pub page: Option<i64>,
    pub page_size: Option<i64>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct DtrRecord {
    pub shift_id: String,
    pub attendance_id: Option<String>,
    pub guard_id: String,
    pub guard_name: String,
    pub client_site: String,
    pub scheduled_start: DateTime<Utc>,
    pub scheduled_end: DateTime<Utc>,
    pub actual_check_in: Option<DateTime<Utc>>,
    pub actual_check_out: Option<DateTime<Utc>>,
    pub verified_check_in: Option<DateTime<Utc>>,
    pub verified_check_out: Option<DateTime<Utc>>,
    pub verified_hours: Option<f64>,
    pub late_minutes: Option<i32>,
    pub total_hours: Option<f64>,
    pub status: String,
}

const VALID_STATUSES: &[&str] = &[
    "scheduled",
    "awaiting_check_in",
    "missed_check_in",
    "attendance_unverified",
    "checked_in",
    "in_progress",
    "active",
    "completed",
    "absent",
    "no_show",
    "early_checkout_review",
    "partial_shift_worked",
    "authorized_early_release",
    "emergency_departure",
    "cancelled",
    "canceled",
];

fn normalize_date(value: Option<String>, field: &str) -> AppResult<Option<String>> {
    let Some(value) = value else {
        return Ok(None);
    };

    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    NaiveDate::parse_from_str(trimmed, "%Y-%m-%d")
        .map(|date| Some(date.format("%Y-%m-%d").to_string()))
        .map_err(|_| AppError::BadRequest(format!("{} must use YYYY-MM-DD format", field)))
}

fn normalize_status(value: Option<String>) -> AppResult<Option<String>> {
    let Some(value) = value else {
        return Ok(None);
    };

    let trimmed = value.trim().to_lowercase();
    if trimmed.is_empty() {
        return Ok(None);
    }

    if !VALID_STATUSES.contains(&trimmed.as_str()) {
        return Err(AppError::BadRequest(format!(
            "status must be one of: {}",
            VALID_STATUSES.join(", ")
        )));
    }

    Ok(Some(trimmed))
}

pub async fn get_dtr_report(
    State(db): State<Arc<PgPool>>,
    headers: HeaderMap,
    Query(query): Query<DtrQuery>,
) -> AppResult<Json<serde_json::Value>> {
    let _claims = utils::require_min_role(&headers, "supervisor")?;
    let from = normalize_date(query.from, "from")?;
    let to = normalize_date(query.to, "to")?;
    if let (Some(from), Some(to)) = (&from, &to) {
        if from > to {
            return Err(AppError::BadRequest(
                "from must be earlier than or equal to to".to_string(),
            ));
        }
    }

    let guard_id = query
        .guard_id
        .filter(|value| !value.trim().is_empty())
        .map(|value| value.trim().to_string());
    let site = query
        .site
        .filter(|value| !value.trim().is_empty())
        .map(|value| value.trim().to_string());
    let status = normalize_status(query.status)?;
    let (page, page_size, offset) = utils::resolve_pagination(
        utils::PaginationQuery {
            page: query.page,
            page_size: query.page_size,
        },
        40,
        200,
    );

    let rows = sqlx::query(
        r#"
        WITH dtr_base AS (
            SELECT
                s.id AS shift_id,
                a.id AS attendance_id,
                s.guard_id,
                u.full_name AS guard_name,
                s.client_site,
                s.start_time AS scheduled_start,
                s.end_time AS scheduled_end,
                report.recorded_check_in AS actual_check_in,
                report.recorded_check_out AS actual_check_out,
                report.verified_check_in,
                report.verified_check_out,
                report.verified_hours,
                report.minutes_late AS late_minutes,
                report.recorded_hours AS total_hours,
                report.status
            FROM shifts s
            INNER JOIN users u ON u.id = s.guard_id
            INNER JOIN shift_attendance_reporting report
                ON report.shift_id = s.id AND report.current_assignment
            LEFT JOIN LATERAL (
                SELECT a1.id
                FROM attendance a1
                WHERE a1.shift_id = s.id AND a1.guard_id = s.guard_id
                ORDER BY a1.check_in_time DESC, a1.id DESC
                LIMIT 1
            ) a ON TRUE
            WHERE ($1::TEXT IS NULL OR s.guard_id = $1)
              AND ($2::DATE IS NULL OR s.start_time >= ($2::DATE::timestamp AT TIME ZONE 'Asia/Manila'))
              AND ($3::DATE IS NULL OR s.start_time < (($3::DATE + INTERVAL '1 day') AT TIME ZONE 'Asia/Manila'))
              AND ($4::TEXT IS NULL OR s.client_site ILIKE '%' || $4 || '%')
        ), filtered AS (
            SELECT * FROM dtr_base
            WHERE ($5::TEXT IS NULL OR status = $5
                OR ($5 = 'checked_in' AND status IN ('in_progress', 'active')))
        ), page_rows AS (
            SELECT * FROM filtered
            ORDER BY scheduled_start DESC, guard_name ASC, shift_id
            LIMIT $6 OFFSET $7
        )
        SELECT page_rows.*, totals.total_count
        FROM (SELECT COUNT(*) AS total_count FROM filtered) totals
        LEFT JOIN page_rows ON TRUE
        ORDER BY page_rows.scheduled_start DESC, page_rows.guard_name ASC, page_rows.shift_id
        "#,
    )
    .bind(&guard_id)
    .bind(&from)
    .bind(&to)
    .bind(&site)
    .bind(&status)
    .bind(page_size)
    .bind(offset)
    .fetch_all(db.as_ref())
    .await
    .map_err(report_error)?;

    let total: i64 = rows
        .first()
        .map(|row| row.try_get("total_count"))
        .transpose()
        .map_err(report_error)?
        .unwrap_or(0);
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        // The count row remains even when the requested page is empty.
        if row
            .try_get::<Option<&str>, _>("shift_id")
            .map_err(report_error)?
            .is_some()
        {
            items.push(DtrRecord::from_row(&row).map_err(report_error)?);
        }
    }
    Ok(Json(serde_json::json!({
        "total": total,
        "page": page,
        "pageSize": page_size,
        "filters": {
            "guardId": guard_id,
            "from": from,
            "to": to,
            "site": site,
            "status": status,
        },
        "items": items,
    })))
}

fn report_error(error: sqlx::Error) -> AppError {
    AppError::DatabaseError(format!("Failed to generate DTR report: {error}"))
}

#[cfg(test)]
mod tests {
    use super::{normalize_date, normalize_status};

    #[test]
    fn date_filters_are_normalized_and_validated() {
        assert_eq!(
            normalize_date(Some("2026-08-19".to_string()), "from").unwrap(),
            Some("2026-08-19".to_string())
        );
        assert!(normalize_date(Some("19-08-2026".to_string()), "from").is_err());
        assert_eq!(
            normalize_date(Some("  ".to_string()), "from").unwrap(),
            None
        );
    }

    #[test]
    fn status_filter_accepts_only_report_statuses() {
        assert_eq!(
            normalize_status(Some("COMPLETED".to_string())).unwrap(),
            Some("completed".to_string())
        );
        assert!(normalize_status(Some("late".to_string())).is_err());
    }
}
