use serde_json::Value;
use sqlx::PgPool;

use crate::error::{AppError, AppResult};

pub async fn activity_counts(db: &PgPool, guard_id: &str) -> AppResult<(i64, i64, i64, i64)> {
    sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM shifts WHERE guard_id = $1),
                COUNT(*) FILTER (WHERE status = 'on_time'),
                COUNT(*) FILTER (WHERE status = 'late'),
                COUNT(*) FILTER (WHERE status IN ('no_show', 'absent'))
         FROM shift_punctuality_reporting
         WHERE guard_id = $1",
    )
    .bind(guard_id)
    .fetch_one(db)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to read guard activity: {e}")))
}

pub async fn list_history(
    db: &PgPool,
    guard_id: &str,
    category: &str,
    limit: i64,
    offset: i64,
) -> AppResult<(i64, Value)> {
    sqlx::query_as(
        r#"WITH history AS (
            SELECT r.shift_id AS id, 'shift' AS kind, r.start_time AS occurred_at, r.client_site AS site,
                   r.status, r.recorded_check_in AS check_in_time, r.recorded_check_out AS check_out_time,
                   r.verified_check_in, r.verified_check_out, r.verified_hours,
                   r.minutes_late, NULL::FLOAT8 AS rating,
                   NULL::TEXT AS comment, NULL::TEXT AS evaluator_name
            FROM shift_attendance_reporting r
            WHERE r.guard_id = $1 AND $2 = 'shifts'

            UNION ALL

            SELECT p.id, 'punctuality', p.scheduled_start_time, p.client_site,
                   p.status, p.check_in_time, NULL::TIMESTAMPTZ,
                   NULL::TIMESTAMPTZ, NULL::TIMESTAMPTZ, NULL::FLOAT8,
                   p.minutes_late, NULL, NULL, NULL
            FROM shift_punctuality_reporting p
            WHERE p.guard_id = $1 AND (
                $2 = 'punctuality'
                OR ($2 = 'on_time' AND p.status = 'on_time')
                OR ($2 IN ('late', 'concerns') AND p.status = 'late')
                OR ($2 IN ('no_show', 'concerns') AND p.status IN ('no_show', 'absent'))
            )

            UNION ALL

            SELECT e.id, 'evaluation', e.created_at, s.client_site, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                   e.rating, e.comment,
                   CASE WHEN e.evaluator_name = 'Capstone presentation evaluation'
                             AND e.evaluator_role = 'presentation scenario'
                        THEN NULL ELSE e.evaluator_name END
            FROM client_evaluations e
            LEFT JOIN shifts s ON s.id = e.shift_id
            WHERE e.guard_id = $1 AND ($2 = 'evaluations' OR ($2 = 'concerns' AND e.rating < 3))
        ), page AS (
            SELECT * FROM history ORDER BY occurred_at DESC NULLS LAST, kind, id
            LIMIT $3 OFFSET $4
        )
        SELECT (SELECT COUNT(*) FROM history),
               COALESCE((SELECT jsonb_agg(to_jsonb(page) ORDER BY occurred_at DESC NULLS LAST, kind, id) FROM page), '[]'::jsonb)"#,
    )
    .bind(guard_id)
    .bind(category)
    .bind(limit)
    .bind(offset)
    .fetch_one(db)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to read guard performance history: {e}")))
}
