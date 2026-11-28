CREATE OR REPLACE VIEW shift_attendance_reporting AS
WITH assigned AS (
    SELECT s.id AS shift_id, s.guard_id, s.client_site, s.start_time, s.end_time,
           state.status, state.review_id, state.recorded_check_in, state.recorded_check_out,
           state.verified_check_in, state.verified_check_out,
           COALESCE(state.verified_check_in, state.recorded_check_in, p.actual_check_in_time) AS arrival_at,
           p.status AS recorded_punctuality, p.is_on_time AS recorded_on_time,
           p.minutes_late AS recorded_minutes_late
    FROM shifts s
    JOIN shift_attendance_review_states state ON state.shift_id = s.id
    LEFT JOIN LATERAL (
        SELECT status, actual_check_in_time, is_on_time, minutes_late
        FROM punctuality_records
        WHERE shift_id = s.id AND guard_id = s.guard_id AND actual_check_in_time IS NOT NULL
        ORDER BY created_at DESC NULLS LAST, id DESC
        LIMIT 1
    ) p ON true
), classified AS (
    SELECT assigned.*,
           status IN ('completed', 'partial_shift_worked', 'authorized_early_release')
               OR (status IN ('in_progress', 'active', 'checked_in', 'emergency_departure') AND recorded_check_in IS NOT NULL) AS attended,
           status IN ('absent', 'no_show') AS absent,
           status IN ('attendance_unverified', 'early_checkout_review') AS unresolved,
           CASE
               WHEN status IN ('absent', 'no_show', 'cancelled', 'canceled') OR arrival_at IS NULL THEN NULL
               WHEN verified_check_in IS NULL AND recorded_punctuality = 'late' THEN 'late'
               WHEN verified_check_in IS NULL AND (
                   recorded_punctuality IN ('early', 'on_time') OR recorded_on_time
               ) THEN 'on_time'
               WHEN arrival_at <= start_time + INTERVAL '5 minutes' THEN 'on_time'
               ELSE 'late'
           END AS punctuality_status,
           CASE
               WHEN status IN ('absent', 'no_show', 'cancelled', 'canceled') OR arrival_at IS NULL THEN NULL
               WHEN verified_check_in IS NULL AND recorded_minutes_late IS NOT NULL THEN GREATEST(0, recorded_minutes_late)
               ELSE GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (arrival_at - start_time)) / 60))::INTEGER
           END AS minutes_late
    FROM assigned
)
SELECT shift_id, guard_id, client_site, start_time, end_time, status,
       recorded_check_in, recorded_check_out, verified_check_in, verified_check_out,
       arrival_at, attended, absent, unresolved, punctuality_status, minutes_late,
       CASE WHEN recorded_check_out >= recorded_check_in
            THEN ROUND((EXTRACT(EPOCH FROM (recorded_check_out - recorded_check_in)) / 3600.0)::NUMERIC, 2)::DOUBLE PRECISION
       END AS recorded_hours,
       CASE
           WHEN status = 'completed' AND review_id IS NOT NULL AND verified_check_out > verified_check_in
               THEN ROUND((EXTRACT(EPOCH FROM (verified_check_out - verified_check_in)) / 3600.0)::NUMERIC, 2)::DOUBLE PRECISION
           WHEN status IN ('partial_shift_worked', 'authorized_early_release') AND review_id IS NOT NULL
               AND COALESCE(verified_check_out, recorded_check_out) > COALESCE(verified_check_in, recorded_check_in)
               THEN ROUND((EXTRACT(EPOCH FROM (COALESCE(verified_check_out, recorded_check_out) - COALESCE(verified_check_in, recorded_check_in))) / 3600.0)::NUMERIC, 2)::DOUBLE PRECISION
       END AS verified_hours,
       true AS current_assignment,
       review_id IS NOT NULL AS reviewed
FROM classified
UNION ALL
-- Reassignment preserves explicit absence evidence for the original guard.
SELECT s.id, p.guard_id, s.client_site, p.scheduled_start_time, s.end_time, 'absent',
       NULL, NULL, NULL, NULL, NULL, false, true, false, NULL, NULL, NULL, NULL, false, false
FROM (
    SELECT shift_id, guard_id, MIN(scheduled_start_time) AS scheduled_start_time
    FROM punctuality_records WHERE status IN ('absent', 'no_show')
    GROUP BY shift_id, guard_id
) p
JOIN shifts s ON s.id = p.shift_id AND s.guard_id <> p.guard_id
WHERE s.status NOT IN ('cancelled', 'canceled');

CREATE OR REPLACE VIEW shift_punctuality_reporting AS
SELECT shift_id AS id, shift_id, guard_id, client_site, start_time AS scheduled_start_time,
       CASE WHEN absent THEN status ELSE punctuality_status END AS status,
       arrival_at AS check_in_time, minutes_late
FROM shift_attendance_reporting
WHERE absent OR punctuality_status IS NOT NULL
UNION ALL
-- Older punctuality records can exist without an assignment in the current roster.
SELECT p.id, p.shift_id, p.guard_id, NULL, p.scheduled_start_time,
       CASE
           WHEN p.status IN ('absent', 'no_show') THEN p.status
           WHEN p.status = 'late' THEN 'late'
           ELSE 'on_time'
       END,
       p.actual_check_in_time, p.minutes_late
FROM punctuality_records p
WHERE NOT EXISTS (SELECT 1 FROM shifts s WHERE s.id = p.shift_id)
  AND (p.status IN ('absent', 'no_show') OR (p.actual_check_in_time IS NOT NULL
       AND (p.status IN ('early', 'on_time', 'late') OR p.is_on_time)));
