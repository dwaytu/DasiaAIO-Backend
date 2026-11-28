CREATE TABLE IF NOT EXISTS shift_attendance_reviews (
    id VARCHAR(36) PRIMARY KEY,
    shift_id VARCHAR(36) NOT NULL,
    guard_id VARCHAR(36) NOT NULL,
    reviewer_id VARCHAR(36) NOT NULL,
    reviewer_name TEXT NOT NULL,
    prior_version TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('partial_shift_worked', 'authorized_early_release', 'completed', 'absent')),
    reason TEXT NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
    reviewed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    verified_check_in TIMESTAMPTZ,
    verified_check_out TIMESTAMPTZ,
    CHECK (verified_check_in IS NULL OR verified_check_out IS NULL OR verified_check_in < verified_check_out)
);

CREATE INDEX IF NOT EXISTS idx_shift_attendance_reviews_latest
    ON shift_attendance_reviews (shift_id, guard_id, reviewed_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_attendance_review_punctuality_shift
    ON punctuality_records (shift_id, guard_id) WHERE status IN ('absent', 'no_show');

CREATE OR REPLACE VIEW shift_attendance_review_states AS
SELECT s.id AS shift_id, a.checked_in,
       (CASE WHEN review.id IS NOT NULL AND baseline.status IN ('attendance_unverified', 'early_checkout_review')
             THEN review.outcome ELSE baseline.status END)::varchar AS status,
       review.verified_check_in, review.verified_check_out,
       baseline.status IN ('attendance_unverified', 'early_checkout_review') AS reviewable,
       a.check_in_at AS recorded_check_in, a.checkout_at AS recorded_check_out,
       baseline.status AS original_status, review.id AS review_id
FROM shifts s
CROSS JOIN LATERAL (
    SELECT MIN(a.check_in_time) AS check_in_at,
           COUNT(a.check_in_time) > 0 AS checked_in,
           MAX(a.check_out_time) AS checkout_at,
           COALESCE(BOOL_OR(a.status = 'checked_out'), false) AS checkout_status_recorded,
           COALESCE(BOOL_OR(a.status = 'authorized_early_release'), false) AS authorized_early_release,
           COALESCE(BOOL_OR(a.status = 'emergency_departure'), false) AS emergency_departure
    FROM attendance a WHERE a.shift_id = s.id AND a.guard_id = s.guard_id
) a
CROSS JOIN LATERAL (
    SELECT CASE
        WHEN s.status IN ('cancelled', 'canceled', 'authorized_early_release', 'emergency_departure') THEN s.status
        WHEN a.emergency_departure THEN 'emergency_departure'
        WHEN a.authorized_early_release THEN 'authorized_early_release'
        WHEN a.checkout_at >= s.end_time THEN 'completed'
        WHEN a.checkout_at IS NOT NULL OR a.checkout_status_recorded THEN 'early_checkout_review'
        WHEN s.status NOT IN ('scheduled', 'in_progress', 'active') THEN s.status
        WHEN a.checked_in THEN 'in_progress'
        WHEN s.start_time > CURRENT_TIMESTAMP THEN 'scheduled'
        WHEN s.end_time <= CURRENT_TIMESTAMP THEN
            CASE WHEN EXISTS (SELECT 1 FROM punctuality_records p
                              WHERE p.shift_id = s.id AND p.guard_id = s.guard_id
                              AND p.status IN ('absent', 'no_show')) THEN 'absent'
                 ELSE 'attendance_unverified' END
        WHEN s.start_time + COALESCE(s.grace_period_minutes, 15) * INTERVAL '1 minute' <= CURRENT_TIMESTAMP
            THEN 'missed_check_in'
        ELSE 'awaiting_check_in'
    END AS status
) baseline
LEFT JOIN LATERAL (
    SELECT r.id, r.outcome, r.verified_check_in, r.verified_check_out
    FROM shift_attendance_reviews r
    WHERE r.shift_id = s.id AND r.guard_id = s.guard_id
        AND baseline.status IN ('attendance_unverified', 'early_checkout_review')
    ORDER BY r.reviewed_at DESC, r.id DESC LIMIT 1
) review ON true;

CREATE OR REPLACE VIEW shift_attendance_states AS
SELECT shift_id, checked_in, status FROM shift_attendance_review_states;
