CREATE TABLE IF NOT EXISTS shift_relief_requests (
    id VARCHAR(36) PRIMARY KEY,
    shift_id VARCHAR(36) NOT NULL UNIQUE,
    guard_id VARCHAR(36) NOT NULL,
    site_name VARCHAR(255) NOT NULL,
    shift_end_at TIMESTAMPTZ NOT NULL,
    reason TEXT NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL,
    departure_request_id VARCHAR(36) UNIQUE,
    reported_departure_at TIMESTAMPTZ,
    received_departure_at TIMESTAMPTZ,
    reliever_id VARCHAR(36),
    relief_shift_id VARCHAR(36) UNIQUE,
    assigned_by VARCHAR(36),
    assigned_at TIMESTAMPTZ,
    handed_off_at TIMESTAMPTZ,
    CHECK (
        (departure_request_id IS NULL AND reported_departure_at IS NULL AND received_departure_at IS NULL)
        OR (departure_request_id IS NOT NULL AND reported_departure_at IS NOT NULL AND received_departure_at IS NOT NULL)
    ),
    CHECK (
        (relief_shift_id IS NULL AND reliever_id IS NULL AND assigned_by IS NULL
            AND assigned_at IS NULL AND handed_off_at IS NULL)
        OR (relief_shift_id IS NOT NULL AND reliever_id IS NOT NULL
            AND assigned_by IS NOT NULL AND assigned_at IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_shift_relief_requested
    ON shift_relief_requests (requested_at DESC);

CREATE INDEX IF NOT EXISTS idx_shift_relief_guard
    ON shift_relief_requests (guard_id, requested_at DESC);
