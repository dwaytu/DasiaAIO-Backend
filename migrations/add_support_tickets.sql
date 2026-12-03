-- Keep the standalone migration and runtime bootstrap on the same ticket schema.
CREATE TABLE IF NOT EXISTS support_tickets (
    id VARCHAR(36) PRIMARY KEY,
    guard_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    subject VARCHAR(255) NOT NULL,
    message TEXT NOT NULL,
    category VARCHAR(50) NOT NULL DEFAULT 'bug', -- bug, feature, question, other
    priority VARCHAR(20) NOT NULL DEFAULT 'medium', -- low, medium, high, critical
    status VARCHAR(50) NOT NULL DEFAULT 'open', -- open, in_progress, resolved, closed
    assigned_to VARCHAR(36) REFERENCES users(id),
    resolution_notes TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMPTZ
);

-- Rename the original columns in place to retain records and their ownership constraints.
DO $support_ticket_schema$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_attribute
        WHERE attrelid = 'support_tickets'::regclass AND attname = 'user_id' AND NOT attisdropped
    ) THEN
        LOCK TABLE support_tickets IN ACCESS EXCLUSIVE MODE;
        IF EXISTS (
            SELECT 1 FROM pg_attribute
            WHERE attrelid = 'support_tickets'::regclass AND attname = 'user_id' AND NOT attisdropped
        ) THEN
            ALTER TABLE support_tickets RENAME COLUMN user_id TO guard_id;
            ALTER TABLE support_tickets RENAME COLUMN title TO subject;
            ALTER TABLE support_tickets RENAME COLUMN description TO message;
            IF to_regclass('idx_support_tickets_guard_id') IS NULL THEN
                ALTER INDEX IF EXISTS idx_support_tickets_user_id RENAME TO idx_support_tickets_guard_id;
            END IF;
        END IF;
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_attribute
        WHERE attrelid = 'support_tickets'::regclass AND attname = 'category' AND NOT attisdropped
    ) THEN
        CREATE INDEX IF NOT EXISTS idx_support_tickets_category ON support_tickets(category);
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_attribute
        WHERE attrelid = 'support_tickets'::regclass AND attname = 'priority' AND NOT attisdropped
    ) THEN
        CREATE INDEX IF NOT EXISTS idx_support_tickets_priority ON support_tickets(priority);
    END IF;
END;
$support_ticket_schema$;

CREATE INDEX IF NOT EXISTS idx_support_tickets_guard_id ON support_tickets(guard_id);
CREATE INDEX IF NOT EXISTS idx_support_tickets_status ON support_tickets(status);
