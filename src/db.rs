use crate::error::{AppError, AppResult};
use sqlx::postgres::{PgPool, PgPoolOptions};

async fn ensure_support_ticket_schema(pool: &PgPool) -> AppResult<()> {
    sqlx::raw_sql(include_str!("../migrations/add_support_tickets.sql"))
        .execute(pool)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to migrate support tickets: {e}")))?;
    Ok(())
}

pub async fn init_db_pool(
    database_url: &str,
    max_connections: u32,
    acquire_timeout_secs: u32,
    presentation_reference_time: Option<&str>,
) -> AppResult<PgPool> {
    const MAX_RETRIES: u32 = 10;
    const RETRY_DELAY_SECS: u64 = 5;

    for attempt in 1..=MAX_RETRIES {
        let mut pool_options = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(std::time::Duration::from_secs(acquire_timeout_secs as u64));

        if let Some(reference_time) = presentation_reference_time {
            let reference_time = reference_time.to_string();
            pool_options = pool_options.after_connect(move |connection, _| {
                let reference_time = reference_time.clone();
                Box::pin(async move {
                    sqlx::query("SELECT set_config('sentinel.reference_time', $1, false)")
                        .bind(reference_time)
                        .execute(connection)
                        .await?;
                    Ok(())
                })
            });
        }

        match pool_options.connect(database_url).await {
            Ok(pool) => {
                tracing::info!(
                    "✓ Database connected on attempt {}/{}",
                    attempt,
                    MAX_RETRIES
                );
                return Ok(pool);
            }
            Err(e) if attempt < MAX_RETRIES => {
                tracing::warn!(
                    "DB connection attempt {}/{} failed: {}. Retrying in {}s...",
                    attempt,
                    MAX_RETRIES,
                    e,
                    RETRY_DELAY_SECS
                );
                tokio::time::sleep(std::time::Duration::from_secs(RETRY_DELAY_SECS)).await;
            }
            Err(e) => {
                return Err(AppError::DatabaseError(format!(
                    "Failed to connect to database after {} attempts: {}",
                    MAX_RETRIES, e
                )));
            }
        }
    }
    unreachable!()
}

pub async fn run_migrations(pool: &PgPool) -> AppResult<()> {
    // An explicitly enabled capstone reference clock affects only read queries that
    // call sentinel_now(); all ordinary production writes retain PostgreSQL time.
    sqlx::query(
        r#"
        CREATE OR REPLACE FUNCTION sentinel_now()
        RETURNS TIMESTAMPTZ
        LANGUAGE SQL
        STABLE
        AS $$
            SELECT COALESCE(
                NULLIF(current_setting('sentinel.reference_time', true), '')::TIMESTAMPTZ,
                CURRENT_TIMESTAMP
            )
        $$
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to create capstone reference clock function: {}",
            e
        ))
    })?;

    // Create users table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS users (
            id VARCHAR(36) PRIMARY KEY,
            email VARCHAR(255) NOT NULL,
            username VARCHAR(255) NOT NULL UNIQUE,
            password VARCHAR(255) NOT NULL,
            role VARCHAR(50) NOT NULL DEFAULT 'guard',
            full_name VARCHAR(255) NOT NULL,
            phone_number VARCHAR(20) NOT NULL,
            license_number VARCHAR(50),
            license_expiry_date TIMESTAMP WITH TIME ZONE,
            profile_photo TEXT,
            verified BOOLEAN DEFAULT false,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create users table: {}", e)))?;

    // Prevent fresh legacy role generation by enforcing canonical role default.
    sqlx::query("ALTER TABLE users ALTER COLUMN role SET DEFAULT 'guard'")
        .execute(pool)
        .await
        .map_err(|e| {
            AppError::DatabaseError(format!("Failed to set users.role default to guard: {}", e))
        })?;

    // Migrate legacy stored aliases to canonical role values.
    sqlx::query(
        r#"UPDATE users
           SET role = 'guard'
           WHERE LOWER(BTRIM(role)) = 'user'"#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to migrate legacy users.role aliases to guard: {}",
            e
        ))
    })?;

    // Backfill profile_photo column for databases created before this migration
    sqlx::query("ALTER TABLE users ADD COLUMN IF NOT EXISTS profile_photo TEXT")
        .execute(pool)
        .await
        .map_err(|e| {
            AppError::DatabaseError(format!("Failed to add profile_photo column: {}", e))
        })?;

    // MDR-created guards intentionally have no email address. Keep real email
    // addresses unique while allowing multiple imported guards to remain blank.
    sqlx::query("ALTER TABLE users DROP CONSTRAINT IF EXISTS users_email_key")
        .execute(pool)
        .await
        .map_err(|e| {
            AppError::DatabaseError(format!("Failed to update users email constraint: {}", e))
        })?;
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_non_blank_unique ON users (email) WHERE BTRIM(email) <> ''",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create users email index: {}", e))
    })?;
    // Add license_issued_date column
    sqlx::query(
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS license_issued_date TIMESTAMP WITH TIME ZONE",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to add license_issued_date column: {}", e))
    })?;

    // Add address column
    sqlx::query("ALTER TABLE users ADD COLUMN IF NOT EXISTS address TEXT")
        .execute(pool)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to add address column: {}", e)))?;

    // Add RBAC and approval workflow columns
    sqlx::query(
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS approval_status VARCHAR(20) NOT NULL DEFAULT 'approved'"
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to add approval_status column: {}", e)))?;

    sqlx::query("ALTER TABLE users ADD COLUMN IF NOT EXISTS approved_by VARCHAR(36)")
        .execute(pool)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to add approved_by column: {}", e)))?;

    sqlx::query(
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS approval_date TIMESTAMP WITH TIME ZONE",
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to add approval_date column: {}", e)))?;

    sqlx::query("ALTER TABLE users ADD COLUMN IF NOT EXISTS created_by VARCHAR(36)")
        .execute(pool)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to add created_by column: {}", e)))?;

    sqlx::query(
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT false",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to add must_change_password column: {}",
            e
        ))
    })?;

    sqlx::query("ALTER TABLE users ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMP WITH TIME ZONE")
        .execute(pool)
        .await
        .map_err(|e| {
            AppError::DatabaseError(format!("Failed to add last_seen_at column: {}", e))
        })?;

    sqlx::query(
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS consent_accepted_at TIMESTAMP WITH TIME ZONE",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to add consent_accepted_at column: {}", e))
    })?;

    sqlx::query("ALTER TABLE users ADD COLUMN IF NOT EXISTS consent_version VARCHAR(50)")
        .execute(pool)
        .await
        .map_err(|e| {
            AppError::DatabaseError(format!("Failed to add consent_version column: {}", e))
        })?;

    sqlx::query("ALTER TABLE users ADD COLUMN IF NOT EXISTS consent_ip VARCHAR(64)")
        .execute(pool)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to add consent_ip column: {}", e)))?;

    sqlx::query("ALTER TABLE users ADD COLUMN IF NOT EXISTS consent_user_agent TEXT")
        .execute(pool)
        .await
        .map_err(|e| {
            AppError::DatabaseError(format!("Failed to add consent_user_agent column: {}", e))
        })?;

    sqlx::query(
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS location_tracking_consent BOOLEAN NOT NULL DEFAULT false",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to add location_tracking_consent column: {}",
            e
        ))
    })?;

    sqlx::query(
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS location_tracking_consent_granted_at TIMESTAMP WITH TIME ZONE",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to add location_tracking_consent_granted_at column: {}",
            e
        ))
    })?;

    sqlx::query(
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS location_tracking_consent_revoked_at TIMESTAMP WITH TIME ZONE",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to add location_tracking_consent_revoked_at column: {}",
            e
        ))
    })?;

    sqlx::query(
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS location_tracking_consent_updated_at TIMESTAMP WITH TIME ZONE",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to add location_tracking_consent_updated_at column: {}",
            e
        ))
    })?;

    sqlx::query(
        r#"UPDATE users
           SET location_tracking_consent_updated_at = COALESCE(
               location_tracking_consent_updated_at,
               location_tracking_consent_granted_at,
               location_tracking_consent_revoked_at,
               updated_at,
               created_at,
               CURRENT_TIMESTAMP
           )
           WHERE location_tracking_consent_updated_at IS NULL"#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to backfill location_tracking_consent_updated_at values: {}",
            e
        ))
    })?;

    // Operational tracking tables for real-time map monitoring.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS client_sites (
            id VARCHAR(36) PRIMARY KEY,
            name VARCHAR(255) NOT NULL,
            address TEXT,
            latitude DOUBLE PRECISION NOT NULL,
            longitude DOUBLE PRECISION NOT NULL,
            is_active BOOLEAN NOT NULL DEFAULT true,
            created_by VARCHAR(36),
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create client_sites table: {}", e)))?;

    // Ensure MDR integration schema is present for runtime-managed environments.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS clients (
            id VARCHAR(36) PRIMARY KEY,
            name VARCHAR(255) NOT NULL,
            address TEXT,
            phone VARCHAR(50),
            client_number INTEGER,
            branch VARCHAR(100),
            is_active BOOLEAN NOT NULL DEFAULT true,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create clients table: {}", e)))?;

    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_clients_name_branch ON clients (UPPER(name), COALESCE(branch, ''))",
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create clients index: {}", e)))?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS mdr_import_batches (
            id VARCHAR(36) PRIMARY KEY,
            filename VARCHAR(255) NOT NULL,
            report_month VARCHAR(20) NOT NULL,
            branch VARCHAR(100),
            uploaded_by VARCHAR(36) NOT NULL REFERENCES users(id),
            status VARCHAR(50) NOT NULL DEFAULT 'staging',
            total_rows INTEGER,
            matched_rows INTEGER,
            new_rows INTEGER,
            ambiguous_rows INTEGER,
            error_rows INTEGER,
            committed_at TIMESTAMP WITH TIME ZONE,
            committed_by VARCHAR(36) REFERENCES users(id),
            notes TEXT,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create mdr_import_batches table: {}", e))
    })?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS mdr_staging_rows (
            id VARCHAR(36) PRIMARY KEY,
            batch_id VARCHAR(36) NOT NULL REFERENCES mdr_import_batches(id) ON DELETE CASCADE,
            sheet_name VARCHAR(50) NOT NULL,
            row_number INTEGER NOT NULL,
            section VARCHAR(50),
            client_number INTEGER,
            client_name VARCHAR(255),
            client_address TEXT,
            guard_number INTEGER,
            guard_name VARCHAR(255),
            contact_number VARCHAR(50),
            license_number VARCHAR(100),
            license_expiry VARCHAR(50),
            firearm_kind VARCHAR(100),
            firearm_make VARCHAR(100),
            caliber VARCHAR(50),
            serial_number VARCHAR(100),
            firearm_validity VARCHAR(50),
            actual_ammo VARCHAR(50),
            ammo_count VARCHAR(50),
            lic_reg_name VARCHAR(100),
            pullout_status VARCHAR(50),
            fa_remarks VARCHAR(255),
            match_status VARCHAR(20) NOT NULL DEFAULT 'pending',
            matched_guard_id VARCHAR(36),
            matched_firearm_id VARCHAR(36),
            matched_client_id VARCHAR(36),
            validation_errors JSONB,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create mdr_staging_rows table: {}", e))
    })?;

    // Preserve source values and deterministic cleaning decisions separately from
    // the staged values that are used for matching and commit.
    for migration_sql in &[
        "ALTER TABLE mdr_staging_rows ADD COLUMN IF NOT EXISTS raw_payload JSONB",
        "ALTER TABLE mdr_staging_rows ADD COLUMN IF NOT EXISTS cleansing_changes JSONB NOT NULL DEFAULT '[]'::jsonb",
        "ALTER TABLE mdr_staging_rows ADD COLUMN IF NOT EXISTS quality_flags JSONB NOT NULL DEFAULT '[]'::jsonb",
        "ALTER TABLE mdr_staging_rows ADD COLUMN IF NOT EXISTS cleansed_at TIMESTAMP WITH TIME ZONE",
    ] {
        sqlx::query(migration_sql).execute(pool).await.map_err(|e| {
            AppError::DatabaseError(format!("Failed to add MDR data-quality schema: {}", e))
        })?;
    }

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS data_quality_change_log (
            id VARCHAR(36) PRIMARY KEY,
            entity_type VARCHAR(50) NOT NULL,
            entity_id VARCHAR(36) NOT NULL,
            field_name VARCHAR(100) NOT NULL,
            original_value TEXT,
            cleaned_value TEXT,
            change_source VARCHAR(100) NOT NULL,
            applied_by VARCHAR(36) REFERENCES users(id),
            metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create data-quality change log: {}", e))
    })?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_data_quality_change_log_entity ON data_quality_change_log(entity_type, entity_id, created_at DESC)",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create data-quality change-log index: {}", e))
    })?;

    for index_sql in &[
        "CREATE INDEX IF NOT EXISTS idx_staging_batch ON mdr_staging_rows(batch_id)",
        "CREATE INDEX IF NOT EXISTS idx_staging_match ON mdr_staging_rows(batch_id, match_status)",
    ] {
        sqlx::query(index_sql).execute(pool).await.map_err(|e| {
            AppError::DatabaseError(format!("Failed to create staging index: {}", e))
        })?;
    }

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS guard_assignments (
            id VARCHAR(36) PRIMARY KEY,
            guard_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            client_id VARCHAR(36) NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
            client_site_id VARCHAR(36) REFERENCES client_sites(id),
            post_label VARCHAR(255),
            guard_number INTEGER,
            assignment_start TIMESTAMP WITH TIME ZONE,
            assignment_end TIMESTAMP WITH TIME ZONE,
            status VARCHAR(50) NOT NULL DEFAULT 'active',
            mdr_batch_id VARCHAR(36) REFERENCES mdr_import_batches(id),
            mdr_row_ref VARCHAR(50),
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create guard_assignments table: {}", e))
    })?;

    for index_sql in &[
        "CREATE INDEX IF NOT EXISTS idx_guard_assignments_guard ON guard_assignments(guard_id)",
        "CREATE INDEX IF NOT EXISTS idx_guard_assignments_client ON guard_assignments(client_id)",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_guard_assignments_active ON guard_assignments(guard_id, client_id, assignment_start) WHERE status = 'active'",
    ] {
        sqlx::query(index_sql)
            .execute(pool)
            .await
            .map_err(|e| {
                AppError::DatabaseError(format!("Failed to create guard_assignments index: {}", e))
            })?;
    }

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS guard_status_transitions (
            id VARCHAR(36) PRIMARY KEY,
            guard_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            transition_type VARCHAR(50) NOT NULL,
            reason TEXT,
            previous_client_id VARCHAR(36) REFERENCES clients(id),
            effective_date TIMESTAMP WITH TIME ZONE,
            mdr_batch_id VARCHAR(36) REFERENCES mdr_import_batches(id),
            mdr_row_ref VARCHAR(50),
            recorded_by VARCHAR(36) REFERENCES users(id),
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to create guard_status_transitions table: {}",
            e
        ))
    })?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_guard_transitions_guard ON guard_status_transitions(guard_id, created_at DESC)",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create guard_status_transitions index: {}", e))
    })?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS equipment (
            id VARCHAR(36) PRIMARY KEY,
            equipment_type VARCHAR(100) NOT NULL,
            description VARCHAR(255),
            serial_number VARCHAR(100),
            assigned_to_client_id VARCHAR(36) REFERENCES clients(id),
            assigned_to_guard_id VARCHAR(36) REFERENCES users(id),
            quantity INTEGER NOT NULL DEFAULT 1,
            status VARCHAR(50) NOT NULL DEFAULT 'active',
            mdr_batch_id VARCHAR(36) REFERENCES mdr_import_batches(id),
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create equipment table: {}", e)))?;

    for alter_sql in &[
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS guard_number INTEGER",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS guard_code VARCHAR(32)",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS status VARCHAR(50) DEFAULT 'active'",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS mdr_batch_id VARCHAR(36)",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS lic_reg_name VARCHAR(100)",
        "ALTER TABLE client_sites ADD COLUMN IF NOT EXISTS client_id VARCHAR(36)",
    ] {
        sqlx::query(alter_sql)
            .execute(pool)
            .await
            .map_err(|e| AppError::DatabaseError(format!("Failed MDR schema alter: {}", e)))?;
    }

    // Guard codes are operational identifiers. PostgreSQL owns allocation so
    // concurrent guard creation and MDR imports cannot reuse a code.
    sqlx::query("CREATE SEQUENCE IF NOT EXISTS guard_code_sequence START WITH 1")
        .execute(pool)
        .await
        .map_err(|e| {
            AppError::DatabaseError(format!("Failed to create guard code sequence: {}", e))
        })?;

    sqlx::query(
        r#"
        CREATE OR REPLACE FUNCTION sentinel_assign_guard_code()
        RETURNS TRIGGER AS $$
        BEGIN
            IF LOWER(BTRIM(NEW.role)) IN ('guard', 'user') AND NEW.guard_code IS NULL THEN
                PERFORM pg_advisory_xact_lock(9042107);
                NEW.guard_code := 'G-' || LPAD(nextval('guard_code_sequence')::TEXT, 4, '0');
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to create guard code trigger function: {}",
            e
        ))
    })?;

    sqlx::query("DROP TRIGGER IF EXISTS users_assign_guard_code ON users")
        .execute(pool)
        .await
        .map_err(|e| {
            AppError::DatabaseError(format!("Failed to replace guard code trigger: {}", e))
        })?;

    sqlx::query(
        "CREATE TRIGGER users_assign_guard_code BEFORE INSERT OR UPDATE OF role ON users FOR EACH ROW EXECUTE FUNCTION sentinel_assign_guard_code()",
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create guard code trigger: {}", e)))?;

    sqlx::query(
        r#"
        DO $$
        DECLARE
            max_code BIGINT;
            sequence_value BIGINT;
            sequence_called BOOLEAN;
        BEGIN
            PERFORM pg_advisory_xact_lock(9042107);
            SELECT COALESCE(MAX((substring(guard_code FROM '^G-([0-9]+)$'))::BIGINT), 0)
            INTO max_code
            FROM users
            WHERE guard_code ~ '^G-[0-9]+$';
            SELECT last_value, is_called INTO sequence_value, sequence_called
            FROM guard_code_sequence;
            PERFORM setval(
                'guard_code_sequence',
                GREATEST(max_code, sequence_value, 1),
                sequence_called OR max_code >= 1
            );
            UPDATE users
            SET guard_code = 'G-' || LPAD(nextval('guard_code_sequence')::TEXT, 4, '0')
            WHERE LOWER(BTRIM(role)) IN ('guard', 'user') AND guard_code IS NULL;
        END $$
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to align and backfill guard codes: {}", e))
    })?;

    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_guard_code_unique ON users (guard_code) WHERE guard_code IS NOT NULL",
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create guard code index: {}", e)))?;

    sqlx::query(
        r#"
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1
                FROM information_schema.table_constraints
                WHERE table_name = 'users' AND constraint_name = 'users_guard_code_format_check'
            ) THEN
                ALTER TABLE users
                    ADD CONSTRAINT users_guard_code_format_check
                    CHECK (guard_code IS NULL OR guard_code ~ '^G-[0-9]{4,}$');
            END IF;
        END $$
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to validate guard code format: {}", e)))?;

    // Clear legacy generated addresses after the MDR ownership column exists.
    sqlx::query(
        "UPDATE users SET email = '' WHERE LOWER(role) = 'guard' AND mdr_batch_id IS NOT NULL AND email LIKE '%@sentinel.local'",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to clear legacy imported guard emails: {}", e))
    })?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS tracking_points (
            id VARCHAR(36) PRIMARY KEY,
            entity_type VARCHAR(32) NOT NULL,
            entity_id VARCHAR(64) NOT NULL,
            user_id VARCHAR(36),
            label VARCHAR(255),
            status VARCHAR(50),
            latitude DOUBLE PRECISION NOT NULL,
            longitude DOUBLE PRECISION NOT NULL,
            heading DOUBLE PRECISION,
            speed_kph DOUBLE PRECISION,
            accuracy_meters DOUBLE PRECISION,
            recorded_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            created_by VARCHAR(36),
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create tracking_points table: {}", e))
    })?;

    sqlx::query(
        "ALTER TABLE tracking_points ADD COLUMN IF NOT EXISTS accuracy_meters DOUBLE PRECISION",
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to add accuracy_meters column: {}", e)))?;

    sqlx::query("ALTER TABLE tracking_points ADD COLUMN IF NOT EXISTS user_id VARCHAR(36)")
        .execute(pool)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to add user_id column: {}", e)))?;

    sqlx::query(
        r#"DO $$
                     BEGIN
                         IF NOT EXISTS (
                             SELECT 1
                             FROM information_schema.table_constraints
                             WHERE constraint_name = 'tracking_points_user_id_fkey'
                                 AND table_name = 'tracking_points'
                         ) THEN
                             ALTER TABLE tracking_points
                                 ADD CONSTRAINT tracking_points_user_id_fkey
                                 FOREIGN KEY (user_id)
                                 REFERENCES users(id)
                                 ON DELETE SET NULL;
                         END IF;
                     END $$;"#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to ensure user_id foreign key: {}", e)))?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_tracking_points_entity_time ON tracking_points (entity_type, entity_id, recorded_at DESC)"
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create tracking index: {}", e)))?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_tracking_points_user_time ON tracking_points (user_id, recorded_at DESC)"
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create tracking user index: {}", e)))?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS geofence_events (
            id VARCHAR(36) PRIMARY KEY,
            guard_id VARCHAR(36) NOT NULL,
            client_site_id VARCHAR(36) NOT NULL,
            event_type VARCHAR(16) NOT NULL,
            latitude DOUBLE PRECISION,
            longitude DOUBLE PRECISION,
            distance_km DOUBLE PRECISION,
            message TEXT,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (guard_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (client_site_id) REFERENCES client_sites(id) ON DELETE CASCADE,
            CONSTRAINT geofence_events_type_check CHECK (event_type IN ('enter', 'exit'))
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create geofence_events table: {}", e))
    })?;

    for geofence_index in &[
        "CREATE INDEX IF NOT EXISTS idx_geofence_events_guard_created ON geofence_events(guard_id, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_geofence_events_site_created ON geofence_events(client_site_id, created_at DESC)",
    ] {
        sqlx::query(geofence_index)
            .execute(pool)
            .await
            .map_err(|e| AppError::DatabaseError(format!("Failed to create geofence index: {}", e)))?;
    }

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS site_geofences (
            id VARCHAR(36) PRIMARY KEY,
            client_site_id VARCHAR(36) NOT NULL,
            zone_type VARCHAR(16) NOT NULL,
            radius_km DOUBLE PRECISION,
            polygon_points JSONB,
            is_active BOOLEAN NOT NULL DEFAULT true,
            created_by VARCHAR(36),
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (client_site_id) REFERENCES client_sites(id) ON DELETE CASCADE,
            CONSTRAINT site_geofences_zone_type_check CHECK (zone_type IN ('radius', 'polygon'))
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create site_geofences table: {}", e))
    })?;

    for geofence_zone_index in &[
        "CREATE INDEX IF NOT EXISTS idx_site_geofences_site_active ON site_geofences(client_site_id, is_active)",
        "CREATE INDEX IF NOT EXISTS idx_site_geofences_type_active ON site_geofences(zone_type, is_active)",
    ] {
        sqlx::query(geofence_zone_index)
            .execute(pool)
            .await
            .map_err(|e| AppError::DatabaseError(format!("Failed to create site geofence index: {}", e)))?;
    }

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS incidents (
            id VARCHAR(36) PRIMARY KEY,
            title VARCHAR(255) NOT NULL,
            description TEXT NOT NULL,
            location VARCHAR(255) NOT NULL,
            site_name VARCHAR(255),
            reported_by VARCHAR(36) NOT NULL,
            status VARCHAR(32) NOT NULL DEFAULT 'open',
            priority VARCHAR(32) NOT NULL DEFAULT 'medium',
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            CONSTRAINT incidents_status_check CHECK (status IN ('open', 'investigating', 'resolved')),
            CONSTRAINT incidents_priority_check CHECK (priority IN ('low', 'medium', 'high', 'critical')),
            FOREIGN KEY (reported_by) REFERENCES users(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create incidents table: {}", e)))?;

    sqlx::query("ALTER TABLE incidents ADD COLUMN IF NOT EXISTS site_name VARCHAR(255)")
        .execute(pool)
        .await
        .map_err(|e| {
            AppError::DatabaseError(format!("Failed to add incident site name column: {}", e))
        })?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_incidents_status_priority_created ON incidents (status, priority, created_at DESC)"
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create incidents index: {}", e)))?;

    // Feedback table used by feedback handlers and dashboards.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS feedback (
            id VARCHAR(36) PRIMARY KEY,
            user_id VARCHAR(36) NOT NULL,
            rating INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
            comments TEXT NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            CONSTRAINT feedback_user_unique UNIQUE (user_id),
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create feedback table: {}", e)))?;

    for feedback_index in &[
        "CREATE INDEX IF NOT EXISTS idx_feedback_user_id ON feedback(user_id)",
        "CREATE INDEX IF NOT EXISTS idx_feedback_created_at ON feedback(created_at DESC)",
    ] {
        sqlx::query(feedback_index)
            .execute(pool)
            .await
            .map_err(|e| {
                AppError::DatabaseError(format!("Failed to create feedback index: {}", e))
            })?;
    }

    // Create normalized RBAC tables for permission-based authorization.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS roles (
            id VARCHAR(36) PRIMARY KEY,
            role_key VARCHAR(50) NOT NULL UNIQUE,
            role_name VARCHAR(100) NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create roles table: {}", e)))?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS permissions (
            id VARCHAR(36) PRIMARY KEY,
            permission_key VARCHAR(100) NOT NULL UNIQUE,
            description TEXT,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create permissions table: {}", e)))?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS role_permissions (
            id VARCHAR(36) PRIMARY KEY,
            role_id VARCHAR(36) NOT NULL,
            permission_id VARCHAR(36) NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(role_id, permission_id),
            FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE,
            FOREIGN KEY (permission_id) REFERENCES permissions(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create role_permissions table: {}", e))
    })?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS user_roles (
            id VARCHAR(36) PRIMARY KEY,
            user_id VARCHAR(36) NOT NULL,
            role_id VARCHAR(36) NOT NULL,
            is_primary BOOLEAN NOT NULL DEFAULT true,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, role_id),
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create user_roles table: {}", e)))?;

    // Seed role catalog.
    for (role_key, role_name) in [
        ("superadmin", "Super Administrator"),
        ("admin", "Administrator"),
        ("supervisor", "Supervisor"),
        ("guard", "Guard"),
    ] {
        sqlx::query(
            "INSERT INTO roles (id, role_key, role_name) VALUES ($1, $2, $3) ON CONFLICT (role_key) DO NOTHING",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(role_key)
        .bind(role_name)
        .execute(pool)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to seed roles: {}", e)))?;
    }

    // Seed permission catalog.
    for (permission_key, description) in [
        ("create_user", "Create user accounts"),
        ("update_user", "Update user accounts"),
        ("delete_user", "Delete user accounts"),
        (
            "approve_guard_registration",
            "Approve or reject pending guard registrations",
        ),
        ("manage_firearms", "Manage firearm inventory"),
        ("allocate_firearm", "Issue and return firearm allocations"),
        ("manage_armored_cars", "Manage armored car fleet records"),
        (
            "assign_vehicle_driver",
            "Assign drivers to vehicles and trips",
        ),
        ("manage_missions", "Create and manage mission assignments"),
        ("manage_schedules", "Create and manage guard schedules"),
        ("view_analytics", "View analytics dashboards and trends"),
        ("manage_trip_status", "Update trip lifecycle status"),
        ("view_support_tickets", "View support tickets"),
        ("create_support_ticket", "Create support tickets"),
        ("manage_notifications", "Read/update notifications"),
        ("create_operational_request", "Create operational requests"),
        (
            "view_operational_requests",
            "View operational request queues",
        ),
        ("review_operational_requests", "Review operational requests"),
        (
            "fulfill_operational_requests",
            "Fulfill approved operational requests",
        ),
        ("view_merit", "View merit scoring data"),
        ("manage_merit", "Calculate or update merit scoring data"),
    ] {
        sqlx::query(
            "INSERT INTO permissions (id, permission_key, description) VALUES ($1, $2, $3) ON CONFLICT (permission_key) DO NOTHING",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(permission_key)
        .bind(description)
        .execute(pool)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to seed permissions: {}", e)))?;
    }

    // Seed role -> permission relationships.
    for (role_key, permission_key) in [
        // superadmin
        ("superadmin", "create_user"),
        ("superadmin", "update_user"),
        ("superadmin", "delete_user"),
        ("superadmin", "approve_guard_registration"),
        ("superadmin", "manage_firearms"),
        ("superadmin", "allocate_firearm"),
        ("superadmin", "manage_armored_cars"),
        ("superadmin", "assign_vehicle_driver"),
        ("superadmin", "manage_missions"),
        ("superadmin", "manage_schedules"),
        ("superadmin", "view_analytics"),
        ("superadmin", "manage_trip_status"),
        ("superadmin", "view_support_tickets"),
        ("superadmin", "create_support_ticket"),
        ("superadmin", "manage_notifications"),
        ("superadmin", "view_operational_requests"),
        ("superadmin", "review_operational_requests"),
        ("superadmin", "fulfill_operational_requests"),
        ("superadmin", "view_merit"),
        ("superadmin", "manage_merit"),
        // admin
        ("admin", "create_user"),
        ("admin", "update_user"),
        ("admin", "delete_user"),
        ("admin", "approve_guard_registration"),
        ("admin", "manage_firearms"),
        ("admin", "allocate_firearm"),
        ("admin", "manage_armored_cars"),
        ("admin", "assign_vehicle_driver"),
        ("admin", "manage_missions"),
        ("admin", "manage_schedules"),
        ("admin", "view_analytics"),
        ("admin", "manage_trip_status"),
        ("admin", "view_support_tickets"),
        ("admin", "create_support_ticket"),
        ("admin", "manage_notifications"),
        ("admin", "view_operational_requests"),
        ("admin", "review_operational_requests"),
        ("admin", "fulfill_operational_requests"),
        ("admin", "view_merit"),
        ("admin", "manage_merit"),
        // supervisor
        ("supervisor", "create_user"),
        ("supervisor", "update_user"),
        ("supervisor", "manage_firearms"),
        ("supervisor", "allocate_firearm"),
        ("supervisor", "manage_armored_cars"),
        ("supervisor", "assign_vehicle_driver"),
        ("supervisor", "manage_missions"),
        ("supervisor", "manage_schedules"),
        ("supervisor", "view_analytics"),
        ("supervisor", "manage_trip_status"),
        ("supervisor", "view_support_tickets"),
        ("supervisor", "create_support_ticket"),
        ("supervisor", "manage_notifications"),
        ("supervisor", "create_operational_request"),
        ("supervisor", "view_operational_requests"),
        ("supervisor", "view_merit"),
        ("supervisor", "manage_merit"),
        // guard
        ("guard", "create_support_ticket"),
        ("guard", "manage_notifications"),
        ("guard", "create_operational_request"),
        ("guard", "view_merit"),
    ] {
        sqlx::query(
            r#"INSERT INTO role_permissions (id, role_id, permission_id)
               SELECT $1, r.id, p.id
               FROM roles r, permissions p
               WHERE r.role_key = $2 AND p.permission_key = $3
               ON CONFLICT (role_id, permission_id) DO NOTHING"#,
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(role_key)
        .bind(permission_key)
        .execute(pool)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to seed role permissions: {}", e)))?;
    }

    // Keep the request workflow aligned for databases created before role separation.
    sqlx::query(
        r#"DELETE FROM role_permissions rp
           USING roles r, permissions p
           WHERE rp.role_id = r.id
             AND rp.permission_id = p.id
             AND p.permission_key = 'create_operational_request'
             AND r.role_key IN ('admin', 'superadmin')"#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to remove elevated request creation permission: {}",
            e
        ))
    })?;

    sqlx::query(
        r#"DELETE FROM role_permissions rp
           USING roles r, permissions p
           WHERE rp.role_id = r.id
             AND rp.permission_id = p.id
             AND p.permission_key = 'review_operational_requests'
             AND r.role_key = 'supervisor'"#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to remove supervisor request review permission: {}",
            e
        ))
    })?;

    sqlx::query(
        r#"DELETE FROM role_permissions rp
           USING roles r, permissions p
           WHERE rp.role_id = r.id
             AND rp.permission_id = p.id
             AND p.permission_key = 'approve_guard_registration'
             AND r.role_key = 'supervisor'"#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to remove supervisor guard approval permission: {}",
            e
        ))
    })?;

    // Create verifications table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS verifications (
            id VARCHAR(36) PRIMARY KEY,
            user_id VARCHAR(36) NOT NULL,
            code VARCHAR(6) NOT NULL,
            expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create verifications table: {}", e)))?;

    // Create firearms table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS firearms (
            id VARCHAR(36) PRIMARY KEY,
            name VARCHAR(255) NOT NULL,
            serial_number VARCHAR(255) NOT NULL UNIQUE,
            model VARCHAR(255) NOT NULL,
            caliber VARCHAR(50) NOT NULL,
            status VARCHAR(50) NOT NULL DEFAULT 'available',
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create firearms table: {}", e)))?;

    sqlx::query(
        r#"CREATE TABLE IF NOT EXISTS firearm_custody_review_approvals (
            firearm_id VARCHAR(36) NOT NULL REFERENCES firearms(id) ON DELETE CASCADE,
            inventory_updated_at TIMESTAMPTZ NOT NULL,
            approved_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (firearm_id, inventory_updated_at)
        )"#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create custody review approvals: {e}"))
    })?;

    // Create firearm_allocations table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS firearm_allocations (
            id VARCHAR(36) PRIMARY KEY,
            guard_id VARCHAR(36) NOT NULL,
            firearm_id VARCHAR(36) NOT NULL,
            allocation_date TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            return_date TIMESTAMP WITH TIME ZONE,
            status VARCHAR(50) NOT NULL DEFAULT 'active',
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (guard_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (firearm_id) REFERENCES firearms(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create firearm_allocations table: {}", e))
    })?;

    // Apply legacy firearm fields only after the base tables exist. Fresh databases
    // must be able to complete startup before compatibility alters run.
    for alter_sql in &[
        "ALTER TABLE firearms ADD COLUMN IF NOT EXISTS kind VARCHAR(100)",
        "ALTER TABLE firearms ADD COLUMN IF NOT EXISTS make VARCHAR(100)",
        "ALTER TABLE firearms ADD COLUMN IF NOT EXISTS validity_date TIMESTAMP WITH TIME ZONE",
        "ALTER TABLE firearms ADD COLUMN IF NOT EXISTS ammo_issued INTEGER",
        "ALTER TABLE firearms ADD COLUMN IF NOT EXISTS lic_reg_name VARCHAR(100)",
        "ALTER TABLE firearms ADD COLUMN IF NOT EXISTS vault_status VARCHAR(50)",
        "ALTER TABLE firearms ADD COLUMN IF NOT EXISTS return_remarks VARCHAR(255)",
        "ALTER TABLE firearms ADD COLUMN IF NOT EXISTS mdr_batch_id VARCHAR(36)",
        "ALTER TABLE firearm_allocations ADD COLUMN IF NOT EXISTS mdr_batch_id VARCHAR(36)",
        "ALTER TABLE firearm_allocations ADD COLUMN IF NOT EXISTS mdr_row_ref VARCHAR(50)",
        "ALTER TABLE firearm_allocations ADD COLUMN IF NOT EXISTS expected_return_date TIMESTAMP WITH TIME ZONE",
        "ALTER TABLE firearm_allocations ADD COLUMN IF NOT EXISTS notes TEXT",
        "ALTER TABLE firearm_allocations ADD COLUMN IF NOT EXISTS issued_by VARCHAR(36)",
        "ALTER TABLE firearm_allocations ADD COLUMN IF NOT EXISTS shift_id VARCHAR(36)",
        "ALTER TABLE firearm_allocations ADD COLUMN IF NOT EXISTS source VARCHAR(32) NOT NULL DEFAULT 'runtime'",
        "ALTER TABLE firearm_allocations ADD COLUMN IF NOT EXISTS capstone_batch_id VARCHAR(80)",
        "ALTER TABLE firearm_allocations ADD COLUMN IF NOT EXISTS issued_by_role VARCHAR(32)",
        "ALTER TABLE firearm_allocations ADD COLUMN IF NOT EXISTS received_by_role VARCHAR(32)",
    ] {
        sqlx::query(alter_sql)
            .execute(pool)
            .await
            .map_err(|e| AppError::DatabaseError(format!("Failed firearm schema alter: {}", e)))?;
    }

    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_firearm_allocations_one_active_firearm ON firearm_allocations (firearm_id) WHERE LOWER(BTRIM(status)) = 'active'",
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to enforce active firearm custody uniqueness: {}", e)))?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_firearm_allocations_shift_id ON firearm_allocations(shift_id) WHERE shift_id IS NOT NULL",
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to index firearm allocation shifts: {}", e)))?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_firearm_allocations_capstone_batch ON firearm_allocations(capstone_batch_id, allocation_date DESC) WHERE capstone_batch_id IS NOT NULL",
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to index firearm allocation provenance: {}", e)))?;

    // Create shifts table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS shifts (
            id VARCHAR(36) PRIMARY KEY,
            guard_id VARCHAR(36) NOT NULL,
            start_time TIMESTAMP WITH TIME ZONE NOT NULL,
            end_time TIMESTAMP WITH TIME ZONE NOT NULL,
            client_site VARCHAR(255) NOT NULL,
            status VARCHAR(50) NOT NULL DEFAULT 'scheduled',
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (guard_id) REFERENCES users(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create shifts table: {}", e)))?;

    // Create attendance table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS attendance (
            id VARCHAR(36) PRIMARY KEY,
            guard_id VARCHAR(36) NOT NULL,
            shift_id VARCHAR(36) NOT NULL,
            check_in_time TIMESTAMP WITH TIME ZONE NOT NULL,
            check_out_time TIMESTAMP WITH TIME ZONE,
            status VARCHAR(50) NOT NULL DEFAULT 'checked_in',
            check_in_source VARCHAR(20) NOT NULL DEFAULT 'manual',
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (guard_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (shift_id) REFERENCES shifts(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create attendance table: {}", e)))?;

    sqlx::query(
        "ALTER TABLE attendance ADD COLUMN IF NOT EXISTS check_in_source VARCHAR(20) NOT NULL DEFAULT 'manual'",
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to add attendance check-in source: {}", e)))?;

    for analytics_index in &[
        "CREATE INDEX IF NOT EXISTS idx_shifts_analytics_window ON shifts(start_time, end_time, status, guard_id)",
        "CREATE INDEX IF NOT EXISTS idx_attendance_shift_guard_times ON attendance(shift_id, guard_id, check_in_time, check_out_time)",
    ] {
        sqlx::query(analytics_index)
            .execute(pool)
            .await
            .map_err(|e| {
                AppError::DatabaseError(format!("Failed to create attendance analytics index: {}", e))
            })?;
    }

    // Create armored_cars table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS armored_cars (
            id VARCHAR(36) PRIMARY KEY,
            license_plate VARCHAR(50) NOT NULL UNIQUE,
            plate_number VARCHAR(50),
            vin VARCHAR(100) NOT NULL UNIQUE,
            model VARCHAR(255) NOT NULL,
            manufacturer VARCHAR(255) NOT NULL,
            capacity_kg INTEGER NOT NULL,
            passenger_capacity INTEGER DEFAULT 4,
            status VARCHAR(50) NOT NULL DEFAULT 'available',
            registration_expiry TIMESTAMP WITH TIME ZONE,
            insurance_expiry TIMESTAMP WITH TIME ZONE,
            last_maintenance_date TIMESTAMP WITH TIME ZONE,
            mileage INTEGER DEFAULT 0,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create armored_cars table: {}", e)))?;

    // Create car_allocations table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS car_allocations (
            id VARCHAR(36) PRIMARY KEY,
            car_id VARCHAR(36) NOT NULL,
            client_id VARCHAR(255) NOT NULL,
            allocation_date TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            return_date TIMESTAMP WITH TIME ZONE,
            expected_return_date TIMESTAMP WITH TIME ZONE,
            status VARCHAR(50) NOT NULL DEFAULT 'active',
            notes VARCHAR(1000),
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (car_id) REFERENCES armored_cars(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create car_allocations table: {}", e))
    })?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS armored_car_status_transitions (
            id VARCHAR(36) PRIMARY KEY,
            car_id VARCHAR(36) NOT NULL,
            previous_status VARCHAR(50) NOT NULL,
            new_status VARCHAR(50) NOT NULL,
            reason TEXT,
            mdr_batch_id VARCHAR(36),
            mdr_row_ref VARCHAR(50),
            recorded_by VARCHAR(36),
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (car_id) REFERENCES armored_cars(id) ON DELETE CASCADE,
            FOREIGN KEY (recorded_by) REFERENCES users(id) ON DELETE SET NULL
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to create armored_car_status_transitions table: {}",
            e
        ))
    })?;

    for index_sql in &[
        "CREATE INDEX IF NOT EXISTS idx_armored_car_status_transitions_car_created ON armored_car_status_transitions(car_id, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_armored_car_status_transitions_batch_created ON armored_car_status_transitions(mdr_batch_id, created_at DESC)",
    ] {
        sqlx::query(index_sql)
            .execute(pool)
            .await
            .map_err(|e| {
                AppError::DatabaseError(format!(
                    "Failed to create armored_car_status_transitions index: {}",
                    e
                ))
            })?;
    }

    // Create car_maintenance table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS car_maintenance (
            id VARCHAR(36) PRIMARY KEY,
            car_id VARCHAR(36) NOT NULL,
            maintenance_type VARCHAR(100) NOT NULL,
            description VARCHAR(1000) NOT NULL,
            cost DECIMAL(10, 2),
            scheduled_date TIMESTAMP WITH TIME ZONE,
            completion_date TIMESTAMP WITH TIME ZONE,
            status VARCHAR(50) NOT NULL DEFAULT 'scheduled',
            notes VARCHAR(1000),
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (car_id) REFERENCES armored_cars(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create car_maintenance table: {}", e))
    })?;

    // Create driver_assignments table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS driver_assignments (
            id VARCHAR(36) PRIMARY KEY,
            car_id VARCHAR(36) NOT NULL,
            guard_id VARCHAR(36) NOT NULL,
            assignment_date TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            end_date TIMESTAMP WITH TIME ZONE,
            status VARCHAR(50) NOT NULL DEFAULT 'active',
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (car_id) REFERENCES armored_cars(id) ON DELETE CASCADE,
            FOREIGN KEY (guard_id) REFERENCES users(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create driver_assignments table: {}", e))
    })?;

    // Create trips table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS trips (
            id VARCHAR(36) PRIMARY KEY,
            car_id VARCHAR(36) NOT NULL,
            driver_id VARCHAR(36) NOT NULL,
            allocation_id VARCHAR(36),
            start_location VARCHAR(500),
            end_location VARCHAR(500),
            destination VARCHAR(500),
            start_time TIMESTAMP WITH TIME ZONE NOT NULL,
            end_time TIMESTAMP WITH TIME ZONE,
            distance_km DECIMAL(10, 2),
            status VARCHAR(50) NOT NULL DEFAULT 'in_transit',
            mission_details VARCHAR(1000),
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (car_id) REFERENCES armored_cars(id) ON DELETE CASCADE,
            FOREIGN KEY (driver_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (allocation_id) REFERENCES car_allocations(id) ON DELETE SET NULL
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create trips table: {}", e)))?;

    // Create guard_firearm_permits table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS guard_firearm_permits (
            id VARCHAR(36) PRIMARY KEY,
            guard_id VARCHAR(36) NOT NULL,
            firearm_id VARCHAR(36),
            permit_type VARCHAR(100) NOT NULL,
            issued_date TIMESTAMP WITH TIME ZONE NOT NULL,
            expiry_date TIMESTAMP WITH TIME ZONE NOT NULL,
            status VARCHAR(50) NOT NULL DEFAULT 'active',
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (guard_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (firearm_id) REFERENCES firearms(id) ON DELETE SET NULL
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to create guard_firearm_permits table: {}",
            e
        ))
    })?;

    ensure_support_ticket_schema(pool).await?;

    // ── Schema migrations for existing databases ──────────────────────────────
    // Add columns that may be missing from DBs created before these schema updates.
    for migration in &[
        "ALTER TABLE trips ADD COLUMN IF NOT EXISTS destination VARCHAR(500)",
        "ALTER TABLE trips ALTER COLUMN start_location DROP NOT NULL",
        "ALTER TABLE shifts ADD COLUMN IF NOT EXISTS trip_id VARCHAR(36) REFERENCES trips(id) ON DELETE SET NULL",
        "CREATE INDEX IF NOT EXISTS idx_shifts_trip_id ON shifts(trip_id) WHERE trip_id IS NOT NULL",
        "ALTER TABLE armored_cars ADD COLUMN IF NOT EXISTS passenger_capacity INTEGER DEFAULT 4",
        "ALTER TABLE armored_cars ADD COLUMN IF NOT EXISTS plate_number VARCHAR(50)",
    ] {
        sqlx::query(migration).execute(pool).await.map_err(|e| {
            AppError::DatabaseError(format!("Migration failed '{}': {}", migration, e))
        })?;
    }

    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_armored_cars_plate_number_unique ON armored_cars (LOWER(BTRIM(plate_number))) WHERE plate_number IS NOT NULL AND BTRIM(plate_number) <> ''",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create armored car plate index: {}", e))
    })?;

    // Create notifications table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS notifications (
            id VARCHAR(36) PRIMARY KEY,
            user_id VARCHAR(36) NOT NULL,
            title VARCHAR(255) NOT NULL,
            message TEXT NOT NULL,
            type VARCHAR(50) NOT NULL DEFAULT 'info',
            related_shift_id VARCHAR(36),
            read BOOLEAN NOT NULL DEFAULT false,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create notifications table: {}", e)))?;

    sqlx::query(
        "ALTER TABLE notifications ADD COLUMN IF NOT EXISTS related_request_id VARCHAR(36)",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to add notifications.related_request_id: {}",
            e
        ))
    })?;

    // A compliance condition stays actionable until it is read. Retain the newest
    // unread alert per recipient and condition so older daily reminders do not flood
    // the Inbox while keeping read notification history intact.
    sqlx::query(
        r#"
        DELETE FROM notifications duplicate
        USING (
            SELECT id,
                   ROW_NUMBER() OVER (
                       PARTITION BY user_id, type, title
                       ORDER BY created_at DESC, id DESC
                   ) AS duplicate_rank
            FROM notifications
            WHERE read = false
              AND type IN ('guard_compliance', 'firearm_compliance')
        ) ranked
        WHERE duplicate.id = ranked.id
          AND ranked.duplicate_rank > 1
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to consolidate unread compliance notifications: {}",
            e
        ))
    })?;

    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_notifications_unread_compliance_dedupe ON notifications(user_id, type, title) WHERE read = false AND type IN ('guard_compliance', 'firearm_compliance')",
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create unread compliance notification index: {}", e)))?;

    // External notification delivery is asynchronous so approval and operational
    // workflows remain available when an email or push provider is unavailable.
    for migration in [
        "ALTER TABLE notifications ADD COLUMN IF NOT EXISTS email_sent_at TIMESTAMPTZ",
        "ALTER TABLE notifications ADD COLUMN IF NOT EXISTS push_sent_at TIMESTAMPTZ",
        "ALTER TABLE notifications ADD COLUMN IF NOT EXISTS delivery_attempts INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE notifications ADD COLUMN IF NOT EXISTS delivery_last_attempt_at TIMESTAMPTZ",
        "ALTER TABLE notifications ADD COLUMN IF NOT EXISTS delivery_last_error TEXT",
    ] {
        sqlx::query(migration).execute(pool).await.map_err(|e| {
            AppError::DatabaseError(format!("Notification delivery migration failed '{}': {}", migration, e))
        })?;
    }

    // Do not backfill external delivery for historical in-app notifications when
    // this worker is introduced or a new environment is provisioned.
    sqlx::query(
        "UPDATE notifications
         SET email_sent_at = CURRENT_TIMESTAMP,
             push_sent_at = CURRENT_TIMESTAMP,
             delivery_last_attempt_at = CURRENT_TIMESTAMP
         WHERE delivery_attempts = 0
           AND email_sent_at IS NULL
           AND push_sent_at IS NULL",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to initialize historical notification delivery state: {}",
            e
        ))
    })?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS operational_requests (
            id VARCHAR(36) PRIMARY KEY,
            request_type VARCHAR(40) NOT NULL,
            status VARCHAR(30) NOT NULL DEFAULT 'pending',
            requester_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            resource_type VARCHAR(40),
            resource_id VARCHAR(36),
            subject VARCHAR(255) NOT NULL,
            reason TEXT NOT NULL,
            details TEXT,
            priority VARCHAR(20) NOT NULL DEFAULT 'normal',
            client_site_id VARCHAR(36) REFERENCES client_sites(id) ON DELETE SET NULL,
            shift_id VARCHAR(36) REFERENCES shifts(id) ON DELETE SET NULL,
            operational_event_key VARCHAR(255),
            reviewer_id VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
            reviewed_at TIMESTAMP WITH TIME ZONE,
            decision_reason TEXT,
            fulfilled_by VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
            fulfilled_at TIMESTAMP WITH TIME ZONE,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            CONSTRAINT operational_requests_type_check
                CHECK (request_type IN ('service', 'deposit', 'return', 'firearm_registration')),
            CONSTRAINT operational_requests_status_check
                CHECK (status IN ('pending', 'needs_correction', 'approved', 'rejected', 'in_progress', 'completed', 'cancelled')),
            CONSTRAINT operational_requests_priority_check
                CHECK (priority IN ('normal', 'high', 'urgent'))
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create operational_requests table: {}", e))
    })?;

    for migration in [
        "ALTER TABLE operational_requests ADD COLUMN IF NOT EXISTS archived_by VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL",
        "ALTER TABLE operational_requests ADD COLUMN IF NOT EXISTS archived_at TIMESTAMP WITH TIME ZONE",
    ] {
        sqlx::query(migration).execute(pool).await.map_err(|e| {
            AppError::DatabaseError(format!(
                "Operational request archive migration failed '{}': {}",
                migration, e
            ))
        })?;
    }

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS operational_request_events (
            id VARCHAR(36) PRIMARY KEY,
            request_id VARCHAR(36) NOT NULL REFERENCES operational_requests(id) ON DELETE CASCADE,
            actor_user_id VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
            from_status VARCHAR(30),
            to_status VARCHAR(30) NOT NULL,
            comment TEXT,
            metadata JSONB,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to create operational_request_events table: {}",
            e
        ))
    })?;

    for request_index in &[
        "CREATE INDEX IF NOT EXISTS idx_operational_requests_status_created ON operational_requests(status, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_operational_requests_requester_created ON operational_requests(requester_id, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_operational_requests_type_status ON operational_requests(request_type, status)",
        "CREATE INDEX IF NOT EXISTS idx_operational_requests_resource_status ON operational_requests(resource_id, status)",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_operational_requests_active_resource ON operational_requests(requester_id, request_type, resource_type, resource_id) WHERE resource_id IS NOT NULL AND status IN ('pending', 'needs_correction', 'approved', 'in_progress')",
        "CREATE INDEX IF NOT EXISTS idx_operational_request_events_request ON operational_request_events(request_id, created_at ASC)",
        "CREATE INDEX IF NOT EXISTS idx_operational_request_events_actor ON operational_request_events(actor_user_id, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_notifications_related_request ON notifications(related_request_id) WHERE related_request_id IS NOT NULL",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_notifications_request_event_dedupe ON notifications(user_id, type, related_request_id) WHERE related_request_id IS NOT NULL",
    ] {
        sqlx::query(request_index)
            .execute(pool)
            .await
            .map_err(|e| {
                AppError::DatabaseError(format!(
                    "Failed to create operational request index: {}",
                    e
                ))
            })?;
    }

    // Create guard_availability table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS guard_availability (
            id VARCHAR(36) PRIMARY KEY,
            guard_id VARCHAR(36) NOT NULL UNIQUE,
            available BOOLEAN NOT NULL DEFAULT true,
            available_from TIMESTAMP WITH TIME ZONE,
            available_to TIMESTAMP WITH TIME ZONE,
            notes TEXT,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (guard_id) REFERENCES users(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create guard_availability table: {}", e))
    })?;

    // Store a guard's pre-shift equipment confirmation per assigned shift.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS guard_shift_readiness (
            id VARCHAR(36) PRIMARY KEY,
            shift_id VARCHAR(36) NOT NULL REFERENCES shifts(id) ON DELETE CASCADE,
            guard_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            checked_items JSONB NOT NULL DEFAULT '[]'::jsonb,
            notes TEXT,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            CONSTRAINT guard_shift_readiness_shift_guard_unique UNIQUE (shift_id, guard_id)
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to create guard_shift_readiness table: {}",
            e
        ))
    })?;

    for readiness_index in [
        "CREATE INDEX IF NOT EXISTS idx_guard_shift_readiness_guard ON guard_shift_readiness(guard_id, updated_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_guard_shift_readiness_shift ON guard_shift_readiness(shift_id)",
    ] {
        sqlx::query(readiness_index).execute(pool).await.map_err(|e| {
            AppError::DatabaseError(format!("Failed to create readiness index: {}", e))
        })?;
    }

    // Older databases may have the base shifts table without replacement workflow fields.
    for migration in &[
        "ALTER TABLE shifts ADD COLUMN IF NOT EXISTS grace_period_minutes INTEGER NOT NULL DEFAULT 15",
        "ALTER TABLE shifts ADD COLUMN IF NOT EXISTS replacement_status VARCHAR(20) NOT NULL DEFAULT 'not_needed'",
    ] {
        sqlx::query(migration).execute(pool).await.map_err(|e| {
            AppError::DatabaseError(format!("Shift replacement migration failed '{}': {}", migration, e))
        })?;
    }

    // Create guard_shift_swaps table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS guard_shift_swaps (
            id VARCHAR(36) PRIMARY KEY,
            requester_id VARCHAR(36) NOT NULL,
            target_id VARCHAR(36) NOT NULL,
            shift_id VARCHAR(36) NOT NULL,
            reason TEXT,
            status VARCHAR(20) NOT NULL DEFAULT 'pending',
            responded_at TIMESTAMP WITH TIME ZONE,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (requester_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (target_id) REFERENCES users(id) ON DELETE CASCADE,
            CONSTRAINT guard_shift_swaps_status_check CHECK (status IN ('pending', 'accepted', 'declined'))
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create guard_shift_swaps table: {}", e))
    })?;

    for swap_index in &[
        "CREATE INDEX IF NOT EXISTS idx_shift_swaps_requester ON guard_shift_swaps(requester_id)",
        "CREATE INDEX IF NOT EXISTS idx_shift_swaps_target ON guard_shift_swaps(target_id)",
        "CREATE INDEX IF NOT EXISTS idx_shift_swaps_status ON guard_shift_swaps(status)",
    ] {
        sqlx::query(swap_index).execute(pool).await.map_err(|e| {
            AppError::DatabaseError(format!("Failed to create shift swap index: {}", e))
        })?;
    }

    // Create guard_merit_scores table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS guard_merit_scores (
            id VARCHAR(36) PRIMARY KEY,
            guard_id VARCHAR(36) NOT NULL UNIQUE,
            attendance_score DOUBLE PRECISION NOT NULL DEFAULT 0,
            punctuality_score DOUBLE PRECISION NOT NULL DEFAULT 0,
            client_rating DOUBLE PRECISION NOT NULL DEFAULT 0,
            overall_score DOUBLE PRECISION NOT NULL DEFAULT 0,
            rank VARCHAR(50),
            total_shifts_completed INTEGER DEFAULT 0,
            on_time_count INTEGER DEFAULT 0,
            late_count INTEGER DEFAULT 0,
            no_show_count INTEGER DEFAULT 0,
            average_client_rating DOUBLE PRECISION,
            evaluation_count INTEGER DEFAULT 0,
            last_calculated_at TIMESTAMP WITH TIME ZONE,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (guard_id) REFERENCES users(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create guard_merit_scores table: {}", e))
    })?;

    // Create client_evaluations table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS client_evaluations (
            id VARCHAR(36) PRIMARY KEY,
            guard_id VARCHAR(36) NOT NULL,
            shift_id VARCHAR(36),
            mission_id VARCHAR(36),
            evaluator_name VARCHAR(255) NOT NULL,
            evaluator_role VARCHAR(100),
            rating DOUBLE PRECISION NOT NULL,
            comment TEXT,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (guard_id) REFERENCES users(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create client_evaluations table: {}", e))
    })?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_client_evaluations_created_guard ON client_evaluations(created_at DESC, guard_id)",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create evaluation analytics index: {}", e))
    })?;

    // Create punctuality_records table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS punctuality_records (
            id VARCHAR(36) PRIMARY KEY,
            guard_id VARCHAR(36) NOT NULL,
            shift_id VARCHAR(36) NOT NULL,
            scheduled_start_time TIMESTAMP WITH TIME ZONE NOT NULL,
            actual_check_in_time TIMESTAMP WITH TIME ZONE,
            minutes_late INTEGER,
            is_on_time BOOLEAN NOT NULL DEFAULT true,
            status VARCHAR(50) NOT NULL DEFAULT 'present',
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (guard_id) REFERENCES users(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create punctuality_records table: {}", e))
    })?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_punctuality_guard_scheduled_status ON punctuality_records(guard_id, scheduled_start_time, status)",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create punctuality analytics index: {}", e))
    })?;

    // Create training_records table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS training_records (
            id VARCHAR(36) PRIMARY KEY,
            guard_id VARCHAR(36) NOT NULL,
            training_type VARCHAR(100) NOT NULL,
            completed_date TIMESTAMP WITH TIME ZONE NOT NULL,
            expiry_date TIMESTAMP WITH TIME ZONE,
            certificate_number VARCHAR(100),
            status VARCHAR(50) NOT NULL DEFAULT 'valid',
            notes TEXT,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (guard_id) REFERENCES users(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create training_records table: {}", e))
    })?;

    sqlx::query(r#"DROP VIEW IF EXISTS firearm_eligible_guards;"#)
        .execute(pool)
        .await
        .map_err(|e| {
            AppError::DatabaseError(format!("Failed to create firearm eligibility view: {}", e))
        })?;

    // Create firearm_maintenance table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS firearm_maintenance (
            id VARCHAR(36) PRIMARY KEY,
            firearm_id VARCHAR(36) NOT NULL,
            maintenance_type VARCHAR(100) NOT NULL,
            description TEXT NOT NULL,
            scheduled_date TIMESTAMP WITH TIME ZONE NOT NULL,
            completion_date TIMESTAMP WITH TIME ZONE,
            performed_by VARCHAR(255),
            cost VARCHAR(50),
            status VARCHAR(50) NOT NULL DEFAULT 'pending',
            notes TEXT,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (firearm_id) REFERENCES firearms(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create firearm_maintenance table: {}", e))
    })?;

    // Create operational analytics tables (deterministic/explainable outputs).
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS guard_absence_predictions (
            id VARCHAR(36) PRIMARY KEY,
            guard_id VARCHAR(36) NOT NULL,
            prediction_window_hours INTEGER NOT NULL DEFAULT 24,
            risk_score DOUBLE PRECISION NOT NULL CHECK (risk_score >= 0 AND risk_score <= 1),
            risk_level VARCHAR(20) NOT NULL CHECK (risk_level IN ('low', 'medium', 'high', 'critical')),
            confidence_score DOUBLE PRECISION NOT NULL DEFAULT 0.75 CHECK (confidence_score >= 0 AND confidence_score <= 1),
            explanation JSONB NOT NULL DEFAULT '{}'::jsonb,
            contributing_factors JSONB NOT NULL DEFAULT '[]'::jsonb,
            source_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
            generated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            valid_until TIMESTAMP WITH TIME ZONE,
            feature_version VARCHAR(64) NOT NULL DEFAULT 'absence-heuristic-v1',
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (guard_id) REFERENCES users(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create guard_absence_predictions table: {}", e)))?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_guard_absence_predictions_guard_generated ON guard_absence_predictions (guard_id, generated_at DESC)"
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create guard_absence_predictions index: {}", e)))?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_guard_absence_predictions_level_valid ON guard_absence_predictions (risk_level, valid_until DESC)"
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create guard_absence_predictions level index: {}", e)))?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS smart_guard_replacements (
            id VARCHAR(36) PRIMARY KEY,
            shift_id VARCHAR(36) NOT NULL,
            absent_guard_id VARCHAR(36),
            recommended_guard_id VARCHAR(36),
            recommendation_rank INTEGER NOT NULL DEFAULT 1,
            compatibility_score DOUBLE PRECISION NOT NULL CHECK (compatibility_score >= 0 AND compatibility_score <= 1),
            confidence_score DOUBLE PRECISION NOT NULL DEFAULT 0.75 CHECK (confidence_score >= 0 AND confidence_score <= 1),
            rationale TEXT NOT NULL,
            scoring_breakdown JSONB NOT NULL DEFAULT '{}'::jsonb,
            candidate_pool JSONB NOT NULL DEFAULT '[]'::jsonb,
            recommendation_status VARCHAR(20) NOT NULL DEFAULT 'proposed'
                CHECK (recommendation_status IN ('proposed', 'accepted', 'rejected', 'expired')),
            generated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP WITH TIME ZONE,
            feature_version VARCHAR(64) NOT NULL DEFAULT 'replacement-heuristic-v1',
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (shift_id) REFERENCES shifts(id) ON DELETE CASCADE,
            FOREIGN KEY (absent_guard_id) REFERENCES users(id) ON DELETE SET NULL,
            FOREIGN KEY (recommended_guard_id) REFERENCES users(id) ON DELETE SET NULL
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create smart_guard_replacements table: {}", e)))?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_smart_guard_replacements_shift_rank ON smart_guard_replacements (shift_id, recommendation_rank, generated_at DESC)"
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create smart_guard_replacements index: {}", e)))?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_smart_guard_replacements_status ON smart_guard_replacements (recommendation_status, generated_at DESC)"
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create smart_guard_replacements status index: {}", e)))?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS incident_severity_classifications (
            id VARCHAR(36) PRIMARY KEY,
            incident_id VARCHAR(36) NOT NULL,
            predicted_severity VARCHAR(20) NOT NULL CHECK (predicted_severity IN ('low', 'medium', 'high', 'critical')),
            confidence_score DOUBLE PRECISION NOT NULL CHECK (confidence_score >= 0 AND confidence_score <= 1),
            requires_human_review BOOLEAN NOT NULL DEFAULT false,
            rationale TEXT NOT NULL,
            feature_scores JSONB NOT NULL DEFAULT '{}'::jsonb,
            supporting_signals JSONB NOT NULL DEFAULT '{}'::jsonb,
            classified_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            classifier_version VARCHAR(64) NOT NULL DEFAULT 'severity-heuristic-v1',
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create incident_severity_classifications table: {}", e)))?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_incident_severity_classifications_incident ON incident_severity_classifications (incident_id, classified_at DESC)"
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create incident_severity_classifications index: {}", e)))?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_incident_severity_classifications_severity ON incident_severity_classifications (predicted_severity, classified_at DESC)"
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create incident_severity_classifications severity index: {}", e)))?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS predictive_vehicle_maintenance (
            id VARCHAR(36) PRIMARY KEY,
            car_id VARCHAR(36) NOT NULL,
            risk_score DOUBLE PRECISION NOT NULL CHECK (risk_score >= 0 AND risk_score <= 1),
            risk_level VARCHAR(20) NOT NULL CHECK (risk_level IN ('low', 'medium', 'high', 'critical')),
            days_to_service INTEGER,
            predicted_failure_window_days INTEGER,
            recommended_action TEXT NOT NULL,
            rationale TEXT NOT NULL,
            signal_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
            maintenance_type_suggestion VARCHAR(100),
            generated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            valid_until TIMESTAMP WITH TIME ZONE,
            feature_version VARCHAR(64) NOT NULL DEFAULT 'vehicle-maintenance-heuristic-v1',
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (car_id) REFERENCES armored_cars(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create predictive_vehicle_maintenance table: {}", e)))?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_predictive_vehicle_maintenance_car_generated ON predictive_vehicle_maintenance (car_id, generated_at DESC)"
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create predictive_vehicle_maintenance index: {}", e)))?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_predictive_vehicle_maintenance_level ON predictive_vehicle_maintenance (risk_level, valid_until DESC)"
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create predictive_vehicle_maintenance level index: {}", e)))?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS ai_incident_summaries (
            id VARCHAR(36) PRIMARY KEY,
            incident_id VARCHAR(36) NOT NULL,
            summary_kind VARCHAR(32) NOT NULL DEFAULT 'operational'
                CHECK (summary_kind IN ('operational', 'executive', 'handover')),
            summary_text TEXT NOT NULL,
            concise_headline VARCHAR(255),
            key_points JSONB NOT NULL DEFAULT '[]'::jsonb,
            action_items JSONB NOT NULL DEFAULT '[]'::jsonb,
            entities JSONB NOT NULL DEFAULT '{}'::jsonb,
            confidence_score DOUBLE PRECISION NOT NULL DEFAULT 0.75 CHECK (confidence_score >= 0 AND confidence_score <= 1),
            explainability JSONB NOT NULL DEFAULT '{}'::jsonb,
            source_event_count INTEGER NOT NULL DEFAULT 0,
            generated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            summarizer_version VARCHAR(64) NOT NULL DEFAULT 'incident-summary-v1',
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create ai_incident_summaries table: {}", e)))?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_ai_incident_summaries_incident ON ai_incident_summaries (incident_id, generated_at DESC)"
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create ai_incident_summaries index: {}", e)))?;

    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_incident_summaries_incident_kind_generated ON ai_incident_summaries (incident_id, summary_kind, generated_at)"
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create ai_incident_summaries unique index: {}", e)))?;

    // Create password_reset_tokens table for forgot password feature
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS password_reset_tokens (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id VARCHAR(36) NOT NULL,
            token VARCHAR(128) NOT NULL UNIQUE,
            expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
            is_used BOOLEAN DEFAULT FALSE,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to create password_reset_tokens table: {}",
            e
        ))
    })?;

    // Expand token column to support hashed reset codes in upgraded databases.
    sqlx::query("ALTER TABLE password_reset_tokens ALTER COLUMN token TYPE VARCHAR(128)")
        .execute(pool)
        .await
        .map_err(|e| {
            AppError::DatabaseError(format!(
                "Failed to widen password_reset_tokens.token column: {}",
                e
            ))
        })?;

    // Create distributed login-attempt lockout table.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS auth_login_attempts (
            scope_key VARCHAR(255) PRIMARY KEY,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            first_failed_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_failed_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            locked_until TIMESTAMP WITH TIME ZONE,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create auth_login_attempts table: {}", e))
    })?;

    // Persist refresh token sessions for revocation and rotation tracking.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS refresh_token_sessions (
            jti VARCHAR(64) PRIMARY KEY,
            user_id VARCHAR(36) NOT NULL,
            token_hash VARCHAR(128) NOT NULL,
            issued_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
            revoked_at TIMESTAMP WITH TIME ZONE,
            replaced_by_jti VARCHAR(64),
            last_used_at TIMESTAMP WITH TIME ZONE,
            source_ip VARCHAR(64),
            user_agent TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to create refresh_token_sessions table: {}",
            e
        ))
    })?;

    sqlx::query(
        "ALTER TABLE refresh_token_sessions ADD COLUMN IF NOT EXISTS session_family VARCHAR(64)",
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to add session family: {e}")))?;

    sqlx::query(
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS credential_epoch BIGINT NOT NULL DEFAULT 0",
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to add credential epoch: {e}")))?;

    sqlx::query(
        r#"CREATE OR REPLACE FUNCTION sentinel_bump_credential_epoch() RETURNS trigger
           LANGUAGE plpgsql AS $$
           BEGIN
               IF NEW.password IS DISTINCT FROM OLD.password THEN
                   NEW.credential_epoch := OLD.credential_epoch + 1;
               END IF;
               RETURN NEW;
           END;
           $$"#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to define credential epoch trigger: {e}"))
    })?;

    sqlx::query(
        r#"CREATE OR REPLACE TRIGGER sentinel_user_password_changed
           BEFORE UPDATE OF password ON users
           FOR EACH ROW EXECUTE FUNCTION sentinel_bump_credential_epoch()"#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to install credential epoch trigger: {e}"))
    })?;

    // Create audit logs table for centralized write-traceability.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS audit_logs (
            id VARCHAR(36) PRIMARY KEY,
            actor_user_id VARCHAR(36),
            action_key VARCHAR(255) NOT NULL,
            entity_type VARCHAR(100) NOT NULL,
            entity_id VARCHAR(255),
            result VARCHAR(50) NOT NULL,
            reason TEXT,
            source_ip VARCHAR(64),
            user_agent TEXT,
            metadata JSONB,
            source VARCHAR(32) NOT NULL DEFAULT 'runtime',
            actor_attribution_mode VARCHAR(32) NOT NULL DEFAULT 'real',
            capstone_batch_id VARCHAR(80),
            seeded_at TIMESTAMP WITH TIME ZONE,
            scenario_occurred_at TIMESTAMP WITH TIME ZONE,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (actor_user_id) REFERENCES users(id) ON DELETE SET NULL
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create audit_logs table: {}", e)))?;

    sqlx::query("ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS source_ip VARCHAR(64)")
        .execute(pool)
        .await
        .map_err(|e| {
            AppError::DatabaseError(format!("Failed to add audit source_ip column: {}", e))
        })?;

    sqlx::query("ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS user_agent TEXT")
        .execute(pool)
        .await
        .map_err(|e| {
            AppError::DatabaseError(format!("Failed to add audit user_agent column: {}", e))
        })?;

    for statement in [
        "ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS source VARCHAR(32) NOT NULL DEFAULT 'runtime'",
        "ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS actor_attribution_mode VARCHAR(32) NOT NULL DEFAULT 'real'",
        "ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS capstone_batch_id VARCHAR(80)",
        "ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS seeded_at TIMESTAMP WITH TIME ZONE",
        "ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS scenario_occurred_at TIMESTAMP WITH TIME ZONE",
    ] {
        sqlx::query(statement)
            .execute(pool)
            .await
            .map_err(|e| AppError::DatabaseError(format!("Failed to extend audit provenance fields: {}", e)))?;
    }

    for index in &[
        "CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_created ON audit_logs(actor_user_id, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_audit_logs_entity ON audit_logs(entity_type, entity_id, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_audit_logs_source_ip_created ON audit_logs(source_ip, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_audit_logs_result_created ON audit_logs(result, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_audit_logs_capstone_batch ON audit_logs(capstone_batch_id, created_at DESC) WHERE capstone_batch_id IS NOT NULL",
    ] {
        sqlx::query(index)
            .execute(pool)
            .await
            .map_err(|e| AppError::DatabaseError(format!("Failed to create audit index: {}", e)))?;
    }

    sqlx::query(
        r#"CREATE TABLE IF NOT EXISTS tracking_revocation_audit_outbox (
            id VARCHAR(36) PRIMARY KEY,
            actor_user_id VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
            subject_user_id VARCHAR(36) NOT NULL,
            occurred_at TIMESTAMPTZ NOT NULL,
            source_ip VARCHAR(64),
            user_agent TEXT,
            metadata JSONB NOT NULL
        )"#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to initialize tracking revocation audit queue: {e}"
        ))
    })?;
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_tracking_revocation_audit_pending
         ON tracking_revocation_audit_outbox (occurred_at, id)",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to index tracking revocation audit queue: {e}"
        ))
    })?;

    // Provenance ledger for the explicitly authorized capstone dataset. It tracks
    // generated IDs without adding presentation metadata to operational tables.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS capstone_seed_batches (
            batch_id VARCHAR(80) PRIMARY KEY,
            data_origin VARCHAR(80) NOT NULL,
            reference_at TIMESTAMPTZ NOT NULL,
            status VARCHAR(20) NOT NULL,
            seeded_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            completed_at TIMESTAMPTZ,
            metadata JSONB NOT NULL DEFAULT '{}'::jsonb
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!(
            "Failed to create capstone seed batch ledger: {}",
            e
        ))
    })?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS capstone_seed_records (
            batch_id VARCHAR(80) NOT NULL REFERENCES capstone_seed_batches(batch_id) ON DELETE CASCADE,
            table_name VARCHAR(100) NOT NULL,
            record_id VARCHAR(100) NOT NULL,
            PRIMARY KEY (batch_id, table_name, record_id)
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create capstone seed record ledger: {}", e)))?;

    // This view classifies provenance without modifying or verifying source records.
    sqlx::query(
        r#"CREATE OR REPLACE VIEW firearm_allocation_register_provenance AS
           SELECT a.id,
                  CASE
                    WHEN a.source IN ('capstone_custody', 'capstone_seed')
                         OR NULLIF(BTRIM(a.capstone_batch_id), '') IS NOT NULL
                         OR EXISTS (
                           SELECT 1 FROM capstone_seed_records r
                           WHERE r.table_name = 'firearm_allocations' AND r.record_id = a.id
                         ) THEN 'presentation'
                    WHEN NULLIF(BTRIM(a.mdr_batch_id), '') IS NOT NULL
                         OR NULLIF(BTRIM(a.mdr_row_ref), '') IS NOT NULL
                         OR LOWER(BTRIM(a.status)) = 'imported' THEN 'imported'
                    WHEN a.source = 'application_recorded' THEN 'application'
                    ELSE 'unknown'
                  END AS record_origin,
                  CASE LOWER(BTRIM(a.status))
                    WHEN 'active' THEN 'active'
                    WHEN 'returned' THEN 'returned'
                    ELSE 'unverified'
                  END AS register_status
           FROM firearm_allocations a"#,
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create allocation provenance view: {e}"))
    })?;

    // Keep generated firearm custody history independently reversible while preserving
    // imported source allocation records and their original inventory state.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS capstone_firearm_custody_mappings (
            batch_id VARCHAR(80) NOT NULL REFERENCES capstone_seed_batches(batch_id) ON DELETE CASCADE,
            guard_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            firearm_id VARCHAR(36) NOT NULL REFERENCES firearms(id) ON DELETE RESTRICT,
            site_id VARCHAR(36),
            source_kind VARCHAR(32) NOT NULL,
            source_allocation_id VARCHAR(36),
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (batch_id, guard_id),
            UNIQUE (batch_id, firearm_id)
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create firearm custody mapping ledger: {}", e)))?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS capstone_firearm_custody_reconciliations (
            batch_id VARCHAR(80) NOT NULL REFERENCES capstone_seed_batches(batch_id) ON DELETE CASCADE,
            allocation_id VARCHAR(36) NOT NULL REFERENCES firearm_allocations(id) ON DELETE RESTRICT,
            firearm_id VARCHAR(36) NOT NULL REFERENCES firearms(id) ON DELETE RESTRICT,
            prior_allocation_status VARCHAR(50) NOT NULL,
            prior_firearm_status VARCHAR(50) NOT NULL,
            classification VARCHAR(32) NOT NULL,
            reconciled_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (batch_id, allocation_id)
        )
        "#,
    )
    .execute(pool)
    .await
    .map_err(|e| AppError::DatabaseError(format!("Failed to create firearm custody reconciliation ledger: {}", e)))?;

    // Create indexes for password_reset_tokens table
    for index in &[
        "CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_token ON password_reset_tokens(token)",
        "CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_user_id ON password_reset_tokens(user_id)",
        "CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_expires_at ON password_reset_tokens(expires_at)",
        "CREATE INDEX IF NOT EXISTS idx_auth_login_attempts_locked_until ON auth_login_attempts(locked_until)",
        "CREATE INDEX IF NOT EXISTS idx_auth_login_attempts_last_failed ON auth_login_attempts(last_failed_at)",
        "CREATE INDEX IF NOT EXISTS idx_refresh_token_sessions_user_active ON refresh_token_sessions(user_id, revoked_at, expires_at)",
        "CREATE INDEX IF NOT EXISTS idx_refresh_token_sessions_expires_at ON refresh_token_sessions(expires_at)",
        "CREATE INDEX IF NOT EXISTS idx_refresh_token_sessions_active_family ON refresh_token_sessions(user_id, session_family) WHERE revoked_at IS NULL",
    ] {
        sqlx::query(index)
            .execute(pool)
            .await
            .map_err(|e| AppError::DatabaseError(format!("Failed to create index: {}", e)))?;
    }

    // Create push_subscriptions table for web push notifications
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS push_subscriptions (
            id VARCHAR(36) PRIMARY KEY,
            user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            endpoint TEXT NOT NULL,
            p256dh TEXT NOT NULL,
            auth TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            CONSTRAINT push_subscriptions_user_endpoint_unique UNIQUE (user_id, endpoint)
        )",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create push_subscriptions table: {}", e))
    })?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_push_subscriptions_user_id ON push_subscriptions(user_id)",
    )
    .execute(pool)
    .await
    .map_err(|e| {
        AppError::DatabaseError(format!("Failed to create push_subscriptions index: {}", e))
    })?;

    crate::services::post_check_service::migrate_post_checks(pool)
        .await
        .map_err(|e| AppError::DatabaseError(format!("Failed to migrate post checks: {e}")))?;
    crate::services::shift_relief::migrate(pool).await?;
    crate::services::attendance_policy::migrate(pool).await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{ensure_support_ticket_schema, run_migrations, PgPool};

    #[sqlx::test(migrations = false)]
    #[ignore = "requires isolated PostgreSQL"]
    async fn restart_preserves_imported_account_activation_state(pool: PgPool) {
        run_migrations(&pool)
            .await
            .expect("prepare isolated schema");
        sqlx::query(
            "INSERT INTO users (id, username, email, password, role, full_name, phone_number)
             VALUES ('importer', 'importer', 'importer@example.test', 'fixture', 'superadmin',
                     'Fixture Importer', '')",
        )
        .execute(&pool)
        .await
        .expect("fixture importer");
        sqlx::query(
            "INSERT INTO mdr_import_batches (id, filename, status, report_month, uploaded_by)
             VALUES ('restart-batch', 'Fictional roster', 'committed', '2026-01', 'importer')",
        )
        .execute(&pool)
        .await
        .expect("fixture batch");
        sqlx::query(
            "INSERT INTO users
                 (id, username, email, password, role, full_name, phone_number,
                  mdr_batch_id, must_change_password)
             VALUES ('activated', 'activated', '', 'fixture', 'guard', 'Fixture Active', '',
                     'restart-batch', FALSE),
                    ('pending', 'pending', '', 'fixture', 'guard', 'Fixture Pending', '',
                     'restart-batch', TRUE)",
        )
        .execute(&pool)
        .await
        .expect("fixture accounts");
        run_migrations(&pool).await.expect("repeat startup schema");
        let states: Vec<(String, bool)> =
            sqlx::query_as("SELECT id, must_change_password FROM users WHERE mdr_batch_id = 'restart-batch' ORDER BY id")
                .fetch_all(&pool)
                .await
                .expect("load activation state");
        assert_eq!(
            states,
            [("activated".into(), false), ("pending".into(), true)]
        );
    }

    #[ignore = "requires isolated PostgreSQL"]
    #[sqlx::test(migrations = false)]
    async fn legacy_support_ticket_migration_preserves_ownership_and_contents(pool: PgPool) {
        sqlx::raw_sql(
            r#"
            CREATE TABLE users (id VARCHAR(36) PRIMARY KEY, username TEXT, full_name TEXT);
            INSERT INTO users (id) VALUES ('fixture-guard');
            CREATE TABLE support_tickets (
                id VARCHAR(255) PRIMARY KEY,
                user_id VARCHAR(255) REFERENCES users(id) ON DELETE CASCADE,
                title VARCHAR(255) NOT NULL,
                description TEXT NOT NULL,
                category VARCHAR(50) NOT NULL DEFAULT 'bug',
                status VARCHAR(20) NOT NULL DEFAULT 'open',
                created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX idx_support_tickets_user_id ON support_tickets(user_id);
            INSERT INTO support_tickets (id, user_id, title, description, category)
            VALUES ('fixture-ticket', 'fixture-guard', 'Fixture subject', 'Fixture message', 'question'),
                   ('unassigned-ticket', NULL, 'Unassigned subject', 'Fixture message', 'question');
            "#,
        )
        .execute(&pool)
        .await
        .expect("legacy ticket fixture");

        ensure_support_ticket_schema(&pool)
            .await
            .expect("migrate legacy schema");
        ensure_support_ticket_schema(&pool)
            .await
            .expect("repeat schema migration");

        let existing = sqlx::query_as::<_, (String, String, String, String)>(
            "SELECT guard_id, subject, message, category FROM support_tickets WHERE id = $1",
        )
        .bind("fixture-ticket")
        .fetch_one(&pool)
        .await
        .expect("preserved ticket");
        assert_eq!(
            existing,
            (
                "fixture-guard".into(),
                "Fixture subject".into(),
                "Fixture message".into(),
                "question".into()
            )
        );

        use crate::services::support_tickets::{list, update_status, TicketStatusUpdate};
        let (total, tickets) = list(&pool, None, None, 10, 0)
            .await
            .expect("list the legacy queue");
        assert_eq!(total, 2);
        assert_eq!(tickets.len(), 2);
        let updated = update_status(&pool, "unassigned-ticket", TicketStatusUpdate::Resolved)
            .await
            .expect("resolve a legacy ticket without a requester");
        assert_eq!(updated.status, "resolved");

        let invalid_owner = sqlx::query(
            "INSERT INTO support_tickets (id, guard_id, subject, message) VALUES ($1, $2, $3, $4)",
        )
        .bind("invalid-fixture-ticket")
        .bind("missing-fixture-guard")
        .bind("Fixture subject")
        .bind("Fixture message")
        .execute(&pool)
        .await
        .expect_err("legacy foreign key must still apply");
        assert_eq!(
            invalid_owner
                .as_database_error()
                .and_then(|error| error.code())
                .as_deref(),
            Some("23503")
        );
    }
}
