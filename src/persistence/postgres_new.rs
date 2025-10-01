use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json;
use sqlx::{Pool, Postgres, Row};
use std::collections::HashMap;
use std::str::FromStr;
use uuid::Uuid;

use crate::models::{Target, Consent, Snapshot, Event, Priority, TargetStatus, ConsentScope, EventType, Severity};
use crate::persistence::sqlite::{
    Repository, TargetRepository, ConsentRepository, SnapshotRepository, EventRepository,
    RepositoryError, RepositoryResult,
};

/// PostgreSQL repository implementation
pub struct PostgresRepository {
    pool: Pool<Postgres>,
}

impl PostgresRepository {
    /// Create a new PostgreSQL repository
    pub async fn new(database_url: &str) -> Result<Self> {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(20)
            .connect(database_url)
            .await?;
        
        let repo = Self { pool };
        
        // Run migrations
        repo.run_migrations().await?;
        
        Ok(repo)
    }
    
    /// Run database migrations
    async fn run_migrations(&self) -> Result<()> {
        // Create targets table
        sqlx::query!(
            r#"
            CREATE TABLE IF NOT EXISTS targets (
                id UUID PRIMARY KEY,
                domain VARCHAR(255) NOT NULL UNIQUE,
                ip_address VARCHAR(45),
                priority VARCHAR(20) NOT NULL,
                status VARCHAR(20) NOT NULL,
                consent_scope VARCHAR(20) NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL,
                last_scan_at TIMESTAMPTZ,
                scan_interval_hours INTEGER NOT NULL DEFAULT 24,
                metadata JSONB
            )
            "#
        )
        .execute(&self.pool)
        .await?;
        
        // Create consents table
        sqlx::query!(
            r#"
            CREATE TABLE IF NOT EXISTS consents (
                id UUID PRIMARY KEY,
                target_id UUID NOT NULL,
                scope VARCHAR(20) NOT NULL,
                authorized_by VARCHAR(255) NOT NULL,
                granted_at TIMESTAMPTZ NOT NULL,
                expires_at TIMESTAMPTZ,
                revoked_at TIMESTAMPTZ,
                notes TEXT,
                FOREIGN KEY (target_id) REFERENCES targets (id) ON DELETE CASCADE
            )
            "#
        )
        .execute(&self.pool)
        .await?;
        
        // Create snapshots table
        sqlx::query!(
            r#"
            CREATE TABLE IF NOT EXISTS snapshots (
                id UUID PRIMARY KEY,
                target_id UUID NOT NULL,
                tool_name VARCHAR(100) NOT NULL,
                tool_version VARCHAR(50),
                execution_id UUID NOT NULL,
                content_hash VARCHAR(64) NOT NULL,
                raw_output_path TEXT,
                parsed_data JSONB,
                exit_code INTEGER,
                execution_time_ms BIGINT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                metadata JSONB,
                FOREIGN KEY (target_id) REFERENCES targets (id) ON DELETE CASCADE
            )
            "#
        )
        .execute(&self.pool)
        .await?;
        
        // Create events table
        sqlx::query!(
            r#"
            CREATE TABLE IF NOT EXISTS events (
                id UUID PRIMARY KEY,
                target_id UUID NOT NULL,
                target_domain VARCHAR(255) NOT NULL,
                event_type VARCHAR(50) NOT NULL,
                severity VARCHAR(20) NOT NULL,
                score INTEGER NOT NULL,
                title VARCHAR(500) NOT NULL,
                description TEXT,
                old_snapshot_id UUID,
                new_snapshot_id UUID NOT NULL,
                diff_data JSONB,
                acknowledged BOOLEAN NOT NULL DEFAULT FALSE,
                acknowledged_at TIMESTAMPTZ,
                acknowledged_by VARCHAR(255),
                suppressed_until TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL,
                FOREIGN KEY (target_id) REFERENCES targets (id) ON DELETE CASCADE,
                FOREIGN KEY (old_snapshot_id) REFERENCES snapshots (id) ON DELETE SET NULL,
                FOREIGN KEY (new_snapshot_id) REFERENCES snapshots (id) ON DELETE CASCADE
            )
            "#
        )
        .execute(&self.pool)
        .await?;
        
        // Create notifications table
        sqlx::query!(
            r#"
            CREATE TABLE IF NOT EXISTS notifications (
                id UUID PRIMARY KEY,
                event_id UUID NOT NULL,
                notification_type VARCHAR(50) NOT NULL,
                recipient VARCHAR(255) NOT NULL,
                status VARCHAR(20) NOT NULL,
                content JSONB NOT NULL,
                sent_at TIMESTAMPTZ,
                failed_at TIMESTAMPTZ,
                retry_count INTEGER NOT NULL DEFAULT 0,
                error_message TEXT,
                created_at TIMESTAMPTZ NOT NULL,
                FOREIGN KEY (event_id) REFERENCES events (id) ON DELETE CASCADE
            )
            "#
        )
        .execute(&self.pool)
        .await?;
        
        // Create indexes for performance
        sqlx::query!(
            r#"
            CREATE INDEX IF NOT EXISTS idx_targets_domain ON targets (domain);
            CREATE INDEX IF NOT EXISTS idx_targets_status ON targets (status);
            CREATE INDEX IF NOT EXISTS idx_targets_last_scan ON targets (last_scan_at);
            CREATE INDEX IF NOT EXISTS idx_events_target_id ON events (target_id);
            CREATE INDEX IF NOT EXISTS idx_events_created_at ON events (created_at);
            CREATE INDEX IF NOT EXISTS idx_events_acknowledged ON events (acknowledged);
            CREATE INDEX IF NOT EXISTS idx_snapshots_target_id ON snapshots (target_id);
            CREATE INDEX IF NOT EXISTS idx_snapshots_execution_id ON snapshots (execution_id);
            CREATE INDEX IF NOT EXISTS idx_notifications_status ON notifications (status);
            "#
        )
        .execute(&self.pool)
        .await?;
        
        Ok(())
    }
    
    /// Get target repository
    pub fn targets(&self) -> PostgresTargetRepository {
        PostgresTargetRepository {
            pool: self.pool.clone(),
        }
    }
    
    /// Get consent repository
    pub fn consents(&self) -> PostgresConsentRepository {
        PostgresConsentRepository {
            pool: self.pool.clone(),
        }
    }
    
    /// Get snapshot repository
    pub fn snapshots(&self) -> PostgresSnapshotRepository {
        PostgresSnapshotRepository {
            pool: self.pool.clone(),
        }
    }
    
    /// Get event repository
    pub fn events(&self) -> PostgresEventRepository {
        PostgresEventRepository {
            pool: self.pool.clone(),
        }
    }
}

#[async_trait]
impl Repository for PostgresRepository {
    async fn health_check(&self) -> RepositoryResult<bool> {
        match sqlx::query("SELECT 1").execute(&self.pool).await {
            Ok(_) => Ok(true),
            Err(_) => Ok(false),
        }
    }
    
    async fn migrate(&self) -> RepositoryResult<()> {
        self.run_migrations().await
            .map_err(|e| RepositoryError::MigrationFailed(e.to_string()))
    }
}

/// PostgreSQL target repository
pub struct PostgresTargetRepository {
    pool: Pool<Postgres>,
}

/// Helper function to parse string to enum with proper error handling
fn parse_enum<T: FromStr>(value: &str, field_name: &str) -> RepositoryResult<T>
where
    T::Err: std::fmt::Display,
{
    value.parse::<T>()
        .map_err(|e| RepositoryError::ParseError(format!("Failed to parse {} '{}': {}", field_name, value, e)))
}

#[async_trait]
impl TargetRepository for PostgresTargetRepository {
    async fn create(&self, target: &Target) -> RepositoryResult<()> {
        let metadata_json = match &target.metadata {
            Some(meta) => serde_json::to_value(meta)?,
            None => serde_json::Value::Null,
        };
        
        sqlx::query!(
            r#"
            INSERT INTO targets (
                id, domain, ip_address, priority, status, consent_scope,
                created_at, updated_at, last_scan_at, scan_interval_hours, metadata
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            "#,
            target.id,
            target.domain,
            target.ip_address,
            target.priority.to_string(),
            target.status.to_string(),
            target.consent_scope.to_string(),
            target.created_at,
            target.updated_at,
            target.last_scan_at,
            target.scan_interval_hours as i32,
            metadata_json
        )
        .execute(&self.pool)
        .await?;
        
        Ok(())
    }
    
    async fn get_by_id(&self, id: Uuid) -> RepositoryResult<Option<Target>> {
        let row = sqlx::query!(
            "SELECT * FROM targets WHERE id = $1",
            id
        )
        .fetch_optional(&self.pool)
        .await?;
        
        match row {
            Some(row) => {
                let metadata = match row.metadata {
                    Some(json) => Some(serde_json::from_value(json)?),
                    None => None,
                };
                
                Ok(Some(Target {
                    id: row.id,
                    domain: row.domain,
                    ip_address: row.ip_address,
                    priority: parse_enum(&row.priority, "priority")?,
                    status: parse_enum(&row.status, "status")?,
                    consent_scope: parse_enum(&row.consent_scope, "consent_scope")?,
                    created_at: row.created_at,
                    updated_at: row.updated_at,
                    last_scan_at: row.last_scan_at,
                    scan_interval_hours: row.scan_interval_hours as u32,
                    metadata,
                }))
            }
            None => Ok(None),
        }
    }
    
    async fn get_by_domain(&self, domain: &str) -> RepositoryResult<Option<Target>> {
        let row = sqlx::query!(
            "SELECT * FROM targets WHERE domain = $1",
            domain
        )
        .fetch_optional(&self.pool)
        .await?;
        
        match row {
            Some(row) => {
                let metadata = match row.metadata {
                    Some(json) => Some(serde_json::from_value(json)?),
                    None => None,
                };
                
                Ok(Some(Target {
                    id: row.id,
                    domain: row.domain,
                    ip_address: row.ip_address,
                    priority: parse_enum(&row.priority, "priority")?,
                    status: parse_enum(&row.status, "status")?,
                    consent_scope: parse_enum(&row.consent_scope, "consent_scope")?,
                    created_at: row.created_at,
                    updated_at: row.updated_at,
                    last_scan_at: row.last_scan_at,
                    scan_interval_hours: row.scan_interval_hours as u32,
                    metadata,
                }))
            }
            None => Ok(None),
        }
    }
    
    async fn list_all(&self) -> RepositoryResult<Vec<Target>> {
        let rows = sqlx::query!(
            "SELECT * FROM targets ORDER BY created_at DESC"
        )
        .fetch_all(&self.pool)
        .await?;
        
        let mut targets = Vec::new();
        for row in rows {
            let metadata = match row.metadata {
                Some(json) => Some(serde_json::from_value(json)?),
                None => None,
            };
            
            targets.push(Target {
                id: row.id,
                domain: row.domain,
                ip_address: row.ip_address,
                priority: parse_enum(&row.priority, "priority")?,
                status: parse_enum(&row.status, "status")?,
                consent_scope: parse_enum(&row.consent_scope, "consent_scope")?,
                created_at: row.created_at,
                updated_at: row.updated_at,
                last_scan_at: row.last_scan_at,
                scan_interval_hours: row.scan_interval_hours as u32,
                metadata,
            });
        }
        
        Ok(targets)
    }
    
    async fn list_active(&self) -> RepositoryResult<Vec<Target>> {
        let rows = sqlx::query!(
            "SELECT * FROM targets WHERE status = 'Active' ORDER BY created_at DESC"
        )
        .fetch_all(&self.pool)
        .await?;
        
        let mut targets = Vec::new();
        for row in rows {
            let metadata = match row.metadata {
                Some(json) => Some(serde_json::from_value(json)?),
                None => None,
            };
            
            targets.push(Target {
                id: row.id,
                domain: row.domain,
                ip_address: row.ip_address,
                priority: parse_enum(&row.priority, "priority")?,
                status: parse_enum(&row.status, "status")?,
                consent_scope: parse_enum(&row.consent_scope, "consent_scope")?,
                created_at: row.created_at,
                updated_at: row.updated_at,
                last_scan_at: row.last_scan_at,
                scan_interval_hours: row.scan_interval_hours as u32,
                metadata,
            });
        }
        
        Ok(targets)
    }
    
    async fn list_due_for_scan(&self) -> RepositoryResult<Vec<Target>> {
        let now = Utc::now();
        
        let rows = sqlx::query!(
            r#"
            SELECT * FROM targets 
            WHERE status = 'Active' 
            AND (
                last_scan_at IS NULL 
                OR last_scan_at < $1 - (scan_interval_hours * INTERVAL '1 hour')
            )
            ORDER BY priority DESC, last_scan_at ASC NULLS FIRST
            "#,
            now
        )
        .fetch_all(&self.pool)
        .await?;
        
        let mut targets = Vec::new();
        for row in rows {
            let metadata = match row.metadata {
                Some(json) => Some(serde_json::from_value(json)?),
                None => None,
            };
            
            targets.push(Target {
                id: row.id,
                domain: row.domain,
                ip_address: row.ip_address,
                priority: parse_enum(&row.priority, "priority")?,
                status: parse_enum(&row.status, "status")?,
                consent_scope: parse_enum(&row.consent_scope, "consent_scope")?,
                created_at: row.created_at,
                updated_at: row.updated_at,
                last_scan_at: row.last_scan_at,
                scan_interval_hours: row.scan_interval_hours as u32,
                metadata,
            });
        }
        
        Ok(targets)
    }
    
    async fn update(&self, target: &Target) -> RepositoryResult<()> {
        let metadata_json = match &target.metadata {
            Some(meta) => serde_json::to_value(meta)?,
            None => serde_json::Value::Null,
        };
        
        let result = sqlx::query!(
            r#"
            UPDATE targets SET
                domain = $2, ip_address = $3, priority = $4, status = $5,
                updated_at = $6, last_scan_at = $7, scan_interval_hours = $8, metadata = $9
            WHERE id = $1
            "#,
            target.id,
            target.domain,
            target.ip_address,
            target.priority.to_string(),
            target.status.to_string(),
            target.updated_at,
            target.last_scan_at,
            target.scan_interval_hours as i32,
            metadata_json
        )
        .execute(&self.pool)
        .await?;
        
        if result.rows_affected() == 0 {
            return Err(RepositoryError::NotFound(format!("Target {}", target.id)));
        }
        
        Ok(())
    }
    
    async fn delete(&self, id: Uuid) -> RepositoryResult<()> {
        let result = sqlx::query!(
            "DELETE FROM targets WHERE id = $1",
            id
        )
        .execute(&self.pool)
        .await?;
        
        if result.rows_affected() == 0 {
            return Err(RepositoryError::NotFound(format!("Target {}", id)));
        }
        
        Ok(())
    }
    
    async fn count(&self) -> RepositoryResult<u64> {
        let row = sqlx::query!(
            "SELECT COUNT(*) as count FROM targets"
        )
        .fetch_one(&self.pool)
        .await?;
        
        Ok(row.count.unwrap_or(0) as u64)
    }
}

/// PostgreSQL consent repository
pub struct PostgresConsentRepository {
    pool: Pool<Postgres>,
}

#[async_trait]
impl ConsentRepository for PostgresConsentRepository {
    async fn create(&self, consent: &Consent) -> RepositoryResult<()> {
        sqlx::query!(
            r#"
            INSERT INTO consents (
                id, target_id, scope, authorized_by, granted_at, expires_at, revoked_at, notes
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            "#,
            consent.id,
            consent.target_id,
            consent.scope.to_string(),
            consent.authorized_by,
            consent.granted_at,
            consent.expires_at,
            consent.revoked_at,
            consent.notes
        )
        .execute(&self.pool)
        .await?;
        
        Ok(())
    }
    
    async fn get_by_id(&self, id: Uuid) -> RepositoryResult<Option<Consent>> {
        let row = sqlx::query!(
            "SELECT * FROM consents WHERE id = $1",
            id
        )
        .fetch_optional(&self.pool)
        .await?;
        
        match row {
            Some(row) => Ok(Some(Consent {
                id: row.id,
                target_id: row.target_id,
                scope: parse_enum(&row.scope, "scope")?,
                authorized_by: row.authorized_by,
                granted_at: row.granted_at,
                expires_at: row.expires_at,
                revoked_at: row.revoked_at,
                notes: row.notes,
            })),
            None => Ok(None),
        }
    }
    
    async fn get_by_target_id(&self, target_id: Uuid) -> RepositoryResult<Vec<Consent>> {
        let rows = sqlx::query!(
            "SELECT * FROM consents WHERE target_id = $1 ORDER BY granted_at DESC",
            target_id
        )
        .fetch_all(&self.pool)
        .await?;
        
        let mut consents = Vec::new();
        for row in rows {
            consents.push(Consent {
                id: row.id,
                target_id: row.target_id,
                scope: parse_enum(&row.scope, "scope")?,
                authorized_by: row.authorized_by,
                granted_at: row.granted_at,
                expires_at: row.expires_at,
                revoked_at: row.revoked_at,
                notes: row.notes,
            });
        }
        
        Ok(consents)
    }
    
    async fn list_active(&self) -> RepositoryResult<Vec<Consent>> {
        let now = Utc::now();
        
        let rows = sqlx::query!(
            r#"
            SELECT * FROM consents 
            WHERE revoked_at IS NULL 
            AND (expires_at IS NULL OR expires_at > $1)
            ORDER BY granted_at DESC
            "#,
            now
        )
        .fetch_all(&self.pool)
        .await?;
        
        let mut consents = Vec::new();
        for row in rows {
            consents.push(Consent {
                id: row.id,
                target_id: row.target_id,
                scope: parse_enum(&row.scope, "scope")?,
                authorized_by: row.authorized_by,
                granted_at: row.granted_at,
                expires_at: row.expires_at,
                revoked_at: row.revoked_at,
                notes: row.notes,
            });
        }
        
        Ok(consents)
    }
    
    async fn revoke(&self, id: Uuid, revoked_at: DateTime<Utc>) -> RepositoryResult<()> {
        let result = sqlx::query!(
            "UPDATE consents SET revoked_at = $2 WHERE id = $1",
            id,
            revoked_at
        )
        .execute(&self.pool)
        .await?;
        
        if result.rows_affected() == 0 {
            return Err(RepositoryError::NotFound(format!("Consent {}", id)));
        }
        
        Ok(())
    }
}

/// PostgreSQL snapshot repository  
pub struct PostgresSnapshotRepository {
    pool: Pool<Postgres>,
}

#[async_trait]
impl SnapshotRepository for PostgresSnapshotRepository {
    async fn create(&self, snapshot: &Snapshot) -> RepositoryResult<()> {
        let parsed_data = match &snapshot.parsed_data {
            Some(data) => serde_json::to_value(data)?,
            None => serde_json::Value::Null,
        };
        
        let metadata = match &snapshot.metadata {
            Some(meta) => serde_json::to_value(meta)?,
            None => serde_json::Value::Null,
        };
        
        sqlx::query!(
            r#"
            INSERT INTO snapshots (
                id, target_id, tool_name, tool_version, execution_id, content_hash,
                raw_output_path, parsed_data, exit_code, execution_time_ms, created_at, metadata
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            "#,
            snapshot.id,
            snapshot.target_id,
            snapshot.tool_name,
            snapshot.tool_version,
            snapshot.execution_id,
            snapshot.content_hash,
            snapshot.raw_output_path,
            parsed_data,
            snapshot.exit_code,
            snapshot.execution_time_ms as i64,
            snapshot.created_at,
            metadata
        )
        .execute(&self.pool)
        .await?;
        
        Ok(())
    }
    
    async fn get_by_id(&self, id: Uuid) -> RepositoryResult<Option<Snapshot>> {
        let row = sqlx::query!(
            "SELECT * FROM snapshots WHERE id = $1",
            id
        )
        .fetch_optional(&self.pool)
        .await?;
        
        match row {
            Some(row) => {
                let parsed_data = match row.parsed_data {
                    Some(json) => Some(serde_json::from_value(json)?),
                    None => None,
                };
                
                let metadata = match row.metadata {
                    Some(json) => Some(serde_json::from_value(json)?),
                    None => None,
                };
                
                Ok(Some(Snapshot {
                    id: row.id,
                    target_id: row.target_id,
                    tool_name: row.tool_name,
                    tool_version: row.tool_version,
                    execution_id: row.execution_id,
                    content_hash: row.content_hash,
                    raw_output_path: row.raw_output_path,
                    parsed_data,
                    exit_code: row.exit_code,
                    execution_time_ms: row.execution_time_ms as u64,
                    created_at: row.created_at,
                    metadata,
                }))
            }
            None => Ok(None),
        }
    }
    
    async fn get_by_target_id(&self, target_id: Uuid, limit: Option<u32>) -> RepositoryResult<Vec<Snapshot>> {
        let limit = limit.unwrap_or(100) as i64;
        
        let rows = sqlx::query!(
            "SELECT * FROM snapshots WHERE target_id = $1 ORDER BY created_at DESC LIMIT $2",
            target_id,
            limit
        )
        .fetch_all(&self.pool)
        .await?;
        
        let mut snapshots = Vec::new();
        for row in rows {
            let parsed_data = match row.parsed_data {
                Some(json) => Some(serde_json::from_value(json)?),
                None => None,
            };
            
            let metadata = match row.metadata {
                Some(json) => Some(serde_json::from_value(json)?),
                None => None,
            };
            
            snapshots.push(Snapshot {
                id: row.id,
                target_id: row.target_id,
                tool_name: row.tool_name,
                tool_version: row.tool_version,
                execution_id: row.execution_id,
                content_hash: row.content_hash,
                raw_output_path: row.raw_output_path,
                parsed_data,
                exit_code: row.exit_code,
                execution_time_ms: row.execution_time_ms as u64,
                created_at: row.created_at,
                metadata,
            });
        }
        
        Ok(snapshots)
    }
    
    async fn get_latest_by_target_and_tool(&self, target_id: Uuid, tool_name: &str) -> RepositoryResult<Option<Snapshot>> {
        let row = sqlx::query!(
            "SELECT * FROM snapshots WHERE target_id = $1 AND tool_name = $2 ORDER BY created_at DESC LIMIT 1",
            target_id,
            tool_name
        )
        .fetch_optional(&self.pool)
        .await?;
        
        match row {
            Some(row) => {
                let parsed_data = match row.parsed_data {
                    Some(json) => Some(serde_json::from_value(json)?),
                    None => None,
                };
                
                let metadata = match row.metadata {
                    Some(json) => Some(serde_json::from_value(json)?),
                    None => None,
                };
                
                Ok(Some(Snapshot {
                    id: row.id,
                    target_id: row.target_id,
                    tool_name: row.tool_name,
                    tool_version: row.tool_version,
                    execution_id: row.execution_id,
                    content_hash: row.content_hash,
                    raw_output_path: row.raw_output_path,
                    parsed_data,
                    exit_code: row.exit_code,
                    execution_time_ms: row.execution_time_ms as u64,
                    created_at: row.created_at,
                    metadata,
                }))
            }
            None => Ok(None),
        }
    }
    
    async fn delete_old_snapshots(&self, older_than: DateTime<Utc>) -> RepositoryResult<u64> {
        let result = sqlx::query!(
            "DELETE FROM snapshots WHERE created_at < $1",
            older_than
        )
        .execute(&self.pool)
        .await?;
        
        Ok(result.rows_affected())
    }
}

/// PostgreSQL event repository
pub struct PostgresEventRepository {
    pool: Pool<Postgres>,
}

#[async_trait]
impl EventRepository for PostgresEventRepository {
    async fn create(&self, event: &Event) -> RepositoryResult<()> {
        let diff_data = match &event.diff_data {
            Some(data) => serde_json::to_value(data)?,
            None => serde_json::Value::Null,
        };
        
        sqlx::query!(
            r#"
            INSERT INTO events (
                id, target_id, target_domain, event_type, severity, score, title, description,
                old_snapshot_id, new_snapshot_id, diff_data, acknowledged, acknowledged_at,
                acknowledged_by, suppressed_until, created_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
            "#,
            event.id,
            event.target_id,
            event.target_domain,
            event.event_type.to_string(),
            event.severity.to_string(),
            event.score,
            event.title,
            event.description,
            event.old_snapshot_id,
            event.new_snapshot_id,
            diff_data,
            event.acknowledged,
            event.acknowledged_at,
            event.acknowledged_by,
            event.suppressed_until,
            event.created_at
        )
        .execute(&self.pool)
        .await?;
        
        Ok(())
    }
    
    async fn get_by_id(&self, id: Uuid) -> RepositoryResult<Option<Event>> {
        let row = sqlx::query!(
            "SELECT * FROM events WHERE id = $1",
            id
        )
        .fetch_optional(&self.pool)
        .await?;
        
        match row {
            Some(row) => {
                let diff_data = match row.diff_data {
                    Some(json) => Some(serde_json::from_value(json)?),
                    None => None,
                };
                
                Ok(Some(Event {
                    id: row.id,
                    target_id: row.target_id,
                    target_domain: row.target_domain,
                    event_type: parse_enum(&row.event_type, "event_type")?,
                    severity: parse_enum(&row.severity, "severity")?,
                    score: row.score,
                    title: row.title,
                    description: row.description,
                    old_snapshot_id: row.old_snapshot_id,
                    new_snapshot_id: row.new_snapshot_id,
                    diff_data,
                    acknowledged: row.acknowledged,
                    acknowledged_at: row.acknowledged_at,
                    acknowledged_by: row.acknowledged_by,
                    suppressed_until: row.suppressed_until,
                    created_at: row.created_at,
                }))
            }
            None => Ok(None),
        }
    }
    
    async fn list_recent(&self, limit: u32) -> RepositoryResult<Vec<Event>> {
        let rows = sqlx::query!(
            "SELECT * FROM events ORDER BY created_at DESC LIMIT $1",
            limit as i64
        )
        .fetch_all(&self.pool)
        .await?;
        
        let mut events = Vec::new();
        for row in rows {
            let diff_data = match row.diff_data {
                Some(json) => Some(serde_json::from_value(json)?),
                None => None,
            };
            
            events.push(Event {
                id: row.id,
                target_id: row.target_id,
                target_domain: row.target_domain,
                event_type: parse_enum(&row.event_type, "event_type")?,
                severity: parse_enum(&row.severity, "severity")?,
                score: row.score,
                title: row.title,
                description: row.description,
                old_snapshot_id: row.old_snapshot_id,
                new_snapshot_id: row.new_snapshot_id,
                diff_data,
                acknowledged: row.acknowledged,
                acknowledged_at: row.acknowledged_at,
                acknowledged_by: row.acknowledged_by,
                suppressed_until: row.suppressed_until,
                created_at: row.created_at,
            });
        }
        
        Ok(events)
    }
    
    async fn list_unacknowledged(&self) -> RepositoryResult<Vec<Event>> {
        let rows = sqlx::query!(
            "SELECT * FROM events WHERE acknowledged = false ORDER BY created_at DESC"
        )
        .fetch_all(&self.pool)
        .await?;
        
        let mut events = Vec::new();
        for row in rows {
            let diff_data = match row.diff_data {
                Some(json) => Some(serde_json::from_value(json)?),
                None => None,
            };
            
            events.push(Event {
                id: row.id,
                target_id: row.target_id,
                target_domain: row.target_domain,
                event_type: parse_enum(&row.event_type, "event_type")?,
                severity: parse_enum(&row.severity, "severity")?,
                score: row.score,
                title: row.title,
                description: row.description,
                old_snapshot_id: row.old_snapshot_id,
                new_snapshot_id: row.new_snapshot_id,
                diff_data,
                acknowledged: row.acknowledged,
                acknowledged_at: row.acknowledged_at,
                acknowledged_by: row.acknowledged_by,
                suppressed_until: row.suppressed_until,
                created_at: row.created_at,
            });
        }
        
        Ok(events)
    }
    
    async fn list_for_digest(&self, since: DateTime<Utc>) -> RepositoryResult<Vec<Event>> {
        let rows = sqlx::query!(
            r#"
            SELECT * FROM events 
            WHERE created_at >= $1 
            AND (suppressed_until IS NULL OR suppressed_until <= $2)
            ORDER BY severity DESC, created_at DESC
            "#,
            since,
            Utc::now()
        )
        .fetch_all(&self.pool)
        .await?;
        
        let mut events = Vec::new();
        for row in rows {
            let diff_data = match row.diff_data {
                Some(json) => Some(serde_json::from_value(json)?),
                None => None,
            };
            
            events.push(Event {
                id: row.id,
                target_id: row.target_id,
                target_domain: row.target_domain,
                event_type: parse_enum(&row.event_type, "event_type")?,
                severity: parse_enum(&row.severity, "severity")?,
                score: row.score,
                title: row.title,
                description: row.description,
                old_snapshot_id: row.old_snapshot_id,
                new_snapshot_id: row.new_snapshot_id,
                diff_data,
                acknowledged: row.acknowledged,
                acknowledged_at: row.acknowledged_at,
                acknowledged_by: row.acknowledged_by,
                suppressed_until: row.suppressed_until,
                created_at: row.created_at,
            });
        }
        
        Ok(events)
    }
    
    async fn acknowledge(&self, id: Uuid, acknowledged_by: &str, acknowledged_at: DateTime<Utc>) -> RepositoryResult<()> {
        let result = sqlx::query!(
            "UPDATE events SET acknowledged = true, acknowledged_by = $2, acknowledged_at = $3 WHERE id = $1",
            id,
            acknowledged_by,
            acknowledged_at
        )
        .execute(&self.pool)
        .await?;
        
        if result.rows_affected() == 0 {
            return Err(RepositoryError::NotFound(format!("Event {}", id)));
        }
        
        Ok(())
    }
    
    async fn suppress_until(&self, id: Uuid, suppressed_until: DateTime<Utc>) -> RepositoryResult<()> {
        let result = sqlx::query!(
            "UPDATE events SET suppressed_until = $2 WHERE id = $1",
            id,
            suppressed_until
        )
        .execute(&self.pool)
        .await?;
        
        if result.rows_affected() == 0 {
            return Err(RepositoryError::NotFound(format!("Event {}", id)));
        }
        
        Ok(())
    }
    
    async fn count(&self) -> RepositoryResult<u64> {
        let row = sqlx::query!(
            "SELECT COUNT(*) as count FROM events"
        )
        .fetch_one(&self.pool)
        .await?;
        
        Ok(row.count.unwrap_or(0) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    
    // Note: These tests require a PostgreSQL database to be running
    // They are feature-gated and will only run with --features postgres
    
    #[cfg(feature = "postgres")]
    async fn create_test_repo() -> PostgresRepository {
        // This would need a real PostgreSQL connection string for testing
        let database_url = std::env::var("TEST_DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://localhost/reconbot_test".to_string());
        
        PostgresRepository::new(&database_url).await.unwrap()
    }
    
    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn test_postgres_repository_health_check() {
        if let Ok(repo) = create_test_repo().await {
            let healthy = repo.health_check().await.unwrap();
            assert!(healthy, "PostgreSQL repository should be healthy");
        }
        // Skip test if PostgreSQL is not available
    }
    
    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn test_postgres_target_repository_crud() {
        if let Ok(repo) = create_test_repo().await {
            let target_repo = repo.targets();
            
            // Create a test target
            let target = Target::new("postgres-test.com".to_string());
            let target_id = target.id;
            
            // Test create
            target_repo.create(&target).await.unwrap();
            
            // Test get by id
            let retrieved = target_repo.get_by_id(target_id).await.unwrap();
            assert!(retrieved.is_some());
            assert_eq!(retrieved.unwrap().domain, "postgres-test.com");
            
            // Test get by domain
            let retrieved = target_repo.get_by_domain("postgres-test.com").await.unwrap();
            assert!(retrieved.is_some());
            assert_eq!(retrieved.unwrap().id, target_id);
            
            // Test delete
            target_repo.delete(target_id).await.unwrap();
            let retrieved = target_repo.get_by_id(target_id).await.unwrap();
            assert!(retrieved.is_none());
        }
        // Skip test if PostgreSQL is not available
    }
}
