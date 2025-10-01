//! Repository traits and SQLite implementation for data persistence
//!
//! This module provides:
//! - Abstract repository traits for data access
//! - SQLite-based implementation
//! - Connection pooling and transaction management
//! - Database migrations
//! - Error handling and recovery

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{sqlite::SqlitePool, Pool, Sqlite, Row};
use std::sync::Arc;
use thiserror::Error;
use uuid::Uuid;

use crate::models::{Target, Consent, Snapshot, Event, Priority, TargetStatus, ConsentScope, EventType, Severity};

/// Repository errors
#[derive(Debug, Error)]
pub enum RepositoryError {
    #[error("Database connection error: {0}")]
    Connection(#[from] sqlx::Error),
    #[error("Entity not found: {0}")]
    NotFound(String),
    #[error("Constraint violation: {0}")]
    ConstraintViolation(String),
    #[error("Transaction failed: {0}")]
    TransactionFailed(String),
    #[error("Migration failed: {0}")]
    MigrationFailed(String),
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Repository result type
pub type RepositoryResult<T> = Result<T, RepositoryError>;

/// Target repository trait
#[async_trait]
pub trait TargetRepository: Send + Sync {
    async fn create(&self, target: &Target) -> RepositoryResult<()>;
    async fn get_by_id(&self, id: Uuid) -> RepositoryResult<Option<Target>>;
    async fn get_by_domain(&self, domain: &str) -> RepositoryResult<Option<Target>>;
    async fn list_all(&self) -> RepositoryResult<Vec<Target>>;
    async fn list_active(&self) -> RepositoryResult<Vec<Target>>;
    async fn list_due_for_scan(&self) -> RepositoryResult<Vec<Target>>;
    async fn update(&self, target: &Target) -> RepositoryResult<()>;
    async fn delete(&self, id: Uuid) -> RepositoryResult<()>;
    async fn count(&self) -> RepositoryResult<i64>;
}

/// Consent repository trait
#[async_trait]
pub trait ConsentRepository: Send + Sync {
    async fn create(&self, consent: &Consent) -> RepositoryResult<()>;
    async fn get_by_id(&self, id: Uuid) -> RepositoryResult<Option<Consent>>;
    async fn get_for_target(&self, target_pattern: &str) -> RepositoryResult<Vec<Consent>>;
    async fn list_valid(&self) -> RepositoryResult<Vec<Consent>>;
    async fn list_expired(&self) -> RepositoryResult<Vec<Consent>>;
    async fn update(&self, consent: &Consent) -> RepositoryResult<()>;
    async fn delete(&self, id: Uuid) -> RepositoryResult<()>;
    async fn revoke(&self, id: Uuid, revoked_at: DateTime<Utc>) -> RepositoryResult<()>;
}

/// Snapshot repository trait  
#[async_trait]
pub trait SnapshotRepository: Send + Sync {
    async fn create(&self, snapshot: &Snapshot) -> RepositoryResult<()>;
    async fn get_by_id(&self, id: Uuid) -> RepositoryResult<Option<Snapshot>>;
    async fn get_latest_for_target(&self, target_id: Uuid, tool_name: &str) -> RepositoryResult<Option<Snapshot>>;
    async fn list_for_target(&self, target_id: Uuid) -> RepositoryResult<Vec<Snapshot>>;
    async fn list_for_execution(&self, execution_id: Uuid) -> RepositoryResult<Vec<Snapshot>>;
    async fn list_in_date_range(&self, target_id: Uuid, from: DateTime<Utc>, to: DateTime<Utc>) -> RepositoryResult<Vec<Snapshot>>;
    async fn delete(&self, id: Uuid) -> RepositoryResult<()>;
    async fn delete_older_than(&self, cutoff_date: DateTime<Utc>) -> RepositoryResult<i64>;
    async fn count(&self) -> RepositoryResult<i64>;
}

/// Event repository trait
#[async_trait]
pub trait EventRepository: Send + Sync {
    async fn create(&self, event: &Event) -> RepositoryResult<()>;
    async fn get_by_id(&self, id: Uuid) -> RepositoryResult<Option<Event>>;
    async fn list_for_target(&self, target_id: Uuid) -> RepositoryResult<Vec<Event>>;
    async fn list_unacknowledged(&self) -> RepositoryResult<Vec<Event>>;
    async fn list_by_severity(&self, severity: Severity) -> RepositoryResult<Vec<Event>>;
    async fn list_in_date_range(&self, from: DateTime<Utc>, to: DateTime<Utc>) -> RepositoryResult<Vec<Event>>;
    async fn update(&self, event: &Event) -> RepositoryResult<()>;
    async fn acknowledge(&self, id: Uuid, acknowledged_by: &str, acknowledged_at: DateTime<Utc>) -> RepositoryResult<()>;
    async fn suppress(&self, id: Uuid, suppressed_until: DateTime<Utc>) -> RepositoryResult<()>;
    async fn delete(&self, id: Uuid) -> RepositoryResult<()>;
    async fn count(&self) -> RepositoryResult<i64>;
}

/// Main repository interface combining all sub-repositories
pub trait Repository: Send + Sync {
    fn targets(&self) -> &dyn TargetRepository;
    fn consents(&self) -> &dyn ConsentRepository;
    fn snapshots(&self) -> &dyn SnapshotRepository;
    fn events(&self) -> &dyn EventRepository;
}

/// SQLite implementation of target repository
pub struct SqliteTargetRepository {
    pool: Arc<SqlitePool>,
}

impl SqliteTargetRepository {
    pub fn new(pool: Arc<SqlitePool>) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl TargetRepository for SqliteTargetRepository {
    async fn create(&self, target: &Target) -> RepositoryResult<()> {
        let metadata_json = match &target.metadata {
            Some(meta) => serde_json::to_string(meta)?,
            None => "null".to_string(),
        };
        
        // Convert enums to strings for storage
        let priority_str = format!("{:?}", target.priority).to_lowercase();
        let status_str = format!("{:?}", target.status).to_lowercase();
        
        sqlx::query(
            r#"
            INSERT INTO targets (
                id, domain, ip_address, priority, status, created_at, updated_at,
                last_scan_at, scan_interval_hours, metadata
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(target.id.to_string())
        .bind(&target.domain)
        .bind(&target.ip_address)
        .bind(priority_str)
        .bind(status_str)
        .bind(target.created_at)
        .bind(target.updated_at)
        .bind(target.last_scan_at)
        .bind(target.scan_interval_hours as i32)
        .bind(metadata_json)
        .execute(&*self.pool)
        .await?;
        
        Ok(())
    }
    
    async fn get_by_id(&self, id: Uuid) -> RepositoryResult<Option<Target>> {
        let row = sqlx::query("SELECT * FROM targets WHERE id = ?")
            .bind(id.to_string())
            .fetch_optional(&*self.pool)
            .await?;
        
        match row {
            Some(row) => {
                let metadata: Option<Value> = if row.metadata == "null" {
                    None
                } else {
                    Some(serde_json::from_str(&row.metadata)?)
                };
                
                Ok(Some(Target {
                    id: Uuid::parse_str(&row.id).map_err(|e| RepositoryError::Serialization(
                        serde_json::Error::custom(format!("Invalid UUID: {}", e))
                    ))?,
                    domain: row.domain,
                    ip_address: row.ip_address,
                    priority: serde_json::from_str(&format!("\"{}\"", row.priority))?,
                    status: serde_json::from_str(&format!("\"{}\"", row.status))?,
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
            "SELECT * FROM targets WHERE domain = ?",
            domain
        )
        .fetch_optional(&*self.pool)
        .await?;
        
        match row {
            Some(row) => {
                let metadata: Option<Value> = if row.metadata == "null" {
                    None
                } else {
                    Some(serde_json::from_str(&row.metadata)?)
                };
                
                Ok(Some(Target {
                    id: Uuid::parse_str(&row.id).map_err(|e| RepositoryError::Serialization(
                        serde_json::Error::custom(format!("Invalid UUID: {}", e))
                    ))?,
                    domain: row.domain,
                    ip_address: row.ip_address,
                    priority: serde_json::from_str(&format!("\"{}\"", row.priority))?,
                    status: serde_json::from_str(&format!("\"{}\"", row.status))?,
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
        let rows = sqlx::query!("SELECT * FROM targets ORDER BY created_at DESC")
            .fetch_all(&*self.pool)
            .await?;
            
        let mut targets = Vec::new();
        for row in rows {
            let metadata: Option<Value> = if row.metadata == "null" {
                None
            } else {
                Some(serde_json::from_str(&row.metadata)?)
            };
            
            targets.push(Target {
                id: Uuid::parse_str(&row.id).map_err(|e| RepositoryError::Serialization(
                    serde_json::Error::custom(format!("Invalid UUID: {}", e))
                ))?,
                domain: row.domain,
                ip_address: row.ip_address,
                priority: serde_json::from_str(&format!("\"{}\"", row.priority))?,
                status: serde_json::from_str(&format!("\"{}\"", row.status))?,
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
            "SELECT * FROM targets WHERE status = 'active' ORDER BY priority DESC, created_at DESC"
        )
        .fetch_all(&*self.pool)
        .await?;
        
        let mut targets = Vec::new();
        for row in rows {
            let metadata: Option<Value> = if row.metadata == "null" {
                None
            } else {
                Some(serde_json::from_str(&row.metadata)?)
            };
            
            targets.push(Target {
                id: Uuid::parse_str(&row.id).map_err(|e| RepositoryError::Serialization(
                    serde_json::Error::custom(format!("Invalid UUID: {}", e))
                ))?,
                domain: row.domain,
                ip_address: row.ip_address,
                priority: serde_json::from_str(&format!("\"{}\"", row.priority))?,
                status: serde_json::from_str(&format!("\"{}\"", row.status))?,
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
            WHERE status = 'active' 
            AND (
                last_scan_at IS NULL 
                OR datetime(last_scan_at, '+' || scan_interval_hours || ' hours') <= datetime(?)
            )
            ORDER BY priority DESC, last_scan_at ASC NULLS FIRST
            "#,
            now
        )
        .fetch_all(&*self.pool)
        .await?;
        
        let mut targets = Vec::new();
        for row in rows {
            let metadata: Option<Value> = if row.metadata == "null" {
                None
            } else {
                Some(serde_json::from_str(&row.metadata)?)
            };
            
            targets.push(Target {
                id: Uuid::parse_str(&row.id).map_err(|e| RepositoryError::Serialization(
                    serde_json::Error::custom(format!("Invalid UUID: {}", e))
                ))?,
                domain: row.domain,
                ip_address: row.ip_address,
                priority: serde_json::from_str(&format!("\"{}\"", row.priority))?,
                status: serde_json::from_str(&format!("\"{}\"", row.status))?,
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
            Some(meta) => serde_json::to_string(meta)?,
            None => "null".to_string(),
        };
        
        let result = sqlx::query!(
            r#"
            UPDATE targets SET
                domain = ?, ip_address = ?, priority = ?, status = ?, updated_at = ?,
                last_scan_at = ?, scan_interval_hours = ?, metadata = ?
            WHERE id = ?
            "#,
            target.domain,
            target.ip_address,
            target.priority as Priority,
            target.status as TargetStatus,
            target.updated_at,
            target.last_scan_at,
            target.scan_interval_hours,
            metadata_json,
            target.id.to_string()
        )
        .execute(&*self.pool)
        .await?;
        
        if result.rows_affected() == 0 {
            return Err(RepositoryError::NotFound(format!("Target {}", target.id)));
        }
        
        Ok(())
    }
    
    async fn delete(&self, id: Uuid) -> RepositoryResult<()> {
        let result = sqlx::query!(
            "DELETE FROM targets WHERE id = ?",
            id.to_string()
        )
        .execute(&*self.pool)
        .await?;
        
        if result.rows_affected() == 0 {
            return Err(RepositoryError::NotFound(format!("Target {}", id)));
        }
        
        Ok(())
    }
    
    async fn count(&self) -> RepositoryResult<i64> {
        let row = sqlx::query!("SELECT COUNT(*) as count FROM targets")
            .fetch_one(&*self.pool)
            .await?;
            
        Ok(row.count)
    }
}

/// SQLite repository implementation
pub struct SqliteRepository {
    pool: Arc<SqlitePool>,
    targets: SqliteTargetRepository,
    // Other repositories would be added here
}

impl SqliteRepository {
    /// Create a new SQLite repository
    pub async fn new(database_url: &str) -> RepositoryResult<Self> {
        let pool = Arc::new(
            SqlitePool::connect(database_url)
                .await
                .map_err(RepositoryError::Connection)?
        );
        
        // Run migrations
        Self::run_migrations(&pool).await?;
        
        let targets = SqliteTargetRepository::new(pool.clone());
        
        Ok(Self {
            pool,
            targets,
        })
    }
    
    /// Run database migrations
    async fn run_migrations(pool: &SqlitePool) -> RepositoryResult<()> {
        // Create targets table
        sqlx::query!(
            r#"
            CREATE TABLE IF NOT EXISTS targets (
                id TEXT PRIMARY KEY,
                domain TEXT NOT NULL UNIQUE,
                ip_address TEXT,
                priority TEXT NOT NULL DEFAULT 'medium',
                status TEXT NOT NULL DEFAULT 'active',
                created_at DATETIME NOT NULL,
                updated_at DATETIME NOT NULL,
                last_scan_at DATETIME,
                scan_interval_hours INTEGER NOT NULL DEFAULT 24,
                metadata TEXT DEFAULT 'null'
            )
            "#
        )
        .execute(pool)
        .await
        .map_err(|e| RepositoryError::MigrationFailed(e.to_string()))?;
        
        // Create consents table
        sqlx::query!(
            r#"
            CREATE TABLE IF NOT EXISTS consents (
                id TEXT PRIMARY KEY,
                target_pattern TEXT NOT NULL,
                scope TEXT NOT NULL,
                granted_by TEXT NOT NULL,
                granted_at DATETIME NOT NULL,
                expires_at DATETIME,
                revoked_at DATETIME,
                notes TEXT
            )
            "#
        )
        .execute(pool)
        .await
        .map_err(|e| RepositoryError::MigrationFailed(e.to_string()))?;
        
        // Create snapshots table
        sqlx::query!(
            r#"
            CREATE TABLE IF NOT EXISTS snapshots (
                id TEXT PRIMARY KEY,
                target_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                tool_version TEXT,
                execution_id TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                raw_output_path TEXT,
                parsed_data TEXT,
                exit_code INTEGER,
                execution_time_ms INTEGER NOT NULL,
                created_at DATETIME NOT NULL,
                metadata TEXT DEFAULT 'null',
                FOREIGN KEY (target_id) REFERENCES targets (id) ON DELETE CASCADE
            )
            "#
        )
        .execute(pool)
        .await
        .map_err(|e| RepositoryError::MigrationFailed(e.to_string()))?;
        
        // Create events table
        sqlx::query!(
            r#"
            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                target_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                score INTEGER NOT NULL,
                title TEXT NOT NULL,
                description TEXT,
                old_snapshot_id TEXT,
                new_snapshot_id TEXT NOT NULL,
                diff_data TEXT,
                acknowledged_at DATETIME,
                acknowledged_by TEXT,
                suppressed_until DATETIME,
                created_at DATETIME NOT NULL,
                FOREIGN KEY (target_id) REFERENCES targets (id) ON DELETE CASCADE,
                FOREIGN KEY (old_snapshot_id) REFERENCES snapshots (id) ON DELETE SET NULL,
                FOREIGN KEY (new_snapshot_id) REFERENCES snapshots (id) ON DELETE CASCADE
            )
            "#
        )
        .execute(pool)
        .await
        .map_err(|e| RepositoryError::MigrationFailed(e.to_string()))?;
        
        // Create indexes
        sqlx::query!("CREATE INDEX IF NOT EXISTS idx_targets_domain ON targets (domain)")
            .execute(pool)
            .await
            .map_err(|e| RepositoryError::MigrationFailed(e.to_string()))?;
            
        sqlx::query!("CREATE INDEX IF NOT EXISTS idx_targets_status ON targets (status)")
            .execute(pool)
            .await
            .map_err(|e| RepositoryError::MigrationFailed(e.to_string()))?;
            
        sqlx::query!("CREATE INDEX IF NOT EXISTS idx_snapshots_target_tool ON snapshots (target_id, tool_name)")
            .execute(pool)
            .await
            .map_err(|e| RepositoryError::MigrationFailed(e.to_string()))?;
            
        sqlx::query!("CREATE INDEX IF NOT EXISTS idx_events_target ON events (target_id)")
            .execute(pool)
            .await
            .map_err(|e| RepositoryError::MigrationFailed(e.to_string()))?;
            
        sqlx::query!("CREATE INDEX IF NOT EXISTS idx_events_severity ON events (severity)")
            .execute(pool)
            .await
            .map_err(|e| RepositoryError::MigrationFailed(e.to_string()))?;
        
        Ok(())
    }
    
    /// Get the database pool for direct access if needed
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }
}

impl Repository for SqliteRepository {
    fn targets(&self) -> &dyn TargetRepository {
        &self.targets
    }
    
    fn consents(&self) -> &dyn ConsentRepository {
        todo!("Consent repository not yet implemented")
    }
    
    fn snapshots(&self) -> &dyn SnapshotRepository {
        todo!("Snapshot repository not yet implemented")
    }
    
    fn events(&self) -> &dyn EventRepository {
        todo!("Event repository not yet implemented")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    
    async fn create_test_repo() -> SqliteRepository {
        let temp_dir = tempdir().unwrap();
        let db_path = temp_dir.path().join("test.db");
        let database_url = format!("sqlite://{}?mode=rwc", db_path.display());
        
        SqliteRepository::new(&database_url).await.unwrap()
    }
    
    #[tokio::test]
    async fn test_target_repository_crud() {
        let repo = create_test_repo().await;
        let target_repo = repo.targets();
        
        // Create a test target
        let target = Target::new("example.com".to_string());
        let target_id = target.id;
        
        // Test create
        target_repo.create(&target).await.unwrap();
        
        // Test get by id
        let retrieved = target_repo.get_by_id(target_id).await.unwrap();
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().domain, "example.com");
        
        // Test get by domain
        let retrieved = target_repo.get_by_domain("example.com").await.unwrap();
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().id, target_id);
        
        // Test list all
        let all_targets = target_repo.list_all().await.unwrap();
        assert_eq!(all_targets.len(), 1);
        
        // Test count
        let count = target_repo.count().await.unwrap();
        assert_eq!(count, 1);
        
        // Test update
        let mut updated_target = target.clone();
        updated_target.ip_address = Some("192.168.1.1".to_string());
        updated_target.updated_at = Utc::now();
        target_repo.update(&updated_target).await.unwrap();
        
        let retrieved = target_repo.get_by_id(target_id).await.unwrap().unwrap();
        assert_eq!(retrieved.ip_address, Some("192.168.1.1".to_string()));
        
        // Test delete
        target_repo.delete(target_id).await.unwrap();
        let retrieved = target_repo.get_by_id(target_id).await.unwrap();
        assert!(retrieved.is_none());
    }
    
    #[tokio::test]
    async fn test_target_repository_active_filters() {
        let repo = create_test_repo().await;
        let target_repo = repo.targets();
        
        // Create active and paused targets
        let mut active_target = Target::new("active.com".to_string());
        active_target.status = TargetStatus::Active;
        
        let mut paused_target = Target::new("paused.com".to_string());
        paused_target.status = TargetStatus::Paused;
        
        target_repo.create(&active_target).await.unwrap();
        target_repo.create(&paused_target).await.unwrap();
        
        // Test list active
        let active_targets = target_repo.list_active().await.unwrap();
        assert_eq!(active_targets.len(), 1);
        assert_eq!(active_targets[0].domain, "active.com");
        
        // Test list due for scan (should include the active target since it's never been scanned)
        let due_targets = target_repo.list_due_for_scan().await.unwrap();
        assert_eq!(due_targets.len(), 1);
        assert_eq!(due_targets[0].domain, "active.com");
    }
}
