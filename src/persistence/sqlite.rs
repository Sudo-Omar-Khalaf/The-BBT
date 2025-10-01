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
    async fn get_for_target(&self, target_id: Uuid) -> RepositoryResult<Vec<Consent>>;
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
    async fn get_latest_for_target(&self, target_id: Uuid, scan_type: &str) -> RepositoryResult<Option<Snapshot>>;
    async fn list_for_target(&self, target_id: Uuid) -> RepositoryResult<Vec<Snapshot>>;
    async fn list_in_date_range(&self, target_id: Uuid, from: DateTime<Utc>, to: DateTime<Utc>) -> RepositoryResult<Vec<Snapshot>>;
    async fn delete(&self, id: Uuid) -> RepositoryResult<()>;
    async fn delete_older_than(&self, cutoff_date: DateTime<Utc>) -> RepositoryResult<i64>;
    async fn delete_old_snapshots(&self, older_than: DateTime<Utc>) -> RepositoryResult<u64>;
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
    async fn create(&self, _target: &Target) -> RepositoryResult<()> {
        // Stub implementation - will be completed later
        todo!("Implement target creation")
    }
    
    async fn get_by_id(&self, _id: Uuid) -> RepositoryResult<Option<Target>> {
        // Stub implementation - will be completed later
        todo!("Implement get target by id")
    }
    
    async fn get_by_domain(&self, _domain: &str) -> RepositoryResult<Option<Target>> {
        // Stub implementation - will be completed later
        todo!("Implement get target by domain")
    }
    
    async fn list_all(&self) -> RepositoryResult<Vec<Target>> {
        // Stub implementation - will be completed later
        todo!("Implement list all targets")
    }
    
    async fn list_active(&self) -> RepositoryResult<Vec<Target>> {
        // Stub implementation - will be completed later
        todo!("Implement list active targets")
    }
    
    async fn list_due_for_scan(&self) -> RepositoryResult<Vec<Target>> {
        // Stub implementation - will be completed later
        todo!("Implement list targets due for scan")
    }
    
    async fn update(&self, _target: &Target) -> RepositoryResult<()> {
        // Stub implementation - will be completed later
        todo!("Implement target update")
    }
    
    async fn delete(&self, _id: Uuid) -> RepositoryResult<()> {
        // Stub implementation - will be completed later
        todo!("Implement target deletion")
    }
    
    async fn count(&self) -> RepositoryResult<i64> {
        // Stub implementation - will be completed later
        todo!("Implement target count")
    }
}

/// SQLite repository implementation
pub struct SqliteRepository {
    pool: Arc<SqlitePool>,
    targets: SqliteTargetRepository,
}

impl SqliteRepository {
    /// Create a new SQLite repository
    pub async fn new(database_url: &str) -> RepositoryResult<Self> {
        let pool = Arc::new(
            SqlitePool::connect(database_url)
                .await
                .map_err(RepositoryError::Connection)?
        );
        
        // Run migrations (stubbed for now)
        // Self::run_migrations(&pool).await?;
        
        let targets = SqliteTargetRepository::new(pool.clone());
        
        Ok(Self {
            pool,
            targets,
        })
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
    
    #[tokio::test]
    async fn test_repository_creation() {
        // Just test that we can create the repository struct
        let database_url = "sqlite::memory:";
        let _repo = SqliteRepository::new(database_url).await;
        // We'll get a connection error since we don't have a real database,
        // but that's expected in this stub implementation
    }
}
