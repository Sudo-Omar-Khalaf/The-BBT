//! Persistence layer for data storage and retrieval
//!
//! This module provides:
//! - Repository traits and implementations
//! - Database connection management
//! - Migration handling
//! - Multiple backend support (SQLite, PostgreSQL)

pub mod sqlite;

#[cfg(feature = "postgres")]
pub mod postgres;

// Re-export commonly used types
pub use sqlite::{
    SqliteRepository, SqliteTargetRepository,
    RepositoryError, RepositoryResult
};

#[cfg(feature = "postgres")]
pub use postgres::{
    PostgresRepository, PostgresTargetRepository
};

// Re-export trait definitions
pub use sqlite::{
    Repository, TargetRepository, ConsentRepository, 
    SnapshotRepository, EventRepository
};
