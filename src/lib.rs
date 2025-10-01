//! reconbot - CLI-first recon automation and change detection
//!
//! This crate provides a command-line tool for continuous reconnaissance
//! automation with intelligent change detection and low-noise alerting.

pub mod models;
pub mod core;
pub mod config;
pub mod persistence;
pub mod notify;
pub mod ingest;
pub mod utils;

// Re-export common types
pub use models::{
    Target, Consent, Snapshot, Event, Notification,
    Priority, TargetStatus, ConsentScope, EventType, Severity,
};

pub use core::{
    AuditLogger, AuditOperation, AuditOutcome, AuditConfig, AuditEntry,
    HistoricDiffAnalyzer, HistoricDiffConfig, HistoricDiffResult,
};

pub use config::{
    ConfigFailSafe, ConfigBackup, ConfigValidation, ConfigError,
};
