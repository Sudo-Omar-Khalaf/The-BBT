//! Core business logic modules for the reconnaissance automation system
//! 
//! This module contains the core functionality including:
//! - Audit logging for all operations
//! - Historic diff analysis
//! - Scoring and prioritization
//! - Event suppression and filtering
//! - Data retention policies
//! - Diff engine for change detection
//! - Scheduling and orchestration
//! - Secret detection

pub mod audit;
pub mod historic_diff;
pub mod scoring;
pub mod suppression;
pub mod retention;
pub mod diff;
pub mod scheduler;
pub mod secrets;
pub mod artifacts;
pub mod rate_limit;
pub mod retention_purge;

// Re-export commonly used types
pub use audit::{AuditLogger, AuditOperation, AuditOutcome, AuditConfig, AuditEntry};
pub use historic_diff::{
    HistoricDiffAnalyzer, HistoricDiffConfig, HistoricDiffResult, 
    HistoricDifference, ChangeType, TrendAnalysis
};
pub use scoring::{
    EventScorer, ScoringConfig, ScoringResult, ConfidenceFactors, SeverityFactors,
    ConfidenceBreakdown, SeverityBreakdown
};
pub use suppression::{
    EventSuppressor, SuppressionConfig, SuppressionCheck, SuppressedEvent, 
    SuppressionReason, SuppressionStatus, EventFingerprint, SuppressionSummary
};
pub use retention::{
    RetentionManager, RetentionConfig, RetentionPolicy, RetentionItem, 
    RetentionCheck, PurgeResult, DataType, RetentionSummary
};
pub use diff::{
    DiffEngine, SnapshotDiff, ChangeType as DiffChangeType, DiffSeverity, DiffConfig
};
pub use scheduler::{
    Scheduler, SchedulerConfig, ScheduledTask, ScanType, RunningScan, SchedulerStats
};
pub use secrets::{
    SecretDetector, SecretDetectionConfig, DetectedSecret, DetectionMethod, 
    SecretSeverity, SecretScanResult
};
pub use rate_limit::{
    RateLimitManager, RateLimitConfig, RateLimitType, RateLimitResult, 
    RateLimitStats, PortScanLimit, HttpRequestLimit, DnsQueryLimit
};
pub use retention_purge::{
    RetentionPurgeJob, PurgeJobConfig, PurgeStats, PurgeCandidates
};
