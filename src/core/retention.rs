//! Data retention and purge system for managing lifecycle of artifacts and records
//!
//! Implements the retention policies defined in the specification:
//! - Raw output files: 30 days (configurable)
//! - Metadata records: 90 days (configurable)  
//! - Compressed archives: 1 year
//! - Events: 1 year minimum, 2 years for critical
//! - Audit logs: 7 years (compliance requirement)
//! - Notifications: 30 days delivery records, 90 days failed notifications

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::fmt;
use thiserror::Error;
use tracing::{debug, info, error};
use uuid::Uuid;

/// Errors that can occur in the retention system
#[derive(Debug, Error)]
pub enum RetentionError {
    #[error("Invalid retention policy: {0}")]
    InvalidPolicy(String),
    #[error("File operation failed: {0}")]
    FileOperation(String),
    #[error("Policy not found for type: {0}")]
    PolicyNotFound(String),
    #[error("Retention check failed: {0}")]
    CheckFailed(String),
    #[error("Purge operation failed: {0}")]
    PurgeFailed(String),
}

/// Types of data that have retention policies
#[derive(Debug, Clone, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub enum DataType {
    /// Raw tool output files
    RawOutput,
    /// Snapshot metadata records
    SnapshotMetadata,
    /// Compressed archive files
    CompressedArchive,
    /// Event records (low severity)
    EventLow,
    /// Event records (medium severity)  
    EventMedium,
    /// Event records (high severity)
    EventHigh,
    /// Event records (critical severity)
    EventCritical,
    /// Acknowledged event records
    EventAcknowledged,
    /// Audit log entries
    AuditLog,
    /// Notification delivery records
    NotificationDelivery,
    /// Failed notification records
    NotificationFailed,
    /// Screenshots and artifacts
    Screenshot,
    /// Configuration backups
    ConfigBackup,
}

impl fmt::Display for DataType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let display_name = match self {
            DataType::RawOutput => "Raw Output",
            DataType::SnapshotMetadata => "Snapshot Metadata",
            DataType::CompressedArchive => "Compressed Archive",
            DataType::EventLow => "Low Severity Event",
            DataType::EventMedium => "Medium Severity Event",
            DataType::EventHigh => "High Severity Event",
            DataType::EventCritical => "Critical Severity Event",
            DataType::EventAcknowledged => "Acknowledged Event",
            DataType::AuditLog => "Audit Log",
            DataType::NotificationDelivery => "Notification Delivery",
            DataType::NotificationFailed => "Failed Notification",
            DataType::Screenshot => "Screenshot",
            DataType::ConfigBackup => "Config Backup",
        };
        write!(f, "{}", display_name)
    }
}

/// Retention policy for a specific data type
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// Data type this policy applies to
    pub data_type: DataType,
    /// How long to retain the data
    pub retention_duration: Duration,
    /// Whether to archive before deletion
    pub archive_before_delete: bool,
    /// Path for archives (if applicable)
    pub archive_path: Option<PathBuf>,
    /// Whether this policy can be overridden
    pub allow_override: bool,
    /// Minimum retention duration (cannot be reduced below this)
    pub minimum_duration: Option<Duration>,
}

/// Configuration for the retention system
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionConfig {
    /// All retention policies by data type
    pub policies: HashMap<DataType, RetentionPolicy>,
    /// Whether to run in dry-run mode (no actual deletion)
    pub dry_run: bool,
    /// Batch size for processing expired items
    pub batch_size: usize,
    /// Grace period before actual deletion
    pub grace_period: Duration,
    /// Whether to verify checksums before deletion
    pub verify_checksums: bool,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        let mut policies = HashMap::new();

        // Raw output files: 30 days
        policies.insert(DataType::RawOutput, RetentionPolicy {
            data_type: DataType::RawOutput,
            retention_duration: Duration::days(30),
            archive_before_delete: false,
            archive_path: None,
            allow_override: true,
            minimum_duration: Some(Duration::days(7)),
        });

        // Snapshot metadata: 90 days
        policies.insert(DataType::SnapshotMetadata, RetentionPolicy {
            data_type: DataType::SnapshotMetadata,
            retention_duration: Duration::days(90),
            archive_before_delete: true,
            archive_path: Some(PathBuf::from("archives/snapshots")),
            allow_override: true,
            minimum_duration: Some(Duration::days(30)),
        });

        // Compressed archives: 1 year
        policies.insert(DataType::CompressedArchive, RetentionPolicy {
            data_type: DataType::CompressedArchive,
            retention_duration: Duration::days(365),
            archive_before_delete: false,
            archive_path: None,
            allow_override: true,
            minimum_duration: Some(Duration::days(90)),
        });

        // Events by severity
        policies.insert(DataType::EventLow, RetentionPolicy {
            data_type: DataType::EventLow,
            retention_duration: Duration::days(365),
            archive_before_delete: true,
            archive_path: Some(PathBuf::from("archives/events")),
            allow_override: true,
            minimum_duration: Some(Duration::days(90)),
        });

        policies.insert(DataType::EventMedium, RetentionPolicy {
            data_type: DataType::EventMedium,
            retention_duration: Duration::days(365),
            archive_before_delete: true,
            archive_path: Some(PathBuf::from("archives/events")),
            allow_override: true,
            minimum_duration: Some(Duration::days(180)),
        });

        policies.insert(DataType::EventHigh, RetentionPolicy {
            data_type: DataType::EventHigh,
            retention_duration: Duration::days(730), // 2 years
            archive_before_delete: true,
            archive_path: Some(PathBuf::from("archives/events")),
            allow_override: true,
            minimum_duration: Some(Duration::days(365)),
        });

        policies.insert(DataType::EventCritical, RetentionPolicy {
            data_type: DataType::EventCritical,
            retention_duration: Duration::days(730), // 2 years
            archive_before_delete: true,
            archive_path: Some(PathBuf::from("archives/events")),
            allow_override: false, // Cannot be overridden
            minimum_duration: Some(Duration::days(730)),
        });

        // Acknowledged events: can be purged after 90 days
        policies.insert(DataType::EventAcknowledged, RetentionPolicy {
            data_type: DataType::EventAcknowledged,
            retention_duration: Duration::days(90),
            archive_before_delete: true,
            archive_path: Some(PathBuf::from("archives/events")),
            allow_override: true,
            minimum_duration: Some(Duration::days(30)),
        });

        // Audit logs: 7 years (compliance)
        policies.insert(DataType::AuditLog, RetentionPolicy {
            data_type: DataType::AuditLog,
            retention_duration: Duration::days(2555), // ~7 years
            archive_before_delete: true,
            archive_path: Some(PathBuf::from("archives/audit")),
            allow_override: false, // Compliance requirement
            minimum_duration: Some(Duration::days(2555)),
        });

        // Notifications
        policies.insert(DataType::NotificationDelivery, RetentionPolicy {
            data_type: DataType::NotificationDelivery,
            retention_duration: Duration::days(30),
            archive_before_delete: false,
            archive_path: None,
            allow_override: true,
            minimum_duration: Some(Duration::days(7)),
        });

        policies.insert(DataType::NotificationFailed, RetentionPolicy {
            data_type: DataType::NotificationFailed,
            retention_duration: Duration::days(90),
            archive_before_delete: true,
            archive_path: Some(PathBuf::from("archives/notifications")),
            allow_override: true,
            minimum_duration: Some(Duration::days(30)),
        });

        // Screenshots: 90 days
        policies.insert(DataType::Screenshot, RetentionPolicy {
            data_type: DataType::Screenshot,
            retention_duration: Duration::days(90),
            archive_before_delete: false,
            archive_path: None,
            allow_override: true,
            minimum_duration: Some(Duration::days(30)),
        });

        // Config backups: 1 year
        policies.insert(DataType::ConfigBackup, RetentionPolicy {
            data_type: DataType::ConfigBackup,
            retention_duration: Duration::days(365),
            archive_before_delete: true,
            archive_path: Some(PathBuf::from("archives/config")),
            allow_override: true,
            minimum_duration: Some(Duration::days(30)),
        });

        Self {
            policies,
            dry_run: false,
            batch_size: 100,
            grace_period: Duration::hours(24),
            verify_checksums: true,
        }
    }
}

/// Item that may be subject to retention policies
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionItem {
    /// Unique identifier for the item
    pub id: Uuid,
    /// Type of data
    pub data_type: DataType,
    /// When the item was created
    pub created_at: DateTime<Utc>,
    /// File path (if applicable)
    pub file_path: Option<PathBuf>,
    /// File size in bytes
    pub file_size: Option<u64>,
    /// Checksum for verification
    pub checksum: Option<String>,
    /// Any custom retention overrides
    pub retention_override: Option<Duration>,
    /// Additional metadata
    pub metadata: HashMap<String, String>,
}

/// Result of a retention check
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionCheck {
    /// Whether the item has expired
    pub is_expired: bool,
    /// When the item expires/expired
    pub expires_at: DateTime<Utc>,
    /// Policy that applies to this item
    pub applicable_policy: DataType,
    /// Whether item should be archived before deletion
    pub should_archive: bool,
    /// Grace period remaining (if any)
    pub grace_period_remaining: Option<Duration>,
}

/// Result of a purge operation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurgeResult {
    /// Number of items processed
    pub items_processed: usize,
    /// Number of items successfully deleted
    pub items_deleted: usize,
    /// Number of items archived
    pub items_archived: usize,
    /// Number of items that failed to delete
    pub items_failed: usize,
    /// Total space freed in bytes
    pub space_freed: u64,
    /// Errors encountered
    pub errors: Vec<String>,
    /// Whether this was a dry run
    pub dry_run: bool,
}

/// Main retention manager
#[derive(Debug)]
pub struct RetentionManager {
    config: RetentionConfig,
}

impl RetentionManager {
    /// Create a new retention manager with default configuration
    pub fn new() -> Self {
        Self {
            config: RetentionConfig::default(),
        }
    }

    /// Create a new retention manager with custom configuration
    pub fn with_config(config: RetentionConfig) -> Self {
        Self { config }
    }

    /// Check if an item has expired according to retention policies
    pub fn check_retention(&self, item: &RetentionItem, current_time: DateTime<Utc>) -> Result<RetentionCheck, RetentionError> {
        let policy = self.config.policies.get(&item.data_type)
            .ok_or_else(|| RetentionError::PolicyNotFound(format!("{:?}", item.data_type)))?;

        // Use override if present and allowed
        let retention_duration = if let Some(override_duration) = item.retention_override {
            if policy.allow_override {
                // Ensure override respects minimum duration
                if let Some(min_duration) = policy.minimum_duration {
                    override_duration.max(min_duration)
                } else {
                    override_duration
                }
            } else {
                policy.retention_duration
            }
        } else {
            policy.retention_duration
        };

        let expires_at = item.created_at + retention_duration;
        let grace_expires_at = expires_at + self.config.grace_period;
        
        let is_expired = current_time > grace_expires_at;
        let grace_period_remaining = if current_time > expires_at {
            let remaining = grace_expires_at - current_time;
            if remaining > Duration::zero() {
                Some(remaining)
            } else {
                None
            }
        } else {
            Some(self.config.grace_period)
        };

        Ok(RetentionCheck {
            is_expired,
            expires_at,
            applicable_policy: item.data_type.clone(),
            should_archive: policy.archive_before_delete,
            grace_period_remaining,
        })
    }

    /// Find all items that have expired and can be purged
    pub fn find_expired_items(&self, items: &[RetentionItem], current_time: DateTime<Utc>) -> Result<Vec<(RetentionItem, RetentionCheck)>, RetentionError> {
        let mut expired_items = Vec::new();

        for item in items {
            let check = self.check_retention(item, current_time)?;
            if check.is_expired {
                expired_items.push((item.clone(), check));
            }
        }

        Ok(expired_items)
    }

    /// Perform a dry run of purge operations
    pub fn dry_run_purge(&self, items: &[RetentionItem], current_time: DateTime<Utc>) -> Result<PurgeResult, RetentionError> {
        info!("Starting retention dry run");
        
        let expired_items = self.find_expired_items(items, current_time)?;
        let mut total_size = 0u64;
        let mut archive_count = 0;

        for (item, check) in &expired_items {
            if let Some(size) = item.file_size {
                total_size += size;
            }
            if check.should_archive {
                archive_count += 1;
            }
        }

        Ok(PurgeResult {
            items_processed: expired_items.len(),
            items_deleted: expired_items.len() - archive_count,
            items_archived: archive_count,
            items_failed: 0,
            space_freed: total_size,
            errors: vec![],
            dry_run: true,
        })
    }

    /// Execute actual purge operations (this would interface with storage systems)
    pub fn execute_purge(&self, items: &[RetentionItem], current_time: DateTime<Utc>) -> Result<PurgeResult, RetentionError> {
        if self.config.dry_run {
            return self.dry_run_purge(items, current_time);
        }

        info!("Starting retention purge execution");
        
        let expired_items = self.find_expired_items(items, current_time)?;
        let mut deleted_count = 0;
        let mut archived_count = 0;
        let mut failed_count = 0;
        let mut space_freed = 0u64;
        let mut errors = Vec::new();

        // Process in batches
        for batch in expired_items.chunks(self.config.batch_size) {
            for (item, check) in batch {
                match self.process_expired_item(item, &check) {
                    Ok(size) => {
                        space_freed += size;
                        if check.should_archive {
                            archived_count += 1;
                        } else {
                            deleted_count += 1;
                        }
                    }
                    Err(e) => {
                        failed_count += 1;
                        errors.push(format!("Failed to process {}: {}", item.id, e));
                        error!("Failed to process retention item {}: {}", item.id, e);
                    }
                }
            }
        }

        info!(
            "Retention purge completed: {} deleted, {} archived, {} failed",
            deleted_count, archived_count, failed_count
        );

        Ok(PurgeResult {
            items_processed: expired_items.len(),
            items_deleted: deleted_count,
            items_archived: archived_count,
            items_failed: failed_count,
            space_freed,
            errors,
            dry_run: false,
        })
    }

    /// Process a single expired item
    fn process_expired_item(&self, item: &RetentionItem, check: &RetentionCheck) -> Result<u64, RetentionError> {
        // Verify checksum if required and available
        if self.config.verify_checksums && item.checksum.is_some() && item.file_path.is_some() {
            // In a real implementation, this would verify the file checksum
            debug!("Verifying checksum for {}", item.id);
        }

        let size = item.file_size.unwrap_or(0);

        if check.should_archive {
            // Archive the item
            if let Some(ref archive_path) = self.get_archive_path(&item.data_type) {
                debug!("Archiving {} to {:?}", item.id, archive_path);
                // In a real implementation, this would actually move/compress the file
            }
        } else {
            // Delete the item
            if let Some(ref file_path) = item.file_path {
                debug!("Deleting file {:?} for {}", file_path, item.id);
                // In a real implementation, this would actually delete the file
            }
            debug!("Deleting record for {}", item.id);
            // In a real implementation, this would delete the database record
        }

        Ok(size)
    }

    /// Get archive path for a data type
    fn get_archive_path(&self, data_type: &DataType) -> Option<PathBuf> {
        self.config.policies.get(data_type)
            .and_then(|policy| policy.archive_path.clone())
    }

    /// Update retention policy for a data type
    pub fn update_policy(&mut self, data_type: DataType, policy: RetentionPolicy) -> Result<(), RetentionError> {
        // Validate policy
        if policy.retention_duration <= Duration::zero() {
            return Err(RetentionError::InvalidPolicy(
                "Retention duration must be positive".to_string(),
            ));
        }

        if let Some(min_duration) = policy.minimum_duration {
            if policy.retention_duration < min_duration {
                return Err(RetentionError::InvalidPolicy(
                    "Retention duration cannot be less than minimum".to_string(),
                ));
            }
        }

        let old_policy = self.config.policies.insert(data_type.clone(), policy);
        
        if old_policy.is_some() {
            info!("Updated retention policy for {:?}", data_type);
        } else {
            info!("Added new retention policy for {:?}", data_type);
        }

        Ok(())
    }

    /// Get policy for a data type
    pub fn get_policy(&self, data_type: &DataType) -> Option<&RetentionPolicy> {
        self.config.policies.get(data_type)
    }

    /// Get all policies
    pub fn get_all_policies(&self) -> &HashMap<DataType, RetentionPolicy> {
        &self.config.policies
    }

    /// Generate retention summary
    pub fn generate_summary(&self, items: &[RetentionItem], current_time: DateTime<Utc>) -> Result<RetentionSummary, RetentionError> {
        let mut by_type = HashMap::new();
        let mut total_size = 0u64;
        let mut expired_count = 0;
        let mut expiring_soon_count = 0; // Within 7 days

        for item in items {
            let check = self.check_retention(item, current_time)?;
            
            let type_stats = by_type.entry(item.data_type.clone()).or_insert(TypeSummary {
                data_type: item.data_type.clone(),
                total_items: 0,
                total_size: 0,
                expired_items: 0,
                expiring_soon: 0,
            });

            type_stats.total_items += 1;
            if let Some(size) = item.file_size {
                type_stats.total_size += size;
                total_size += size;
            }

            if check.is_expired {
                type_stats.expired_items += 1;
                expired_count += 1;
            } else if current_time + Duration::days(7) > check.expires_at {
                type_stats.expiring_soon += 1;
                expiring_soon_count += 1;
            }
        }

        Ok(RetentionSummary {
            total_items: items.len(),
            total_size,
            expired_items: expired_count,
            expiring_soon: expiring_soon_count,
            by_type,
            generated_at: current_time,
        })
    }

    /// Get configuration
    pub fn config(&self) -> &RetentionConfig {
        &self.config
    }

    /// Update configuration
    pub fn update_config(&mut self, config: RetentionConfig) -> Result<(), RetentionError> {
        // Validate configuration
        if config.batch_size == 0 {
            return Err(RetentionError::InvalidPolicy(
                "Batch size must be greater than 0".to_string(),
            ));
        }

        if config.grace_period < Duration::zero() {
            return Err(RetentionError::InvalidPolicy(
                "Grace period cannot be negative".to_string(),
            ));
        }

        self.config = config;
        info!("Retention configuration updated");
        Ok(())
    }
}

impl Default for RetentionManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Summary of retention status by data type
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeSummary {
    pub data_type: DataType,
    pub total_items: usize,
    pub total_size: u64,
    pub expired_items: usize,
    pub expiring_soon: usize,
}

/// Overall retention summary
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionSummary {
    pub total_items: usize,
    pub total_size: u64,
    pub expired_items: usize,
    pub expiring_soon: usize,
    pub by_type: HashMap<DataType, TypeSummary>,
    pub generated_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_item(data_type: DataType, age_days: i64) -> RetentionItem {
        RetentionItem {
            id: Uuid::new_v4(),
            data_type,
            created_at: Utc::now() - Duration::days(age_days),
            file_path: Some(PathBuf::from("/tmp/test")),
            file_size: Some(1024),
            checksum: Some("abc123".to_string()),
            retention_override: None,
            metadata: HashMap::new(),
        }
    }

    #[test]
    fn test_retention_manager_creation() {
        let manager = RetentionManager::new();
        assert!(!manager.config.dry_run);
        assert_eq!(manager.config.batch_size, 100);
        assert!(manager.config.policies.contains_key(&DataType::RawOutput));
    }

    #[test]
    fn test_retention_check_not_expired() {
        let manager = RetentionManager::new();
        let item = create_test_item(DataType::RawOutput, 10); // 10 days old
        let current_time = Utc::now();

        let check = manager.check_retention(&item, current_time).unwrap();
        
        assert!(!check.is_expired);
        assert!(check.grace_period_remaining.is_some());
        assert_eq!(check.applicable_policy, DataType::RawOutput);
    }

    #[test]
    fn test_retention_check_expired() {
        let manager = RetentionManager::new();
        let item = create_test_item(DataType::RawOutput, 35); // 35 days old (past 30 + grace)
        let current_time = Utc::now();

        let check = manager.check_retention(&item, current_time).unwrap();
        
        assert!(check.is_expired);
        assert!(check.grace_period_remaining.is_none());
    }

    #[test]
    fn test_retention_check_with_override() {
        let manager = RetentionManager::new();
        let mut item = create_test_item(DataType::RawOutput, 35);
        item.retention_override = Some(Duration::days(40)); // Override to 40 days
        let current_time = Utc::now();

        let check = manager.check_retention(&item, current_time).unwrap();
        
        assert!(!check.is_expired); // Should not be expired with override
    }

    #[test]
    fn test_retention_override_respects_minimum() {
        let manager = RetentionManager::new();
        let mut item = create_test_item(DataType::RawOutput, 5);
        item.retention_override = Some(Duration::days(1)); // Try to override to 1 day
        let current_time = Utc::now();

        let check = manager.check_retention(&item, current_time).unwrap();
        
        // Should use minimum duration (7 days) instead of override
        assert!(!check.is_expired);
        assert!(item.created_at + Duration::days(7) < check.expires_at);
    }

    #[test]
    fn test_find_expired_items() {
        let manager = RetentionManager::new();
        let items = vec![
            create_test_item(DataType::RawOutput, 10),  // Not expired
            create_test_item(DataType::RawOutput, 35),  // Expired
            create_test_item(DataType::SnapshotMetadata, 100), // Expired
            create_test_item(DataType::EventCritical, 100), // Not expired (2 year retention)
        ];
        let current_time = Utc::now();

        let expired = manager.find_expired_items(&items, current_time).unwrap();
        
        assert_eq!(expired.len(), 2); // Only RawOutput and SnapshotMetadata should be expired
    }

    #[test]
    fn test_dry_run_purge() {
        let manager = RetentionManager::new();
        let items = vec![
            create_test_item(DataType::RawOutput, 35),  // Expired
            create_test_item(DataType::SnapshotMetadata, 100), // Expired, should archive
        ];
        let current_time = Utc::now();

        let result = manager.dry_run_purge(&items, current_time).unwrap();
        
        assert_eq!(result.items_processed, 2);
        assert_eq!(result.items_archived, 1); // SnapshotMetadata has archive_before_delete
        assert_eq!(result.items_deleted, 1);   // RawOutput gets deleted
        assert_eq!(result.space_freed, 2048);  // 2 * 1024 bytes
        assert!(result.dry_run);
    }

    #[test]
    fn test_policy_update() {
        let mut manager = RetentionManager::new();
        
        let new_policy = RetentionPolicy {
            data_type: DataType::RawOutput,
            retention_duration: Duration::days(60),
            archive_before_delete: true,
            archive_path: Some(PathBuf::from("/custom/archive")),
            allow_override: true,
            minimum_duration: Some(Duration::days(30)),
        };

        let result = manager.update_policy(DataType::RawOutput, new_policy.clone());
        assert!(result.is_ok());

        let stored_policy = manager.get_policy(&DataType::RawOutput).unwrap();
        assert_eq!(stored_policy.retention_duration, Duration::days(60));
        assert!(stored_policy.archive_before_delete);
    }

    #[test]
    fn test_invalid_policy_update() {
        let mut manager = RetentionManager::new();
        
        let invalid_policy = RetentionPolicy {
            data_type: DataType::RawOutput,
            retention_duration: Duration::days(-1), // Invalid
            archive_before_delete: false,
            archive_path: None,
            allow_override: true,
            minimum_duration: None,
        };

        let result = manager.update_policy(DataType::RawOutput, invalid_policy);
        assert!(result.is_err());
    }

    #[test]
    fn test_retention_summary() {
        let manager = RetentionManager::new();
        let items = vec![
            create_test_item(DataType::RawOutput, 10),  // Not expired
            create_test_item(DataType::RawOutput, 35),  // Expired
            create_test_item(DataType::SnapshotMetadata, 50), // Not expired
            create_test_item(DataType::SnapshotMetadata, 100), // Expired
        ];
        let current_time = Utc::now();

        let summary = manager.generate_summary(&items, current_time).unwrap();
        
        assert_eq!(summary.total_items, 4);
        assert_eq!(summary.total_size, 4096); // 4 * 1024 bytes
        assert_eq!(summary.expired_items, 2);
        assert_eq!(summary.by_type.len(), 2); // Two data types

        let raw_output_stats = summary.by_type.get(&DataType::RawOutput).unwrap();
        assert_eq!(raw_output_stats.total_items, 2);
        assert_eq!(raw_output_stats.expired_items, 1);
    }

    #[test]
    fn test_critical_events_no_override() {
        let manager = RetentionManager::new();
        let mut item = create_test_item(DataType::EventCritical, 100);
        item.retention_override = Some(Duration::days(30)); // Try to reduce retention
        let current_time = Utc::now();

        let check = manager.check_retention(&item, current_time).unwrap();
        
        // Critical events don't allow override, should use policy duration (2 years)
        assert!(!check.is_expired);
        let policy = manager.get_policy(&DataType::EventCritical).unwrap();
        assert!(!policy.allow_override);
    }
}
