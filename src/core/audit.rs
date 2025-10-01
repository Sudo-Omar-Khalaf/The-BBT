//! Audit logging functionality for tracking all system operations
//! 
//! This module provides comprehensive audit logging capabilities to track:
//! - All CLI commands executed
//! - Target additions/modifications/deletions
//! - Consent grants/revocations
//! - Scan operations and results
//! - Configuration changes
//! - System events and errors
//! 
//! Audit logs are immutable and include cryptographic integrity checks.

use std::collections::HashMap;
use serde::{Deserialize, Serialize};
use chrono::{DateTime, Utc};
use anyhow::Result;
use sha2::Digest;

/// Represents different types of auditable operations
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum AuditOperation {
    /// Target management operations
    TargetAdded { name: String, priority: String },
    TargetModified { name: String, changes: HashMap<String, String> },
    TargetRemoved { name: String },
    
    /// Consent management operations
    ConsentGranted { target: String, scope: String, expires_at: Option<DateTime<Utc>> },
    ConsentRevoked { target: String, scope: String },
    
    /// Scanning operations
    ScanStarted { target: String, scan_type: String },
    ScanCompleted { target: String, scan_type: String, duration_ms: u64 },
    ScanFailed { target: String, scan_type: String, error: String },
    
    /// Event operations
    EventDetected { event_id: String, target: String, severity: String },
    EventAcknowledged { event_id: String, user: Option<String>, comment: Option<String> },
    
    /// Configuration operations
    ConfigLoaded { source: String, checksum: String },
    ConfigValidated { errors: Vec<String> },
    ConfigBackupCreated { backup_path: String },
    ConfigRestored { from_backup: String },
    
    /// System operations
    SystemStarted { version: String },
    SystemShutdown { reason: String },
    
    /// CLI operations
    CliCommand { command: String, args: Vec<String>, user: Option<String> },
    
    /// Error events
    Error { operation: String, error: String },
}

/// Represents the outcome of an audited operation
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum AuditOutcome {
    Success,
    Failure { reason: String },
    Warning { message: String },
}

/// A single audit log entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Unique identifier for this audit entry
    pub id: String,
    
    /// Timestamp when the operation occurred
    pub timestamp: DateTime<Utc>,
    
    /// The operation that was audited
    pub operation: AuditOperation,
    
    /// The outcome of the operation
    pub outcome: AuditOutcome,
    
    /// Optional additional context data
    pub context: HashMap<String, String>,
    
    /// Session ID to correlate related operations
    pub session_id: Option<String>,
    
    /// IP address or hostname where operation originated
    pub source: Option<String>,
    
    /// Cryptographic hash for integrity verification
    pub integrity_hash: String,
}

/// Configuration for the audit logging system
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditConfig {
    /// Whether audit logging is enabled
    pub enabled: bool,
    
    /// Maximum number of audit entries to retain
    pub max_entries: usize,
    
    /// Whether to include sensitive data in audit logs
    pub include_sensitive_data: bool,
    
    /// Whether to validate integrity hashes on startup
    pub validate_integrity_on_startup: bool,
    
    /// Path to the audit log file
    pub log_file_path: Option<String>,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_entries: 10000,
            include_sensitive_data: false,
            validate_integrity_on_startup: true,
            log_file_path: None,
        }
    }
}

/// Main audit logging service
pub struct AuditLogger {
    config: AuditConfig,
    entries: Vec<AuditEntry>,
    session_id: String,
}

impl AuditLogger {
    /// Create a new audit logger with the given configuration
    pub fn new(config: AuditConfig) -> Self {
        Self {
            config,
            entries: Vec::new(),
            session_id: uuid::Uuid::new_v4().to_string(),
        }
    }
    
    /// Log an audit entry
    pub async fn log(
        &mut self,
        operation: AuditOperation,
        outcome: AuditOutcome,
        context: HashMap<String, String>,
        source: Option<String>,
    ) -> Result<String> {
        if !self.config.enabled {
            return Ok(String::new());
        }
        
        let entry_id = uuid::Uuid::new_v4().to_string();
        let timestamp = Utc::now();
        
        // Create integrity hash
        let integrity_data = format!(
            "{}:{}:{}:{}:{}",
            entry_id,
            timestamp.timestamp(),
            serde_json::to_string(&operation)?,
            serde_json::to_string(&outcome)?,
            serde_json::to_string(&context)?
        );
        let integrity_hash = format!("{:x}", sha2::Sha256::digest(integrity_data.as_bytes()));
        
        let entry = AuditEntry {
            id: entry_id.clone(),
            timestamp,
            operation,
            outcome,
            context,
            session_id: Some(self.session_id.clone()),
            source,
            integrity_hash,
        };
        
        self.entries.push(entry);
        
        // Enforce retention limits
        if self.entries.len() > self.config.max_entries {
            self.entries.remove(0);
        }
        
        // TODO: Write to persistent storage if configured
        if let Some(log_file) = &self.config.log_file_path {
            self.write_to_file(log_file, &self.entries.last().unwrap()).await?;
        }
        
        Ok(entry_id)
    }
    
    /// Get all audit entries (for testing and export)
    pub fn get_entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    
    /// Get audit entries for a specific operation type
    pub fn get_entries_by_operation(&self, operation_filter: &str) -> Vec<&AuditEntry> {
        self.entries
            .iter()
            .filter(|entry| {
                match &entry.operation {
                    AuditOperation::TargetAdded { .. } => operation_filter == "target_added",
                    AuditOperation::TargetModified { .. } => operation_filter == "target_modified",
                    AuditOperation::TargetRemoved { .. } => operation_filter == "target_removed",
                    AuditOperation::ConsentGranted { .. } => operation_filter == "consent_granted",
                    AuditOperation::ConsentRevoked { .. } => operation_filter == "consent_revoked",
                    AuditOperation::ScanStarted { .. } => operation_filter == "scan_started",
                    AuditOperation::ScanCompleted { .. } => operation_filter == "scan_completed",
                    AuditOperation::ScanFailed { .. } => operation_filter == "scan_failed",
                    AuditOperation::EventDetected { .. } => operation_filter == "event_detected",
                    AuditOperation::EventAcknowledged { .. } => operation_filter == "event_acknowledged",
                    AuditOperation::ConfigLoaded { .. } => operation_filter == "config_loaded",
                    AuditOperation::ConfigValidated { .. } => operation_filter == "config_validated",
                    AuditOperation::ConfigBackupCreated { .. } => operation_filter == "config_backup_created",
                    AuditOperation::ConfigRestored { .. } => operation_filter == "config_restored",
                    AuditOperation::SystemStarted { .. } => operation_filter == "system_started",
                    AuditOperation::SystemShutdown { .. } => operation_filter == "system_shutdown",
                    AuditOperation::CliCommand { .. } => operation_filter == "cli_command",
                    AuditOperation::Error { .. } => operation_filter == "error",
                }
            })
            .collect()
    }
    
    /// Validate integrity of all audit entries
    pub fn validate_integrity(&self) -> Result<Vec<String>> {
        let mut integrity_errors = Vec::new();
        
        for entry in &self.entries {
            let integrity_data = format!(
                "{}:{}:{}:{}:{}",
                entry.id,
                entry.timestamp.timestamp(),
                serde_json::to_string(&entry.operation)?,
                serde_json::to_string(&entry.outcome)?,
                serde_json::to_string(&entry.context)?
            );
            let computed_hash = format!("{:x}", sha2::Sha256::digest(integrity_data.as_bytes()));
            
            if computed_hash != entry.integrity_hash {
                integrity_errors.push(format!(
                    "Integrity check failed for audit entry {}: expected {}, got {}",
                    entry.id, entry.integrity_hash, computed_hash
                ));
            }
        }
        
        Ok(integrity_errors)
    }
    
    /// Export audit entries as JSON
    pub fn export_as_json(&self) -> Result<String> {
        serde_json::to_string_pretty(&self.entries).map_err(Into::into)
    }
    
    /// Clear all audit entries (for testing only)
    #[cfg(test)]
    pub fn clear(&mut self) {
        self.entries.clear();
    }
    
    /// Write an audit entry to file
    async fn write_to_file(&self, file_path: &str, entry: &AuditEntry) -> Result<()> {
        use tokio::fs::OpenOptions;
        use tokio::io::AsyncWriteExt;
        
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(file_path)
            .await?;
        
        let line = format!("{}\n", serde_json::to_string(entry)?);
        file.write_all(line.as_bytes()).await?;
        file.flush().await?;
        
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[tokio::test]
    async fn test_audit_logger_basic_functionality() {
        let config = AuditConfig::default();
        let mut logger = AuditLogger::new(config);
        
        let operation = AuditOperation::TargetAdded {
            name: "example.com".to_string(),
            priority: "high".to_string(),
        };
        let outcome = AuditOutcome::Success;
        let context = HashMap::new();
        
        let entry_id = logger.log(operation, outcome, context, None).await.unwrap();
        assert!(!entry_id.is_empty());
        
        let entries = logger.get_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, entry_id);
    }
    
    #[tokio::test]
    async fn test_audit_logger_integrity_validation() {
        let config = AuditConfig::default();
        let mut logger = AuditLogger::new(config);
        
        let operation = AuditOperation::TargetAdded {
            name: "example.com".to_string(),
            priority: "high".to_string(),
        };
        let outcome = AuditOutcome::Success;
        let context = HashMap::new();
        
        logger.log(operation, outcome, context, None).await.unwrap();
        
        // Validate integrity
        let errors = logger.validate_integrity().unwrap();
        assert!(errors.is_empty());
    }
    
    #[tokio::test]
    async fn test_audit_logger_filtering() {
        let config = AuditConfig::default();
        let mut logger = AuditLogger::new(config);
        
        // Add different types of operations
        logger.log(
            AuditOperation::TargetAdded {
                name: "example.com".to_string(),
                priority: "high".to_string(),
            },
            AuditOutcome::Success,
            HashMap::new(),
            None,
        ).await.unwrap();
        
        logger.log(
            AuditOperation::ScanStarted {
                target: "example.com".to_string(),
                scan_type: "passive".to_string(),
            },
            AuditOutcome::Success,
            HashMap::new(),
            None,
        ).await.unwrap();
        
        // Filter by operation type
        let target_entries = logger.get_entries_by_operation("target_added");
        assert_eq!(target_entries.len(), 1);
        
        let scan_entries = logger.get_entries_by_operation("scan_started");
        assert_eq!(scan_entries.len(), 1);
    }
}
