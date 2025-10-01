//! Configuration fail-safe mechanisms to ensure system reliability
//! 
//! This module provides robust configuration handling including:
//! - Automatic detection of corrupted configuration files
//! - Fallback to safe default values
//! - Configuration backup and restoration
//! - Runtime validation and correction
//! - Emergency recovery procedures

use std::path::{Path, PathBuf};
use serde::{Deserialize, Serialize};
use chrono::{DateTime, Utc};
use anyhow::{Result, anyhow};
use tokio::fs;
use sha2::Digest;

/// Configuration fail-safe manager
pub struct ConfigFailSafe {
    /// Path to the primary configuration file
    config_path: PathBuf,
    
    /// Path to the backup directory
    backup_dir: PathBuf,
    
    /// Maximum number of backups to retain
    max_backups: usize,
    
    /// Safe defaults to use when config is corrupted
    safe_defaults: AppConfig,
}

/// Main application configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    /// Database configuration
    pub database: DatabaseConfig,
    
    /// Notification configuration
    pub notification: NotificationConfig,
    
    /// Scanning configuration
    pub scanning: ScanningConfig,
    
    /// Security configuration
    pub security: SecurityConfig,
    
    /// Retention configuration
    pub retention: RetentionConfig,
}

/// Database configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseConfig {
    /// Database URL
    pub url: String,
    
    /// Connection pool size
    pub pool_size: u32,
    
    /// Connection timeout in seconds
    pub timeout_seconds: u64,
    
    /// Whether to enable connection encryption
    pub encrypt: bool,
}

/// Notification configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationConfig {
    /// Whether notifications are enabled
    pub enabled: bool,
    
    /// Telegram bot token
    pub telegram_bot_token: Option<String>,
    
    /// Telegram chat ID
    pub chat_id: Option<i64>,
    
    /// Notification rate limit (per hour)
    pub rate_limit_per_hour: u32,
    
    /// Minimum severity for notifications
    pub min_severity: String,
}

/// Scanning configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanningConfig {
    /// Maximum concurrent scans
    pub max_threads: u32,
    
    /// Default scan timeout in seconds
    pub timeout_seconds: u64,
    
    /// Passive scan interval in minutes
    pub passive_interval_minutes: u64,
    
    /// Active scan interval in hours
    pub active_interval_hours: u64,
    
    /// User agent for HTTP requests
    pub user_agent: String,
}

/// Security configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// Enable rate limiting
    pub enable_rate_limiting: bool,
    
    /// Maximum API requests per minute
    pub max_requests_per_minute: u32,
    
    /// Enable audit logging
    pub enable_audit_logging: bool,
    
    /// Encrypt sensitive data at rest
    pub encrypt_at_rest: bool,
}

/// Retention configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionConfig {
    /// Snapshot retention period in days
    pub snapshot_retention_days: u32,
    
    /// Event retention period in days
    pub event_retention_days: u32,
    
    /// Audit log retention period in days
    pub audit_retention_days: u32,
    
    /// Automatic cleanup enabled
    pub auto_cleanup: bool,
}

/// Configuration backup metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigBackup {
    /// Backup identifier
    pub id: String,
    
    /// Timestamp when backup was created
    pub created_at: DateTime<Utc>,
    
    /// Path to the backup file
    pub backup_path: PathBuf,
    
    /// SHA-256 hash of the backed up configuration
    pub config_hash: String,
    
    /// Reason for the backup
    pub reason: String,
    
    /// Size of the backup file in bytes
    pub file_size: u64,
}

/// Configuration validation result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigValidation {
    /// Whether the configuration is valid
    pub is_valid: bool,
    
    /// List of validation errors
    pub errors: Vec<ConfigError>,
    
    /// List of validation warnings
    pub warnings: Vec<String>,
    
    /// Configuration checksum
    pub checksum: String,
    
    /// Timestamp when validation was performed
    pub validated_at: DateTime<Utc>,
}

/// Configuration error details
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigError {
    /// Error category
    pub category: ErrorCategory,
    
    /// Field that has the error
    pub field: String,
    
    /// Error message
    pub message: String,
    
    /// Suggested fix
    pub suggested_fix: Option<String>,
    
    /// Error severity
    pub severity: ErrorSeverity,
}

/// Configuration error categories
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ErrorCategory {
    Syntax,
    Validation,
    Security,
    Performance,
    Compatibility,
}

/// Error severity levels
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ErrorSeverity {
    Critical,
    High,
    Medium,
    Low,
}

impl ConfigFailSafe {
    /// Create a new config fail-safe manager
    pub fn new<P: AsRef<Path>>(config_path: P, backup_dir: P) -> Self {
        Self {
            config_path: config_path.as_ref().to_path_buf(),
            backup_dir: backup_dir.as_ref().to_path_buf(),
            max_backups: 10,
            safe_defaults: Self::create_safe_defaults(),
        }
    }
    
    /// Load configuration with fail-safe fallback
    pub async fn load_config(&self) -> Result<(AppConfig, ConfigValidation)> {
        // Try to load the configuration file
        match self.try_load_config().await {
            Ok((config, validation)) => {
                if validation.is_valid {
                    Ok((config, validation))
                } else {
                    // Config exists but has validation errors
                    println!("Configuration has validation errors, creating backup and using safe defaults");
                    self.create_backup("validation_errors").await?;
                    Ok((self.safe_defaults.clone(), validation))
                }
            }
            Err(e) => {
                println!("Failed to load configuration: {}. Using safe defaults.", e);
                let validation = ConfigValidation {
                    is_valid: false,
                    errors: vec![ConfigError {
                        category: ErrorCategory::Syntax,
                        field: "config_file".to_string(),
                        message: format!("Failed to load config file: {}", e),
                        suggested_fix: Some("Check file permissions and syntax".to_string()),
                        severity: ErrorSeverity::Critical,
                    }],
                    warnings: vec!["Using safe default configuration".to_string()],
                    checksum: "defaults".to_string(),
                    validated_at: Utc::now(),
                };
                Ok((self.safe_defaults.clone(), validation))
            }
        }
    }
    
    /// Try to load configuration from file
    async fn try_load_config(&self) -> Result<(AppConfig, ConfigValidation)> {
        let content = fs::read_to_string(&self.config_path).await?;
        let config: AppConfig = toml::from_str(&content)?;
        let validation = self.validate_config(&config).await?;
        Ok((config, validation))
    }
    
    /// Validate configuration
    pub async fn validate_config(&self, config: &AppConfig) -> Result<ConfigValidation> {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        
        // Validate database configuration
        self.validate_database_config(&config.database, &mut errors, &mut warnings);
        
        // Validate notification configuration
        self.validate_notification_config(&config.notification, &mut errors, &mut warnings);
        
        // Validate scanning configuration
        self.validate_scanning_config(&config.scanning, &mut errors, &mut warnings);
        
        // Validate security configuration
        self.validate_security_config(&config.security, &mut errors, &mut warnings);
        
        // Validate retention configuration
        self.validate_retention_config(&config.retention, &mut errors, &mut warnings);
        
        let is_valid = errors.iter().all(|e| e.severity != ErrorSeverity::Critical);
        let checksum = self.calculate_config_checksum(config)?;
        
        Ok(ConfigValidation {
            is_valid,
            errors,
            warnings,
            checksum,
            validated_at: Utc::now(),
        })
    }
    
    /// Create a backup of the current configuration
    pub async fn create_backup(&self, reason: &str) -> Result<ConfigBackup> {
        // Ensure backup directory exists
        fs::create_dir_all(&self.backup_dir).await?;
        
        // Read current config
        let content = match fs::read_to_string(&self.config_path).await {
            Ok(content) => content,
            Err(_) => {
                // If config doesn't exist, backup the defaults
                toml::to_string_pretty(&self.safe_defaults)?
            }
        };
        
        let backup_id = uuid::Uuid::new_v4().to_string();
        let backup_filename = format!("config_backup_{}_{}.toml", 
                                     Utc::now().format("%Y%m%d_%H%M%S"), 
                                     &backup_id[..8]);
        let backup_path = self.backup_dir.join(backup_filename);
        
        // Write backup file
        fs::write(&backup_path, &content).await?;
        
        let file_size = fs::metadata(&backup_path).await?.len();
        let config_hash = format!("{:x}", sha2::Sha256::digest(content.as_bytes()));
        
        let backup = ConfigBackup {
            id: backup_id,
            created_at: Utc::now(),
            backup_path,
            config_hash,
            reason: reason.to_string(),
            file_size,
        };
        
        // Clean up old backups
        self.cleanup_old_backups().await?;
        
        Ok(backup)
    }
    
    /// Restore configuration from backup
    pub async fn restore_from_backup(&self, backup: &ConfigBackup) -> Result<()> {
        // Verify backup file exists and integrity
        if !backup.backup_path.exists() {
            return Err(anyhow!("Backup file not found: {:?}", backup.backup_path));
        }
        
        let content = fs::read_to_string(&backup.backup_path).await?;
        let actual_hash = format!("{:x}", sha2::Sha256::digest(content.as_bytes()));
        
        if actual_hash != backup.config_hash {
            return Err(anyhow!("Backup integrity check failed"));
        }
        
        // Create backup of current config before restore
        self.create_backup("pre_restore").await?;
        
        // Restore the configuration
        fs::write(&self.config_path, content).await?;
        
        Ok(())
    }
    
    /// Get list of available backups
    pub async fn list_backups(&self) -> Result<Vec<ConfigBackup>> {
        let mut backups = Vec::new();
        
        if !self.backup_dir.exists() {
            return Ok(backups);
        }
        
        let mut entries = fs::read_dir(&self.backup_dir).await?;
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            if path.extension().map_or(false, |ext| ext == "toml") {
                if let Some(filename) = path.file_name().and_then(|n| n.to_str()) {
                    if filename.starts_with("config_backup_") {
                        // Parse backup metadata from filename
                        if let Some(backup) = self.parse_backup_from_path(&path).await? {
                            backups.push(backup);
                        }
                    }
                }
            }
        }
        
        // Sort by creation time (newest first)
        backups.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        
        Ok(backups)
    }
    
    /// Write safe defaults to config file
    pub async fn write_safe_defaults(&self) -> Result<()> {
        let content = toml::to_string_pretty(&self.safe_defaults)?;
        fs::write(&self.config_path, content).await?;
        Ok(())
    }
    
    /// Create safe default configuration
    fn create_safe_defaults() -> AppConfig {
        AppConfig {
            database: DatabaseConfig {
                url: "sqlite://data/reconbot.db".to_string(),
                pool_size: 5,
                timeout_seconds: 30,
                encrypt: false,
            },
            notification: NotificationConfig {
                enabled: false,
                telegram_bot_token: None,
                chat_id: None,
                rate_limit_per_hour: 10,
                min_severity: "medium".to_string(),
            },
            scanning: ScanningConfig {
                max_threads: 4,
                timeout_seconds: 60,
                passive_interval_minutes: 60,
                active_interval_hours: 24,
                user_agent: "reconbot/1.0".to_string(),
            },
            security: SecurityConfig {
                enable_rate_limiting: true,
                max_requests_per_minute: 60,
                enable_audit_logging: true,
                encrypt_at_rest: false,
            },
            retention: RetentionConfig {
                snapshot_retention_days: 90,
                event_retention_days: 365,
                audit_retention_days: 90,
                auto_cleanup: true,
            },
        }
    }
    
    /// Validate database configuration
    fn validate_database_config(
        &self,
        config: &DatabaseConfig,
        errors: &mut Vec<ConfigError>,
        warnings: &mut Vec<String>,
    ) {
        // Validate database URL
        if config.url.is_empty() {
            errors.push(ConfigError {
                category: ErrorCategory::Validation,
                field: "database.url".to_string(),
                message: "Database URL cannot be empty".to_string(),
                suggested_fix: Some("Provide a valid database URL".to_string()),
                severity: ErrorSeverity::Critical,
            });
        }
        
        // Validate pool size
        if config.pool_size == 0 {
            errors.push(ConfigError {
                category: ErrorCategory::Performance,
                field: "database.pool_size".to_string(),
                message: "Pool size cannot be zero".to_string(),
                suggested_fix: Some("Set pool_size to at least 1".to_string()),
                severity: ErrorSeverity::High,
            });
        } else if config.pool_size > 100 {
            warnings.push("Very large database pool size may consume excessive resources".to_string());
        }
        
        // Validate timeout
        if config.timeout_seconds == 0 {
            errors.push(ConfigError {
                category: ErrorCategory::Performance,
                field: "database.timeout_seconds".to_string(),
                message: "Timeout cannot be zero".to_string(),
                suggested_fix: Some("Set timeout_seconds to at least 5".to_string()),
                severity: ErrorSeverity::Medium,
            });
        }
    }
    
    /// Validate notification configuration
    fn validate_notification_config(
        &self,
        config: &NotificationConfig,
        errors: &mut Vec<ConfigError>,
        _warnings: &mut Vec<String>,
    ) {
        if config.enabled {
            if config.telegram_bot_token.is_none() || config.telegram_bot_token.as_ref().unwrap().is_empty() {
                errors.push(ConfigError {
                    category: ErrorCategory::Validation,
                    field: "notification.telegram_bot_token".to_string(),
                    message: "Telegram bot token required when notifications enabled".to_string(),
                    suggested_fix: Some("Provide a valid bot token or disable notifications".to_string()),
                    severity: ErrorSeverity::High,
                });
            }
            
            if config.chat_id.is_none() {
                errors.push(ConfigError {
                    category: ErrorCategory::Validation,
                    field: "notification.chat_id".to_string(),
                    message: "Chat ID required when notifications enabled".to_string(),
                    suggested_fix: Some("Provide a valid chat ID".to_string()),
                    severity: ErrorSeverity::High,
                });
            }
        }
    }
    
    /// Validate scanning configuration
    fn validate_scanning_config(
        &self,
        config: &ScanningConfig,
        errors: &mut Vec<ConfigError>,
        warnings: &mut Vec<String>,
    ) {
        if config.max_threads == 0 {
            errors.push(ConfigError {
                category: ErrorCategory::Performance,
                field: "scanning.max_threads".to_string(),
                message: "Max threads cannot be zero".to_string(),
                suggested_fix: Some("Set max_threads to at least 1".to_string()),
                severity: ErrorSeverity::Medium,
            });
        } else if config.max_threads > 50 {
            warnings.push("Very high thread count may overwhelm target systems".to_string());
        }
        
        if config.timeout_seconds == 0 {
            errors.push(ConfigError {
                category: ErrorCategory::Performance,
                field: "scanning.timeout_seconds".to_string(),
                message: "Timeout cannot be zero".to_string(),
                suggested_fix: Some("Set timeout_seconds to at least 5".to_string()),
                severity: ErrorSeverity::Medium,
            });
        }
    }
    
    /// Validate security configuration
    fn validate_security_config(
        &self,
        _config: &SecurityConfig,
        _errors: &mut Vec<ConfigError>,
        _warnings: &mut Vec<String>,
    ) {
        // Security validation logic would go here
    }
    
    /// Validate retention configuration
    fn validate_retention_config(
        &self,
        config: &RetentionConfig,
        _errors: &mut Vec<ConfigError>,
        warnings: &mut Vec<String>,
    ) {
        if config.snapshot_retention_days < 7 {
            warnings.push("Very short snapshot retention may limit historic analysis".to_string());
        }
        
        if config.event_retention_days < 30 {
            warnings.push("Short event retention may limit incident investigation".to_string());
        }
    }
    
    /// Calculate configuration checksum
    fn calculate_config_checksum(&self, config: &AppConfig) -> Result<String> {
        let serialized = serde_json::to_string(config)?;
        let hash = sha2::Sha256::digest(serialized.as_bytes());
        Ok(format!("{:x}", hash))
    }
    
    /// Parse backup metadata from file path
    async fn parse_backup_from_path(&self, path: &Path) -> Result<Option<ConfigBackup>> {
        let metadata = fs::metadata(path).await?;
        let content = fs::read_to_string(path).await?;
        let config_hash = format!("{:x}", sha2::Sha256::digest(content.as_bytes()));
        
        // Extract timestamp from filename if possible
        let created_at = metadata.created()
            .map(|time| DateTime::<Utc>::from(time))
            .unwrap_or_else(|_| Utc::now());
        
        Ok(Some(ConfigBackup {
            id: uuid::Uuid::new_v4().to_string(),
            created_at,
            backup_path: path.to_path_buf(),
            config_hash,
            reason: "discovered".to_string(),
            file_size: metadata.len(),
        }))
    }
    
    /// Clean up old backups
    async fn cleanup_old_backups(&self) -> Result<()> {
        let backups = self.list_backups().await?;
        
        if backups.len() > self.max_backups {
            let to_remove = &backups[self.max_backups..];
            for backup in to_remove {
                if backup.backup_path.exists() {
                    fs::remove_file(&backup.backup_path).await?;
                }
            }
        }
        
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    
    #[tokio::test]
    async fn test_config_fail_safe_safe_defaults() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("config.toml");
        let backup_dir = temp_dir.path().join("backups");
        
        let fail_safe = ConfigFailSafe::new(&config_path, &backup_dir);
        
        // Try to load config when file doesn't exist
        let (config, validation) = fail_safe.load_config().await.unwrap();
        
        // Should use safe defaults
        assert!(!validation.is_valid); // Because file doesn't exist
        assert_eq!(config.database.url, "sqlite://data/reconbot.db");
        assert!(!config.notification.enabled);
    }
    
    #[tokio::test]
    async fn test_config_validation() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("config.toml");
        let backup_dir = temp_dir.path().join("backups");
        
        let fail_safe = ConfigFailSafe::new(&config_path, &backup_dir);
        
        // Create invalid config
        let invalid_config = AppConfig {
            database: DatabaseConfig {
                url: "".to_string(), // Invalid: empty URL
                pool_size: 0, // Invalid: zero pool size
                timeout_seconds: 30,
                encrypt: false,
            },
            notification: NotificationConfig {
                enabled: true, // But no token provided
                telegram_bot_token: None,
                chat_id: None,
                rate_limit_per_hour: 10,
                min_severity: "medium".to_string(),
            },
            scanning: ScanningConfig {
                max_threads: 0, // Invalid: zero threads
                timeout_seconds: 60,
                passive_interval_minutes: 60,
                active_interval_hours: 24,
                user_agent: "test".to_string(),
            },
            security: SecurityConfig {
                enable_rate_limiting: true,
                max_requests_per_minute: 60,
                enable_audit_logging: true,
                encrypt_at_rest: false,
            },
            retention: RetentionConfig {
                snapshot_retention_days: 90,
                event_retention_days: 365,
                audit_retention_days: 90,
                auto_cleanup: true,
            },
        };
        
        let validation = fail_safe.validate_config(&invalid_config).await.unwrap();
        
        assert!(!validation.is_valid);
        assert!(!validation.errors.is_empty());
        
        // Should have errors for empty URL, zero pool size, missing token, zero threads
        let critical_errors: Vec<_> = validation.errors.iter()
            .filter(|e| e.severity == ErrorSeverity::Critical)
            .collect();
        assert!(!critical_errors.is_empty());
    }
}
