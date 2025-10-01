//! Configuration management with fail-safe mechanisms
//! 
//! This module provides:
//! - Configuration loading and validation
//! - Fail-safe defaults when config is corrupted
//! - Automatic backup and restoration
//! - Runtime configuration validation

pub mod fail_safe;
pub mod consent;

// Re-export commonly used types
pub use fail_safe::{ConfigFailSafe, ConfigBackup, ConfigValidation, ConfigError};
pub use consent::{SafeModeGuard, ConsentConfig, ConsentValidationResult, ConsentStatus};
