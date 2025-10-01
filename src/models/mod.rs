//! Domain models for reconbot
//! 
//! This module contains the core domain entities based on the data model
//! specification in specs/003-build-a-cli/data-model.md

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Type alias for target identifier
pub type TargetId = Uuid;

/// Target represents a domain or IP address under reconnaissance
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Target {
    /// Unique target identifier
    pub id: Uuid,
    /// Domain name (e.g., "example.com")
    pub domain: String,
    /// Optional IP address
    pub ip_address: Option<String>,
    /// Priority level
    pub priority: Priority,
    /// Target status
    pub status: TargetStatus,
    /// Consent scope for this target
    pub consent_scope: ConsentScope,
    /// Creation timestamp
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp
    pub updated_at: DateTime<Utc>,
    /// Last successful scan timestamp
    pub last_scan_at: Option<DateTime<Utc>>,
    /// Hours between scans
    pub scan_interval_hours: u32,
    /// Additional target-specific data
    pub metadata: Option<serde_json::Value>,
    /// Target tags for organization
    pub tags: std::collections::HashSet<String>,
    /// Next scheduled scan time
    pub next_scan_at: Option<DateTime<Utc>>,
    /// Scan interval duration
    pub scan_interval: chrono::Duration,
}

/// Consent represents explicit authorization for reconnaissance activities
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Consent {
    /// Unique consent identifier
    pub id: Uuid,
    /// Target ID this consent applies to
    pub target_id: Uuid,
    /// Glob pattern (e.g., "*.example.com")
    pub target_pattern: String,
    /// Consent scope
    pub scope: ConsentScope,
    /// Person/entity granting consent
    pub granted_by: String,
    /// When consent was granted
    pub granted_at: DateTime<Utc>,
    /// Optional expiration date
    pub expires_at: Option<DateTime<Utc>>,
    /// If/when consent was revoked
    pub revoked_at: Option<DateTime<Utc>>,
    /// Whether consent is revoked (convenience field)
    pub revoked: bool,
    /// Additional context
    pub notes: Option<String>,
}

/// Snapshot represents point-in-time capture of reconnaissance data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    /// Unique snapshot identifier
    pub id: Uuid,
    /// Associated target ID
    pub target_id: Uuid,
    /// Tool used (e.g., "subfinder")
    pub tool_name: String,
    /// Tool version for compatibility
    pub tool_version: Option<String>,
    /// Groups related snapshots
    pub execution_id: Uuid,
    /// SHA256 hash of raw output
    pub content_hash: String,
    /// Path to raw output file
    pub raw_output_path: Option<String>,
    /// Structured/parsed output
    pub parsed_data: Option<serde_json::Value>,
    /// Main data for diff analysis (alias for parsed_data)
    pub data: serde_json::Value,
    /// Tool exit code
    pub exit_code: Option<i32>,
    /// Execution duration in milliseconds
    pub execution_time_ms: u32,
    /// Snapshot timestamp
    pub created_at: DateTime<Utc>,
    /// Tool-specific metadata
    pub metadata: Option<serde_json::Value>,
}

/// Event represents significant changes detected between snapshots
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    /// Unique event identifier
    pub id: Uuid,
    /// Associated target ID
    pub target_id: Uuid,
    /// Target domain for convenient access (denormalized for performance)
    pub target_domain: Option<String>,
    /// Event type
    pub event_type: EventType,
    /// Severity level
    pub severity: Severity,
    /// Computed importance score (0-100)
    pub score: u32,
    /// Human-readable event title
    pub title: String,
    /// Detailed description
    pub description: String,
    /// Previous snapshot ID
    pub old_snapshot_id: Option<Uuid>,
    /// Current snapshot ID
    pub new_snapshot_id: Uuid,
    /// Structured difference data
    pub diff_data: Option<serde_json::Value>,
    /// Whether event is acknowledged
    pub acknowledged: bool,
    /// When operator acknowledged
    pub acknowledged_at: Option<DateTime<Utc>>,
    /// Who acknowledged the event
    pub acknowledged_by: Option<String>,
    /// Temporary suppression end
    pub suppressed_until: Option<DateTime<Utc>>,
    /// Event detection timestamp
    pub created_at: DateTime<Utc>,
}

/// Notification represents outbound notifications sent to operators
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notification {
    /// Unique notification identifier
    pub id: Uuid,
    /// Associated event ID
    pub event_id: Uuid,
    /// Channel type (telegram, webhook, email)
    pub channel: String,
    /// Channel-specific destination (chat ID, URL, email address)
    pub destination: String,
    /// Formatted message content
    pub message_content: String,
    /// When notification was sent
    pub sent_at: Option<DateTime<Utc>>,
    /// When delivery was confirmed
    pub delivered_at: Option<DateTime<Utc>>,
    /// When delivery failed
    pub failed_at: Option<DateTime<Utc>>,
    /// Failure reason if applicable
    pub failure_reason: Option<String>,
    /// Number of retry attempts
    pub retry_count: u32,
    /// Notification creation timestamp
    pub created_at: DateTime<Utc>,
}

/// Priority levels for targets
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    /// Non-critical targets, scan every 7 days
    Low,
    /// Standard targets, scan every 24 hours
    Medium,
    /// Important targets, scan every 6 hours
    High,
    /// High-value targets, scan every 1 hour
    Critical,
}

impl Default for Priority {
    fn default() -> Self {
        Priority::Medium
    }
}

/// Target status values
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TargetStatus {
    /// Target is being scanned
    Active,
    /// Temporarily disabled
    Paused,
    /// Temporarily disabled (alias for Paused)
    Disabled,
    /// Permanently disabled but kept for history
    Archived,
}

impl Default for TargetStatus {
    fn default() -> Self {
        TargetStatus::Active
    }
}

/// Consent scope levels
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum ConsentScope {
    /// Only passive reconnaissance (DNS, certificates, etc.)
    Passive,
    /// Includes active scanning (port scans, directory brute force)
    Active,
    /// All reconnaissance techniques allowed
    Full,
}

/// Event type categories
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    /// New subdomain discovered
    NewSubdomain,
    /// New open port detected
    NewPort,
    /// New service/technology detected
    NewService,
    /// TLS certificate changed
    CertChange,
    /// DNS records changed
    DnsChange,
    /// Web content significantly changed
    ContentChange,
    /// Potential vulnerability detected
    VulnFound,
    /// Security alert detected
    SecurityAlert,
    /// Service down detected
    ServiceDown,
    /// Configuration change detected
    ConfigChange,
    /// Data change detected  
    DataChange,
    /// New endpoint discovered
    NewEndpoint,
    /// Certificate change detected
    CertificateChange,
}

impl ToString for EventType {
    fn to_string(&self) -> String {
        match self {
            EventType::NewSubdomain => "NewSubdomain".to_string(),
            EventType::NewPort => "NewPort".to_string(),
            EventType::NewService => "NewService".to_string(),
            EventType::CertChange => "CertChange".to_string(),
            EventType::DnsChange => "DnsChange".to_string(),
            EventType::ContentChange => "ContentChange".to_string(),
            EventType::VulnFound => "VulnFound".to_string(),
            EventType::SecurityAlert => "SecurityAlert".to_string(),
            EventType::ServiceDown => "ServiceDown".to_string(),
            EventType::ConfigChange => "ConfigChange".to_string(),
            EventType::DataChange => "DataChange".to_string(),
            EventType::NewEndpoint => "NewEndpoint".to_string(),
            EventType::CertificateChange => "CertificateChange".to_string(),
        }
    }
}

/// Severity levels for events
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational, no immediate action needed
    Low,
    /// Worth investigating when convenient
    Medium,
    /// Should be investigated soon
    High,
    /// Requires immediate attention
    Critical,
}

impl Target {
    /// Create a new target with default values
    pub fn new(domain: String) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            domain,
            ip_address: None,
            priority: Priority::default(),
            status: TargetStatus::default(),
            consent_scope: ConsentScope::Passive,
            created_at: now,
            updated_at: now,
            last_scan_at: None,
            scan_interval_hours: 24,
            metadata: None,
            tags: std::collections::HashSet::new(),
            next_scan_at: Some(now), // Schedule for immediate scanning
            scan_interval: chrono::Duration::hours(24), // Default 24-hour interval
        }
    }
    
    /// Check if the target is due for scanning
    pub fn is_due_for_scan(&self) -> bool {
        match self.last_scan_at {
            None => true, // Never scanned
            Some(last_scan) => {
                let interval = chrono::Duration::hours(self.scan_interval_hours as i64);
                Utc::now() > last_scan + interval
            }
        }
    }
}

impl Consent {
    /// Create a new consent record
    pub fn new(target_id: Uuid, target_pattern: String, scope: ConsentScope, granted_by: String) -> Self {
        Self {
            id: Uuid::new_v4(),
            target_id,
            target_pattern,
            scope,
            granted_by,
            granted_at: Utc::now(),
            expires_at: None,
            revoked_at: None,
            revoked: false,
            notes: None,
        }
    }
    
    /// Check if this consent is currently valid
    pub fn is_valid(&self) -> bool {
        // Check if revoked
        if self.revoked_at.is_some() {
            return false;
        }
        
        // Check if expired
        if let Some(expires_at) = self.expires_at {
            if Utc::now() > expires_at {
                return false;
            }
        }
        
        true
    }
    
    /// Check if this consent covers the given domain
    pub fn covers_domain(&self, domain: &str) -> bool {
        // Simple glob matching - in real implementation would use proper glob library
        if self.target_pattern.contains('*') {
            let pattern = self.target_pattern.replace('*', "");
            domain.ends_with(&pattern)
        } else {
            domain == self.target_pattern
        }
    }
}

impl Event {
    /// Create a new event
    pub fn new(
        target_id: Uuid,
        event_type: EventType,
        severity: Severity,
        title: String,
        new_snapshot_id: Uuid,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            target_id,
            target_domain: None, // Should be populated by caller if needed
            event_type,
            severity,
            score: 50, // Default score, should be computed by scoring engine
            title,
            description: String::new(),
            old_snapshot_id: None,
            new_snapshot_id,
            diff_data: None,
            acknowledged: false,
            acknowledged_at: None,
            acknowledged_by: None,
            suppressed_until: None,
            created_at: Utc::now(),
        }
    }
    
    /// Check if this event is currently acknowledged
    pub fn is_acknowledged(&self) -> bool {
        self.acknowledged_at.is_some()
    }
    
    /// Check if this event is currently suppressed
    pub fn is_suppressed(&self) -> bool {
        match self.suppressed_until {
            Some(until) => Utc::now() < until,
            None => false,
        }
    }
}
