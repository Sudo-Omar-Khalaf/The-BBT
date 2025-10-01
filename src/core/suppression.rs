//! Event suppression system for managing notification flood and duplicates
//!
//! Implements the 6-hour duplicate suppression window and flood detection based on the specification:
//! - 6-hour suppression window for identical events
//! - Flood detection with configurable burst threshold  
//! - Event aggregation during suppression periods
//! - Cooldown and recovery mechanisms

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use thiserror::Error;
use tracing::{debug, info, trace, warn};
use uuid::Uuid;

/// Errors that can occur in the suppression system
#[derive(Debug, Error)]
pub enum SuppressionError {
    #[error("Event ID not found: {0}")]
    EventNotFound(Uuid),
    #[error("Invalid suppression configuration: {0}")]
    InvalidConfig(String),
    #[error("Suppression state inconsistency: {0}")]
    StateInconsistency(String),
}

/// Configuration for the suppression system
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuppressionConfig {
    /// Duration for duplicate event suppression (default: 6 hours)
    pub duplicate_suppression_window: Duration,
    /// Number of events in time window that triggers flood detection
    pub flood_burst_threshold: u32,
    /// Time window for counting events for flood detection
    pub flood_time_window: Duration,
    /// Duration to suppress notifications during flood (default: 1 hour)
    pub flood_suppression_duration: Duration,
    /// Maximum number of aggregated events to track
    pub max_aggregated_events: usize,
    /// Cooldown period before flood detection can trigger again
    pub flood_cooldown_period: Duration,
}

impl Default for SuppressionConfig {
    fn default() -> Self {
        Self {
            duplicate_suppression_window: Duration::hours(6),
            flood_burst_threshold: 20,
            flood_time_window: Duration::minutes(5),
            flood_suppression_duration: Duration::hours(1),
            max_aggregated_events: 1000,
            flood_cooldown_period: Duration::minutes(30),
        }
    }
}

/// Reason why an event was suppressed
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum SuppressionReason {
    /// Event is a duplicate within the suppression window
    Duplicate,
    /// Event occurred during a flood suppression period
    FloodSuppression,
    /// Event was manually suppressed
    Manual,
    /// Event suppressed due to rate limiting
    RateLimit,
}

/// Status of the suppression system
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SuppressionStatus {
    /// Normal operation, no suppression active
    Normal,
    /// Flood detected, suppression active
    FloodSuppression {
        started_at: DateTime<Utc>,
        ends_at: DateTime<Utc>,
        events_suppressed: u32,
    },
    /// Cooldown period after flood suppression
    Cooldown {
        started_at: DateTime<Utc>,
        ends_at: DateTime<Utc>,
    },
}

/// Event fingerprint for duplicate detection
#[derive(Debug, Clone, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventFingerprint {
    /// Target ID
    pub target_id: Uuid,
    /// Event type
    pub event_type: String,
    /// Key content for comparison (hashed content)
    pub content_hash: String,
}

/// Suppressed event information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuppressedEvent {
    /// Event ID
    pub event_id: Uuid,
    /// When the event was suppressed
    pub suppressed_at: DateTime<Utc>,
    /// Reason for suppression
    pub reason: SuppressionReason,
    /// Event fingerprint
    pub fingerprint: EventFingerprint,
    /// Original event score
    pub score: u8,
    /// Number of identical events aggregated
    pub event_count: u32,
    /// Time range for aggregated events
    pub time_range: Option<(DateTime<Utc>, DateTime<Utc>)>,
}

/// Result of checking whether an event should be suppressed
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuppressionCheck {
    /// Whether the event should be suppressed
    pub should_suppress: bool,
    /// Reason for suppression (if applicable)
    pub reason: Option<SuppressionReason>,
    /// Existing suppressed event (if duplicate)
    pub existing_event: Option<SuppressedEvent>,
}

/// Tracking information for flood detection
#[derive(Debug, Clone)]
struct FloodTracker {
    /// Recent event timestamps
    event_times: VecDeque<DateTime<Utc>>,
    /// Last flood detection time
    last_flood_detected: Option<DateTime<Utc>>,
}

/// Main suppression engine
#[derive(Debug)]
pub struct EventSuppressor {
    config: SuppressionConfig,
    /// Currently suppressed events by fingerprint
    suppressed_events: HashMap<EventFingerprint, SuppressedEvent>,
    /// Flood detection tracker
    flood_tracker: FloodTracker,
    /// Current suppression status
    status: SuppressionStatus,
}

/// Main suppression engine - alias for SuppressionManager
pub type SuppressionEngine = SuppressionManager;

impl EventSuppressor {
    /// Create a new suppressor with default configuration
    pub fn new() -> Self {
        Self::with_config(SuppressionConfig::default())
    }

    /// Create a new suppressor with custom configuration
    pub fn with_config(config: SuppressionConfig) -> Self {
        Self {
            config,
            suppressed_events: HashMap::new(),
            flood_tracker: FloodTracker {
                event_times: VecDeque::new(),
                last_flood_detected: None,
            },
            status: SuppressionStatus::Normal,
        }
    }

    /// Check if an event should be suppressed
    pub fn check_suppression(
        &mut self,
        event_id: Uuid,
        fingerprint: EventFingerprint,
        score: u8,
        occurred_at: DateTime<Utc>,
    ) -> SuppressionCheck {
        trace!("Checking suppression for event {}", event_id);

        // Update flood detection
        self.update_flood_detection(occurred_at);

        // Check for duplicate suppression first
        if let Some(existing) = self.suppressed_events.get(&fingerprint) {
            if self.is_within_suppression_window(existing.suppressed_at, occurred_at) {
                // Need to clone the existing event to modify it
                let mut updated_event = existing.clone();
                updated_event.event_count += 1;
                if let Some((start, _)) = updated_event.time_range {
                    updated_event.time_range = Some((start, occurred_at));
                } else {
                    updated_event.time_range = Some((updated_event.suppressed_at, occurred_at));
                }

                // Update the stored event
                self.suppressed_events.insert(fingerprint.clone(), updated_event.clone());

                debug!(
                    "Event {} suppressed as duplicate (count: {})",
                    event_id, updated_event.event_count
                );

                return SuppressionCheck {
                    should_suppress: true,
                    reason: Some(SuppressionReason::Duplicate),
                    existing_event: Some(updated_event),
                };
            } else {
                // Suppression window expired, remove old entry
                self.suppressed_events.remove(&fingerprint);
            }
        }

        // Check for flood suppression
        if let SuppressionStatus::FloodSuppression { ends_at, .. } = &self.status {
            if occurred_at < *ends_at {
                // Create new suppressed event for flood
                let suppressed_event = SuppressedEvent {
                    event_id,
                    suppressed_at: occurred_at,
                    reason: SuppressionReason::FloodSuppression,
                    fingerprint: fingerprint.clone(),
                    score,
                    event_count: 1,
                    time_range: None,
                };

                self.suppressed_events.insert(fingerprint, suppressed_event.clone());

                debug!("Event {} suppressed due to flood", event_id);

                return SuppressionCheck {
                    should_suppress: true,
                    reason: Some(SuppressionReason::FloodSuppression),
                    existing_event: Some(suppressed_event),
                };
            }
        }

        // No suppression needed
        SuppressionCheck {
            should_suppress: false,
            reason: None,
            existing_event: None,
        }
    }

    /// Manually suppress an event
    pub fn suppress_event(
        &mut self,
        event_id: Uuid,
        fingerprint: EventFingerprint,
        score: u8,
        reason: SuppressionReason,
    ) -> Result<(), SuppressionError> {
        let suppressed_event = SuppressedEvent {
            event_id,
            suppressed_at: Utc::now(),
            reason,
            fingerprint: fingerprint.clone(),
            score,
            event_count: 1,
            time_range: None,
        };

        self.suppressed_events.insert(fingerprint, suppressed_event);
        info!("Event {} manually suppressed", event_id);

        Ok(())
    }

    /// Remove suppression for an event
    pub fn unsuppress_event(&mut self, fingerprint: &EventFingerprint) -> Result<(), SuppressionError> {
        if let Some(event) = self.suppressed_events.remove(fingerprint) {
            info!("Event {} unsuppressed", event.event_id);
            Ok(())
        } else {
            Err(SuppressionError::EventNotFound(Uuid::new_v4()))
        }
    }

    /// Get all currently suppressed events
    pub fn get_suppressed_events(&self) -> Vec<SuppressedEvent> {
        self.suppressed_events.values().cloned().collect()
    }

    /// Get suppressed events by reason
    pub fn get_suppressed_events_by_reason(&self, reason: SuppressionReason) -> Vec<SuppressedEvent> {
        self.suppressed_events
            .values()
            .filter(|event| event.reason == reason)
            .cloned()
            .collect()
    }

    /// Get current suppression status
    pub fn get_status(&self) -> &SuppressionStatus {
        &self.status
    }

    /// Clean up expired suppressions
    pub fn cleanup_expired(&mut self, current_time: DateTime<Utc>) -> usize {
        let initial_count = self.suppressed_events.len();

        // Need to avoid borrowing self in the closure
        let window = self.config.duplicate_suppression_window;
        self.suppressed_events.retain(|_, event| {
            current_time - event.suppressed_at < window
        });

        // Update status if flood suppression expired
        if let SuppressionStatus::FloodSuppression { ends_at, .. } = &self.status {
            if current_time >= *ends_at {
                self.status = SuppressionStatus::Cooldown {
                    started_at: current_time,
                    ends_at: current_time + self.config.flood_cooldown_period,
                };
                info!("Flood suppression ended, entering cooldown period");
            }
        } else if let SuppressionStatus::Cooldown { ends_at, .. } = &self.status {
            if current_time >= *ends_at {
                self.status = SuppressionStatus::Normal;
                info!("Cooldown period ended, suppression system back to normal");
            }
        }

        let removed_count = initial_count - self.suppressed_events.len();
        if removed_count > 0 {
            debug!("Cleaned up {} expired suppressions", removed_count);
        }

        removed_count
    }

    /// Update flood detection based on recent event
    fn update_flood_detection(&mut self, event_time: DateTime<Utc>) {
        // Add new event time
        self.flood_tracker.event_times.push_back(event_time);

        // Remove events outside the time window
        let window_start = event_time - self.config.flood_time_window;
        while let Some(&front_time) = self.flood_tracker.event_times.front() {
            if front_time < window_start {
                self.flood_tracker.event_times.pop_front();
            } else {
                break;
            }
        }

        // Check if we're in cooldown
        if let Some(last_flood) = self.flood_tracker.last_flood_detected {
            if event_time - last_flood < self.config.flood_cooldown_period {
                return; // Still in cooldown, don't trigger flood again
            }
        }

        // Check for flood condition
        if self.flood_tracker.event_times.len() as u32 >= self.config.flood_burst_threshold {
            match &self.status {
                SuppressionStatus::Normal | SuppressionStatus::Cooldown { .. } => {
                    // Trigger flood suppression
                    let ends_at = event_time + self.config.flood_suppression_duration;
                    self.status = SuppressionStatus::FloodSuppression {
                        started_at: event_time,
                        ends_at,
                        events_suppressed: 0,
                    };
                    self.flood_tracker.last_flood_detected = Some(event_time);

                    warn!(
                        "Flood detected: {} events in {} minutes, suppression active until {}",
                        self.flood_tracker.event_times.len(),
                        self.config.flood_time_window.num_minutes(),
                        ends_at
                    );
                }
                SuppressionStatus::FloodSuppression { .. } => {
                    // Already suppressing, continue
                }
            }
        }
    }

    /// Check if an event is within the suppression window
    fn is_within_suppression_window(&self, suppressed_at: DateTime<Utc>, current_time: DateTime<Utc>) -> bool {
        current_time - suppressed_at < self.config.duplicate_suppression_window
    }

    /// Get aggregation summary
    pub fn get_aggregation_summary(&self) -> SuppressionSummary {
        let mut total_events = 0;
        let mut by_reason = HashMap::new();
        let mut by_target = HashMap::new();

        for event in self.suppressed_events.values() {
            total_events += event.event_count;

            *by_reason.entry(event.reason.clone()).or_insert(0) += event.event_count;
            *by_target.entry(event.fingerprint.target_id).or_insert(0) += event.event_count;
        }

        SuppressionSummary {
            total_suppressed_events: self.suppressed_events.len(),
            total_aggregated_count: total_events,
            by_reason,
            by_target,
            flood_status: self.status.clone(),
        }
    }

    /// Get configuration
    pub fn config(&self) -> &SuppressionConfig {
        &self.config
    }

    /// Update configuration
    pub fn update_config(&mut self, config: SuppressionConfig) -> Result<(), SuppressionError> {
        // Validate configuration
        if config.duplicate_suppression_window <= Duration::zero() {
            return Err(SuppressionError::InvalidConfig(
                "Duplicate suppression window must be positive".to_string(),
            ));
        }

        if config.flood_burst_threshold == 0 {
            return Err(SuppressionError::InvalidConfig(
                "Flood burst threshold must be greater than 0".to_string(),
            ));
        }

        self.config = config;
        info!("Suppression configuration updated");
        Ok(())
    }
}

impl Default for EventSuppressor {
    fn default() -> Self {
        Self::new()
    }
}

/// Summary of suppression activity
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuppressionSummary {
    /// Total number of unique suppressed events
    pub total_suppressed_events: usize,
    /// Total count including aggregated duplicates
    pub total_aggregated_count: u32,
    /// Breakdown by suppression reason
    pub by_reason: HashMap<SuppressionReason, u32>,
    /// Breakdown by target
    pub by_target: HashMap<Uuid, u32>,
    /// Current flood status
    pub flood_status: SuppressionStatus,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_fingerprint(target_id: Uuid, event_type: &str, content: &str) -> EventFingerprint {
        EventFingerprint {
            target_id,
            event_type: event_type.to_string(),
            content_hash: format!("hash_{}", content),
        }
    }

    #[test]
    fn test_suppressor_creation() {
        let suppressor = EventSuppressor::new();
        assert!(matches!(suppressor.status, SuppressionStatus::Normal));
        assert_eq!(suppressor.suppressed_events.len(), 0);
    }

    #[test]
    fn test_no_suppression_for_new_event() {
        let mut suppressor = EventSuppressor::new();
        let event_id = Uuid::new_v4();
        let target_id = Uuid::new_v4();
        let fingerprint = create_test_fingerprint(target_id, "new_subdomain", "test.com");

        let result = suppressor.check_suppression(event_id, fingerprint, 50, Utc::now());

        assert!(!result.should_suppress);
        assert!(result.reason.is_none());
        assert!(result.existing_event.is_none());
    }

    #[test]
    fn test_duplicate_suppression() {
        let mut suppressor = EventSuppressor::new();
        let target_id = Uuid::new_v4();
        let fingerprint = create_test_fingerprint(target_id, "new_subdomain", "test.com");
        let now = Utc::now();

        // First event should not be suppressed
        let event1_id = Uuid::new_v4();
        let result1 = suppressor.check_suppression(event1_id, fingerprint.clone(), 50, now);
        assert!(!result1.should_suppress);

        // Manually add first event to suppressed list (simulating it was suppressed for another reason)
        suppressor.suppress_event(event1_id, fingerprint.clone(), 50, SuppressionReason::Manual).unwrap();

        // Second identical event within window should be suppressed
        let event2_id = Uuid::new_v4();
        let result2 = suppressor.check_suppression(
            event2_id,
            fingerprint.clone(),
            50,
            now + Duration::minutes(30),
        );

        assert!(result2.should_suppress);
        assert_eq!(result2.reason, Some(SuppressionReason::Duplicate));
        assert!(result2.existing_event.is_some());
        if let Some(existing) = result2.existing_event {
            assert_eq!(existing.event_count, 2); // Should be aggregated
        }
    }

    #[test]
    fn test_suppression_window_expiry() {
        let mut suppressor = EventSuppressor::new();
        let target_id = Uuid::new_v4();
        let fingerprint = create_test_fingerprint(target_id, "new_subdomain", "test.com");
        let now = Utc::now();

        // Add suppressed event
        let event1_id = Uuid::new_v4();
        suppressor.suppress_event(event1_id, fingerprint.clone(), 50, SuppressionReason::Manual).unwrap();

        // Event after suppression window should not be suppressed
        let event2_id = Uuid::new_v4();
        let result = suppressor.check_suppression(
            event2_id,
            fingerprint,
            50,
            now + Duration::hours(7), // After 6-hour window
        );

        assert!(!result.should_suppress);
    }

    #[test]
    fn test_flood_detection() {
        let mut config = SuppressionConfig::default();
        config.flood_burst_threshold = 3;
        config.flood_time_window = Duration::minutes(1);
        
        let mut suppressor = EventSuppressor::with_config(config);
        let target_id = Uuid::new_v4();
        let now = Utc::now();

        // Generate events rapidly
        for i in 0..5 {
            let event_id = Uuid::new_v4();
            let fingerprint = create_test_fingerprint(target_id, "new_subdomain", &format!("test{}.com", i));
            
            let result = suppressor.check_suppression(
                event_id,
                fingerprint,
                50,
                now + Duration::seconds(i * 10),
            );

            if i >= 3 {
                // Should trigger flood suppression after threshold
                assert!(result.should_suppress);
                assert_eq!(result.reason, Some(SuppressionReason::FloodSuppression));
            }
        }

        // Check status
        assert!(matches!(suppressor.status, SuppressionStatus::FloodSuppression { .. }));
    }

    #[test]
    fn test_manual_suppression() {
        let mut suppressor = EventSuppressor::new();
        let event_id = Uuid::new_v4();
        let target_id = Uuid::new_v4();
        let fingerprint = create_test_fingerprint(target_id, "new_subdomain", "test.com");

        let result = suppressor.suppress_event(event_id, fingerprint.clone(), 50, SuppressionReason::Manual);
        assert!(result.is_ok());

        let suppressed_events = suppressor.get_suppressed_events();
        assert_eq!(suppressed_events.len(), 1);
        assert_eq!(suppressed_events[0].event_id, event_id);
        assert_eq!(suppressed_events[0].reason, SuppressionReason::Manual);
    }

    #[test]
    fn test_cleanup_expired() {
        let mut suppressor = EventSuppressor::new();
        let target_id = Uuid::new_v4();
        let now = Utc::now();

        // Add some suppressed events
        for i in 0..3 {
            let event_id = Uuid::new_v4();
            let fingerprint = create_test_fingerprint(target_id, "new_subdomain", &format!("test{}.com", i));
            suppressor.suppress_event(event_id, fingerprint, 50, SuppressionReason::Manual).unwrap();
        }

        assert_eq!(suppressor.suppressed_events.len(), 3);

        // Clean up after suppression window
        let removed = suppressor.cleanup_expired(now + Duration::hours(7));
        
        assert_eq!(removed, 3);
        assert_eq!(suppressor.suppressed_events.len(), 0);
    }

    #[test]
    fn test_aggregation_summary() {
        let mut suppressor = EventSuppressor::new();
        let target_id = Uuid::new_v4();
        let fingerprint = create_test_fingerprint(target_id, "new_subdomain", "test.com");

        // Add manual suppression
        suppressor.suppress_event(Uuid::new_v4(), fingerprint.clone(), 50, SuppressionReason::Manual).unwrap();
        
        // Add duplicate (simulated)
        let mut suppressed_event = SuppressedEvent {
            event_id: Uuid::new_v4(),
            suppressed_at: Utc::now(),
            reason: SuppressionReason::Duplicate,
            fingerprint: create_test_fingerprint(target_id, "new_port", "8080"),
            score: 30,
            event_count: 3, // Simulated aggregation
            time_range: None,
        };
        suppressor.suppressed_events.insert(suppressed_event.fingerprint.clone(), suppressed_event);

        let summary = suppressor.get_aggregation_summary();
        
        assert_eq!(summary.total_suppressed_events, 2);
        assert_eq!(summary.total_aggregated_count, 4); // 1 + 3
        assert_eq!(summary.by_reason.get(&SuppressionReason::Manual), Some(&1));
        assert_eq!(summary.by_reason.get(&SuppressionReason::Duplicate), Some(&3));
    }
}
