use crate::models::{Target, TargetId, TargetStatus, Priority};
use anyhow::Result;
use chrono::{DateTime, Utc, Duration};
use std::collections::{HashMap, VecDeque};
use uuid::Uuid;
use serde::{Serialize, Deserialize};

/// Configuration for the scheduler
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchedulerConfig {
    /// Maximum number of concurrent scans
    pub max_concurrent_scans: usize,
    /// Default interval between scans for each priority level
    pub priority_intervals: HashMap<Priority, Duration>,
    /// Maximum time a scan can run before being considered stale
    pub scan_timeout: Duration,
    /// Jitter factor to randomize scheduling (0.0 to 1.0)
    pub jitter_factor: f64,
    /// Enable round-robin scheduling within priority levels
    pub enable_round_robin: bool,
    /// Minimum time between scans for the same target
    pub min_target_interval: Duration,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        let mut priority_intervals = HashMap::new();
        priority_intervals.insert(Priority::Critical, Duration::minutes(15));
        priority_intervals.insert(Priority::High, Duration::hours(1));
        priority_intervals.insert(Priority::Medium, Duration::hours(6));
        priority_intervals.insert(Priority::Low, Duration::hours(24));

        Self {
            max_concurrent_scans: 5,
            priority_intervals,
            scan_timeout: Duration::hours(2),
            jitter_factor: 0.1,
            enable_round_robin: true,
            min_target_interval: Duration::minutes(10),
        }
    }
}

/// Represents a scheduled scan task
#[derive(Debug, Clone, PartialEq)]
pub struct ScheduledTask {
    pub id: Uuid,
    pub target_id: TargetId,
    pub scheduled_at: DateTime<Utc>,
    pub priority: Priority,
    pub scan_type: ScanType,
    pub retry_count: u32,
    pub created_at: DateTime<Utc>,
}

/// Types of scans that can be scheduled
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ScanType {
    Passive,
    Active,
    Full,
    Incremental,
}

/// Result of a reconnaissance scan
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    /// Unique scan result identifier
    pub id: Uuid,
    /// Target that was scanned
    pub target_id: TargetId,
    /// Scan execution start time
    pub started_at: DateTime<Utc>,
    /// Scan execution end time
    pub completed_at: Option<DateTime<Utc>>,
    /// Whether the scan was successful
    pub success: bool,
    /// Error message if scan failed
    pub error_message: Option<String>,
    /// Number of items discovered
    pub items_discovered: usize,
    /// Scan duration in seconds
    pub duration_seconds: Option<f64>,
    /// Raw scan output data
    pub raw_data: Option<String>,
    /// Metadata about the scan
    pub metadata: HashMap<String, String>,
}

impl ScanResult {
    /// Create a new scan result
    pub fn new(target_id: TargetId) -> Self {
        Self {
            id: Uuid::new_v4(),
            target_id,
            started_at: Utc::now(),
            completed_at: None,
            success: false,
            error_message: None,
            items_discovered: 0,
            duration_seconds: None,
            raw_data: None,
            metadata: HashMap::new(),
        }
    }

    /// Mark the scan as completed successfully
    pub fn mark_success(&mut self, items_discovered: usize) {
        let now = Utc::now();
        self.completed_at = Some(now);
        self.success = true;
        self.items_discovered = items_discovered;
        self.duration_seconds = Some((now - self.started_at).num_seconds() as f64);
    }

    /// Mark the scan as failed
    pub fn mark_failure(&mut self, error: String) {
        let now = Utc::now();
        self.completed_at = Some(now);
        self.success = false;
        self.error_message = Some(error);
        self.duration_seconds = Some((now - self.started_at).num_seconds() as f64);
    }
}

/// Status of a running scan
#[derive(Debug, Clone, PartialEq)]
pub struct RunningScan {
    pub task_id: Uuid,
    pub target_id: TargetId,
    pub started_at: DateTime<Utc>,
    pub scan_type: ScanType,
    pub worker_id: String,
}

/// Round-robin state for each priority level
#[derive(Debug, Clone)]
struct RoundRobinState {
    queue: VecDeque<TargetId>,
    last_scheduled: HashMap<TargetId, DateTime<Utc>>,
}

impl RoundRobinState {
    fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            last_scheduled: HashMap::new(),
        }
    }

    fn add_target(&mut self, target_id: TargetId) {
        if !self.queue.contains(&target_id) {
            self.queue.push_back(target_id);
        }
    }

    fn remove_target(&mut self, target_id: &TargetId) {
        self.queue.retain(|id| id != target_id);
        self.last_scheduled.remove(target_id);
    }

    fn next_target(&mut self, min_interval: Duration, now: DateTime<Utc>) -> Option<TargetId> {
        if self.queue.is_empty() {
            return None;
        }

        // Find the first target that hasn't been scheduled recently
        let queue_len = self.queue.len();
        for _ in 0..queue_len {
            if let Some(target_id) = self.queue.pop_front() {
                let can_schedule = match self.last_scheduled.get(&target_id) {
                    Some(last_time) => now.signed_duration_since(*last_time) >= min_interval,
                    None => true,
                };

                if can_schedule {
                    self.last_scheduled.insert(target_id, now);
                    self.queue.push_back(target_id); // Move to back of queue
                    return Some(target_id);
                } else {
                    self.queue.push_back(target_id); // Move to back, try next
                }
            }
        }

        None
    }
}

/// Core scheduler for managing scan tasks
pub struct Scheduler {
    config: SchedulerConfig,
    round_robin_state: HashMap<Priority, RoundRobinState>,
    running_scans: HashMap<Uuid, RunningScan>,
    pending_tasks: HashMap<Uuid, ScheduledTask>,
    target_metadata: HashMap<TargetId, TargetMetadata>,
}

#[derive(Debug, Clone)]
struct TargetMetadata {
    last_scan: Option<DateTime<Utc>>,
    consecutive_failures: u32,
    status: TargetStatus,
    priority: Priority,
}

impl Scheduler {
    pub fn new(config: SchedulerConfig) -> Self {
        let mut round_robin_state = HashMap::new();
        for priority in [Priority::Critical, Priority::High, Priority::Medium, Priority::Low] {
            round_robin_state.insert(priority, RoundRobinState::new());
        }

        Self {
            config,
            round_robin_state,
            running_scans: HashMap::new(),
            pending_tasks: HashMap::new(),
            target_metadata: HashMap::new(),
        }
    }

    pub fn with_default_config() -> Self {
        Self::new(SchedulerConfig::default())
    }

    /// Add or update a target in the scheduler
    pub fn add_target(&mut self, target: &Target) -> Result<()> {
        if target.status != TargetStatus::Active {
            return Ok(());
        }

        // Update target metadata
        let metadata = TargetMetadata {
            last_scan: None,
            consecutive_failures: 0,
            status: target.status.clone(),
            priority: target.priority.clone(),
        };
        self.target_metadata.insert(target.id, metadata);

        // Add to round-robin queue
        if let Some(rr_state) = self.round_robin_state.get_mut(&target.priority) {
            rr_state.add_target(target.id);
        }

        Ok(())
    }

    /// Remove a target from the scheduler
    pub fn remove_target(&mut self, target_id: &TargetId) -> Result<()> {
        // Remove from metadata
        if let Some(metadata) = self.target_metadata.remove(target_id) {
            // Remove from round-robin queue
            if let Some(rr_state) = self.round_robin_state.get_mut(&metadata.priority) {
                rr_state.remove_target(target_id);
            }
        }

        // Cancel any pending tasks for this target
        self.pending_tasks.retain(|_, task| task.target_id != *target_id);

        // Stop any running scans for this target
        self.running_scans.retain(|_, scan| scan.target_id != *target_id);

        Ok(())
    }

    /// Update target priority (requires rescheduling)
    pub fn update_target_priority(&mut self, target_id: &TargetId, new_priority: Priority) -> Result<()> {
        if let Some(metadata) = self.target_metadata.get_mut(target_id) {
            let old_priority = metadata.priority.clone();
            
            // Remove from old priority queue
            if let Some(old_rr_state) = self.round_robin_state.get_mut(&old_priority) {
                old_rr_state.remove_target(target_id);
            }

            // Add to new priority queue
            if let Some(new_rr_state) = self.round_robin_state.get_mut(&new_priority) {
                new_rr_state.add_target(*target_id);
            }

            metadata.priority = new_priority;
        }

        Ok(())
    }

    /// Get the next task to execute based on priority and round-robin
    pub fn get_next_task(&mut self) -> Option<ScheduledTask> {
        if self.running_scans.len() >= self.config.max_concurrent_scans {
            return None;
        }

        let now = Utc::now();

        // Check priorities in order: Critical, High, Medium, Low
        for priority in [Priority::Critical, Priority::High, Priority::Medium, Priority::Low] {
            if let Some(task) = self.get_next_task_for_priority(priority, now) {
                return Some(task);
            }
        }

        None
    }

    fn get_next_task_for_priority(&mut self, priority: Priority, now: DateTime<Utc>) -> Option<ScheduledTask> {
        let interval = self.config.priority_intervals.get(&priority)
            .cloned()
            .unwrap_or(Duration::hours(24));

        if !self.config.enable_round_robin {
            // Simple scheduling: find any eligible target
            return self.find_eligible_target_simple(priority, interval, now);
        }

        // Round-robin scheduling
        let rr_state = self.round_robin_state.get_mut(&priority)?;
        let target_id = rr_state.next_target(self.config.min_target_interval, now)?;

        // Check if target needs scanning
        if let Some(metadata) = self.target_metadata.get(&target_id) {
            if self.should_scan_target(metadata, interval, now) {
                let scan_type = self.determine_scan_type(&target_id);
                let scheduled_at = self.apply_jitter(now);
                
                let task = ScheduledTask {
                    id: Uuid::new_v4(),
                    target_id,
                    scheduled_at,
                    priority,
                    scan_type,
                    retry_count: 0,
                    created_at: now,
                };

                self.pending_tasks.insert(task.id, task.clone());
                return Some(task);
            }
        }

        None
    }

    fn find_eligible_target_simple(&mut self, priority: Priority, interval: Duration, now: DateTime<Utc>) -> Option<ScheduledTask> {
        for (target_id, metadata) in &self.target_metadata {
            if metadata.priority == priority && self.should_scan_target(metadata, interval, now) {
                let scan_type = self.determine_scan_type(target_id);
                let scheduled_at = self.apply_jitter(now);
                
                let task = ScheduledTask {
                    id: Uuid::new_v4(),
                    target_id: *target_id,
                    scheduled_at,
                    priority,
                    scan_type,
                    retry_count: 0,
                    created_at: now,
                };

                self.pending_tasks.insert(task.id, task.clone());
                return Some(task);
            }
        }
        None
    }

    fn should_scan_target(&self, metadata: &TargetMetadata, interval: Duration, now: DateTime<Utc>) -> bool {
        if metadata.status != TargetStatus::Active {
            return false;
        }

        match metadata.last_scan {
            Some(last_scan) => {
                let time_since_scan = now.signed_duration_since(last_scan);
                time_since_scan >= interval
            }
            None => true, // Never scanned before
        }
    }

    fn determine_scan_type(&self, _target_id: &TargetId) -> ScanType {
        // For now, default to passive scans
        // In the future, this could be based on consent, target type, etc.
        ScanType::Passive
    }

    fn apply_jitter(&self, base_time: DateTime<Utc>) -> DateTime<Utc> {
        if self.config.jitter_factor <= 0.0 {
            return base_time;
        }

        let jitter_ms = (self.config.jitter_factor * 60000.0) as i64; // Up to 1 minute jitter
        let random_offset = (rand::random::<f64>() * 2.0 - 1.0) * jitter_ms as f64;
        
        base_time + Duration::milliseconds(random_offset as i64)
    }

    /// Start executing a task
    pub fn start_task(&mut self, task: &ScheduledTask, worker_id: String) -> Result<()> {
        let running_scan = RunningScan {
            task_id: task.id,
            target_id: task.target_id,
            started_at: Utc::now(),
            scan_type: task.scan_type.clone(),
            worker_id,
        };

        self.running_scans.insert(task.id, running_scan);
        self.pending_tasks.remove(&task.id);

        // Update target metadata
        if let Some(metadata) = self.target_metadata.get_mut(&task.target_id) {
            metadata.last_scan = Some(Utc::now());
        }

        Ok(())
    }

    /// Complete a task (successful or failed)
    pub fn complete_task(&mut self, task_id: Uuid, success: bool) -> Result<()> {
        if let Some(running_scan) = self.running_scans.remove(&task_id) {
            if let Some(metadata) = self.target_metadata.get_mut(&running_scan.target_id) {
                if success {
                    metadata.consecutive_failures = 0;
                } else {
                    metadata.consecutive_failures += 1;
                    
                    // If too many failures, consider reducing priority or pausing
                    if metadata.consecutive_failures >= 5 {
                        // Could implement backoff strategy here
                    }
                }
            }
        }

        Ok(())
    }

    /// Get currently running scans
    pub fn get_running_scans(&self) -> Vec<&RunningScan> {
        self.running_scans.values().collect()
    }

    /// Get pending tasks
    pub fn get_pending_tasks(&self) -> Vec<&ScheduledTask> {
        self.pending_tasks.values().collect()
    }

    /// Clean up stale scans that have been running too long
    pub fn cleanup_stale_scans(&mut self) -> Result<Vec<Uuid>> {
        let now = Utc::now();
        let mut stale_scans = Vec::new();

        self.running_scans.retain(|task_id, scan| {
            let running_time = now.signed_duration_since(scan.started_at);
            if running_time > self.config.scan_timeout {
                stale_scans.push(*task_id);
                false
            } else {
                true
            }
        });

        // Update target metadata for failed scans
        for task_id in &stale_scans {
            self.complete_task(*task_id, false)?;
        }

        Ok(stale_scans)
    }

    /// Get scheduler statistics
    pub fn get_stats(&self) -> SchedulerStats {
        let mut targets_by_priority = HashMap::new();
        for metadata in self.target_metadata.values() {
            *targets_by_priority.entry(metadata.priority.clone()).or_insert(0) += 1;
        }

        SchedulerStats {
            total_targets: self.target_metadata.len(),
            targets_by_priority,
            running_scans: self.running_scans.len(),
            pending_tasks: self.pending_tasks.len(),
            max_concurrent_scans: self.config.max_concurrent_scans,
        }
    }
}

/// Alias for the main scheduler (backward compatibility)
pub type ReconScheduler = Scheduler;

/// Statistics about the scheduler state
#[derive(Debug, Clone, Serialize)]
pub struct SchedulerStats {
    pub total_targets: usize,
    pub targets_by_priority: HashMap<Priority, usize>,
    pub running_scans: usize,
    pub pending_tasks: usize,
    pub max_concurrent_scans: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ConsentScope;

    fn create_test_target(priority: Priority) -> Target {
        Target {
            id: Uuid::new_v4(),
            domain: "example.com".to_string(),
            ip_address: None,
            priority,
            status: TargetStatus::Active,
            consent_scope: ConsentScope::Passive,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_scan_at: None,
            scan_interval_hours: 24,
            metadata: None,
        }
    }

    #[test]
    fn test_scheduler_creation() {
        let scheduler = Scheduler::with_default_config();
        assert_eq!(scheduler.running_scans.len(), 0);
        assert_eq!(scheduler.pending_tasks.len(), 0);
    }

    #[test]
    fn test_add_and_remove_target() {
        let mut scheduler = Scheduler::with_default_config();
        let target = create_test_target(Priority::High);
        let target_id = target.id;

        scheduler.add_target(&target).unwrap();
        assert!(scheduler.target_metadata.contains_key(&target_id));

        scheduler.remove_target(&target_id).unwrap();
        assert!(!scheduler.target_metadata.contains_key(&target_id));
    }

    #[test]
    fn test_priority_scheduling() {
        let mut scheduler = Scheduler::with_default_config();
        
        let high_target = create_test_target(Priority::High);
        let low_target = create_test_target(Priority::Low);

        scheduler.add_target(&high_target).unwrap();
        scheduler.add_target(&low_target).unwrap();

        // High priority should be scheduled first
        if let Some(task) = scheduler.get_next_task() {
            assert_eq!(task.priority, Priority::High);
        }
    }

    #[test]
    fn test_round_robin_within_priority() {
        let mut config = SchedulerConfig::default();
        config.enable_round_robin = true;
        config.min_target_interval = Duration::seconds(0); // Allow immediate rescheduling for test

        let mut scheduler = Scheduler::new(config);
        
        let target1 = create_test_target(Priority::Medium);
        let target2 = create_test_target(Priority::Medium);
        let target1_id = target1.id;
        let target2_id = target2.id;

        scheduler.add_target(&target1).unwrap();
        scheduler.add_target(&target2).unwrap();

        // Get first task
        let task1 = scheduler.get_next_task();
        assert!(task1.is_some());
        
        // Get second task - should be different target
        let task2 = scheduler.get_next_task();
        assert!(task2.is_some());
        
        if let (Some(t1), Some(t2)) = (task1, task2) {
            assert_ne!(t1.target_id, t2.target_id);
            assert!(t1.target_id == target1_id || t1.target_id == target2_id);
            assert!(t2.target_id == target1_id || t2.target_id == target2_id);
        }
    }

    #[test]
    fn test_max_concurrent_scans() {
        let mut config = SchedulerConfig::default();
        config.max_concurrent_scans = 1;
        
        let mut scheduler = Scheduler::new(config);
        let target = create_test_target(Priority::High);

        scheduler.add_target(&target).unwrap();

        // Get first task
        let task1 = scheduler.get_next_task();
        assert!(task1.is_some());

        if let Some(task) = task1 {
            scheduler.start_task(&task, "worker1".to_string()).unwrap();
            
            // Should not get another task since max concurrent is 1
            let task2 = scheduler.get_next_task();
            assert!(task2.is_none());
            
            // Complete the task
            scheduler.complete_task(task.id, true).unwrap();
            
            // Now should be able to get another task
            let task3 = scheduler.get_next_task();
            assert!(task3.is_some());
        }
    }

    #[test]
    fn test_stale_scan_cleanup() {
        let mut config = SchedulerConfig::default();
        config.scan_timeout = Duration::seconds(1);
        
        let mut scheduler = Scheduler::new(config);
        let target = create_test_target(Priority::High);

        scheduler.add_target(&target).unwrap();

        if let Some(task) = scheduler.get_next_task() {
            scheduler.start_task(&task, "worker1".to_string()).unwrap();
            
            // Sleep to make scan stale (in real test, would mock time)
            std::thread::sleep(std::time::Duration::from_secs(2));
            
            let stale_scans = scheduler.cleanup_stale_scans().unwrap();
            assert_eq!(stale_scans.len(), 1);
            assert_eq!(scheduler.running_scans.len(), 0);
        }
    }

    #[test]
    fn test_scheduler_stats() {
        let mut scheduler = Scheduler::with_default_config();
        
        let high_target = create_test_target(Priority::High);
        let medium_target = create_test_target(Priority::Medium);

        scheduler.add_target(&high_target).unwrap();
        scheduler.add_target(&medium_target).unwrap();

        let stats = scheduler.get_stats();
        assert_eq!(stats.total_targets, 2);
        assert_eq!(stats.targets_by_priority[&Priority::High], 1);
        assert_eq!(stats.targets_by_priority[&Priority::Medium], 1);
        assert_eq!(stats.running_scans, 0);
        assert_eq!(stats.pending_tasks, 0);
    }
}
