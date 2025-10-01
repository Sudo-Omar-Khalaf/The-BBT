
use anyhow::{Result, anyhow};
use chrono::Utc;
use std::time::Instant;
use tokio::time::{sleep, Duration as TokioDuration};

use crate::core::scheduler::{ReconScheduler, ScanResult};
use crate::core::diff::DiffEngine;
use crate::core::suppression::SuppressionEngine;
use crate::core::retention::RetentionManager;
use crate::persistence::sqlite::{TargetRepository, EventRepository, SnapshotRepository};
use crate::config::consent::ConsentGuard;

/// Execute a reconnaissance cycle
pub async fn execute_run_cycle(
    max_concurrent: Option<u32>,
    timeout_minutes: Option<u32>,
    dry_run: bool,
    target_filter: Option<String>,
    target_repository: &dyn TargetRepository,
    event_repository: &dyn EventRepository,
    snapshot_repository: &dyn SnapshotRepository,
    scheduler: &ReconScheduler,
    diff_engine: &DiffEngine,
    suppression_engine: &SuppressionEngine,
    retention_manager: &RetentionManager,
    consent_guard: &ConsentGuard,
) -> Result<()> {
    let cycle_start = Instant::now();
    let timeout = timeout_minutes.unwrap_or(60);
    let max_concurrent = max_concurrent.unwrap_or(5);
    
    println!("🚀 Starting reconnaissance cycle");
    println!("  Max concurrent scans: {}", max_concurrent);
    println!("  Timeout: {} minutes", timeout);
    println!("  Dry run: {}", dry_run);
    if let Some(filter) = &target_filter {
        println!("  Target filter: {}", filter);
    }
    println!();

    if dry_run {
        println!("⚠️  DRY RUN MODE - No actual scanning will be performed");
        println!();
    }

    // Step 1: Get targets due for scanning
    let mut targets = if let Some(filter) = &target_filter {
        // Filter targets by domain pattern
        let all_targets = target_repository.list_due_for_scan().await
            .map_err(|e| anyhow!("Failed to fetch targets: {}", e))?;
        all_targets.into_iter()
            .filter(|t| t.domain.contains(filter))
            .collect()
    } else {
        target_repository.list_due_for_scan().await
            .map_err(|e| anyhow!("Failed to fetch targets: {}", e))?
    };

    if targets.is_empty() {
        println!("✓ No targets due for scanning");
        return Ok(());
    }

    println!("📋 Found {} targets due for scanning:", targets.len());
    for target in &targets {
        let next_scan = target.next_scan_at
            .map(|dt| dt.format("%H:%M:%S").to_string())
            .unwrap_or_else(|| "now".to_string());
        println!("  • {} [{:?}] (due: {})", target.domain, target.priority, next_scan);
    }
    println!();

    // Step 2: Validate consent for each target
    let mut valid_targets = Vec::new();
    let mut consent_failures = 0;

    for target in targets {
        if consent_guard.validate_target_scope(&target.id, &target.consent_scope).await {
            valid_targets.push(target);
        } else {
            consent_failures += 1;
            println!("⚠️  Skipping {} - consent validation failed", target.domain);
        }
    }

    if consent_failures > 0 {
        println!("⚠️  {} targets skipped due to consent validation failures", consent_failures);
        println!();
    }

    if valid_targets.is_empty() {
        println!("❌ No targets passed consent validation");
        return Ok(());
    }

    // Step 3: Schedule and execute scans
    let scan_results = if dry_run {
        simulate_scans(&valid_targets).await
    } else {
        execute_scans(
            valid_targets,
            max_concurrent,
            timeout,
            scheduler,
        ).await?
    };

    println!("📊 Scan execution completed:");
    let successful_scans = scan_results.iter().filter(|r| r.success).count();
    let failed_scans = scan_results.len() - successful_scans;
    println!("  ✓ Successful: {}", successful_scans);
    if failed_scans > 0 {
        println!("  ❌ Failed: {}", failed_scans);
    }
    println!();

    if dry_run {
        println!("✓ Dry run completed - no changes were made");
        println!("⏱️  Total time: {:.2}s", cycle_start.elapsed().as_secs_f64());
        return Ok(());
    }

    // Step 4: Process scan results and detect changes
    let mut events_generated = 0;
    let mut snapshots_created = 0;

    for scan_result in scan_results.iter().filter(|r| r.success) {
        // Create snapshot
        let snapshot_result = diff_engine.create_snapshot(
            &scan_result.target_id,
            &scan_result.data,
        ).await;

        match snapshot_result {
            Ok(snapshot) => {
                snapshots_created += 1;
                
                // Save snapshot
                if let Err(e) = snapshot_repository.create(&snapshot).await {
                    println!("⚠️  Failed to save snapshot for {}: {}", scan_result.target_domain, e);
                    continue;
                }
                
                // Detect changes and generate events
                match diff_engine.detect_changes(&scan_result.target_id).await {
                    Ok(events) => {
                        for event in events {
                            // Apply suppression
                            if !suppression_engine.should_suppress(&event).await {
                                if let Err(e) = event_repository.create(&event).await {
                                    println!("⚠️  Failed to save event: {}", e);
                                } else {
                                    events_generated += 1;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        println!("⚠️  Failed to detect changes for {}: {}", scan_result.target_domain, e);
                    }
                }
            }
            Err(e) => {
                println!("⚠️  Failed to create snapshot for {}: {}", scan_result.target_domain, e);
            }
        }
    }

    println!("🔍 Change detection completed:");
    println!("  📸 Snapshots created: {}", snapshots_created);
    println!("  🚨 Events generated: {}", events_generated);
    println!();

    // Step 5: Run retention cleanup
    println!("🧹 Running retention cleanup...");
    match retention_manager.run_cleanup().await {
        Ok(stats) => {
            println!("  ✓ Retention cleanup completed");
            println!("    Snapshots purged: {}", stats.snapshots_purged);
            println!("    Events purged: {}", stats.events_purged);
            println!("    Artifacts purged: {}", stats.artifacts_purged);
        }
        Err(e) => {
            println!("  ⚠️  Retention cleanup failed: {}", e);
        }
    }
    println!();

    // Step 6: Update scan statistics
    let total_time = cycle_start.elapsed();
    println!("✅ Reconnaissance cycle completed successfully");
    println!("⏱️  Total time: {:.2}s", total_time.as_secs_f64());
    println!("📈 Summary:");
    println!("  Targets scanned: {}/{}", successful_scans, valid_targets.len());
    println!("  Snapshots created: {}", snapshots_created);
    println!("  Events generated: {}", events_generated);
    println!("  Average scan time: {:.2}s", 
        total_time.as_secs_f64() / valid_targets.len().max(1) as f64);

    Ok(())
}

/// Simulate scans for dry run mode
async fn simulate_scans(targets: &[crate::models::Target]) -> Vec<ScanResult> {
    let mut results = Vec::new();
    
    for target in targets {
        println!("🔍 [DRY RUN] Scanning {}...", target.domain);
        
        // Simulate scan delay
        sleep(TokioDuration::from_millis(100)).await;
        
        results.push(ScanResult {
            target_id: target.id,
            target_domain: target.domain.clone(),
            success: true,
            data: serde_json::json!({
                "dry_run": true,
                "timestamp": Utc::now().to_rfc3339(),
                "simulated_ports": [80, 443, 22],
                "simulated_services": ["http", "https", "ssh"]
            }),
            error: None,
            scan_duration: std::time::Duration::from_millis(100),
        });
    }
    
    results
}

/// Execute actual scans with concurrency control
async fn execute_scans(
    targets: Vec<crate::models::Target>,
    max_concurrent: u32,
    timeout_minutes: u32,
    scheduler: &ReconScheduler,
) -> Result<Vec<ScanResult>> {
    use tokio::time::timeout;
    
    println!("🔍 Executing scans with max concurrency: {}", max_concurrent);
    
    let timeout_duration = TokioDuration::from_secs(timeout_minutes as u64 * 60);
    
    // Execute scans with timeout
    let scan_future = scheduler.execute_batch_scans(targets, max_concurrent);
    
    match timeout(timeout_duration, scan_future).await {
        Ok(results) => Ok(results),
        Err(_) => {
            println!("⚠️  Scan execution timed out after {} minutes", timeout_minutes);
            Err(anyhow!("Scan execution timed out"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Target, Event, Snapshot, TargetStatus, Priority, ConsentScope};
    use crate::persistence::sqlite::{TargetRepository, EventRepository, SnapshotRepository, RepositoryResult};
    use async_trait::async_trait;
    use std::collections::{HashMap, HashSet};
    use std::sync::Arc;
    use tokio::sync::Mutex;
    use uuid::Uuid;

    // Mock repositories for testing
    struct MockTargetRepository {
        targets: Arc<Mutex<Vec<Target>>>,
    }

    impl MockTargetRepository {
        fn new_with_targets(targets: Vec<Target>) -> Self {
            Self {
                targets: Arc::new(Mutex::new(targets)),
            }
        }
    }

    #[async_trait]
    impl TargetRepository for MockTargetRepository {
        async fn create(&self, target: &Target) -> RepositoryResult<()> {
            self.targets.lock().await.push(target.clone());
            Ok(())
        }

        async fn get_by_id(&self, id: Uuid) -> RepositoryResult<Option<Target>> {
            let targets = self.targets.lock().await;
            Ok(targets.iter().find(|t| t.id == id).cloned())
        }

        async fn get_by_domain(&self, domain: &str) -> RepositoryResult<Option<Target>> {
            let targets = self.targets.lock().await;
            Ok(targets.iter().find(|t| t.domain == domain).cloned())
        }

        async fn list_all(&self) -> RepositoryResult<Vec<Target>> {
            Ok(self.targets.lock().await.clone())
        }

        async fn list_active(&self) -> RepositoryResult<Vec<Target>> {
            let targets = self.targets.lock().await;
            Ok(targets.iter()
                .filter(|t| t.status == TargetStatus::Active)
                .cloned()
                .collect())
        }

        async fn list_due_for_scan(&self) -> RepositoryResult<Vec<Target>> {
            let targets = self.targets.lock().await;
            let now = Utc::now();
            Ok(targets.iter()
                .filter(|t| t.next_scan_at.map_or(false, |next| next <= now))
                .cloned()
                .collect())
        }

        async fn update(&self, target: &Target) -> RepositoryResult<()> {
            let mut targets = self.targets.lock().await;
            if let Some(pos) = targets.iter().position(|t| t.id == target.id) {
                targets[pos] = target.clone();
                Ok(())
            } else {
                Err(crate::persistence::sqlite::RepositoryError::NotFound("Target not found".to_string()))
            }
        }

        async fn delete(&self, id: Uuid) -> RepositoryResult<()> {
            let mut targets = self.targets.lock().await;
            if let Some(pos) = targets.iter().position(|t| t.id == id) {
                targets.remove(pos);
                Ok(())
            } else {
                Err(crate::persistence::sqlite::RepositoryError::NotFound("Target not found".to_string()))
            }
        }

        async fn count(&self) -> RepositoryResult<i64> {
            Ok(self.targets.lock().await.len() as i64)
        }
    }

    struct MockEventRepository;
    
    #[async_trait]
    impl EventRepository for MockEventRepository {
        async fn create(&self, _event: &Event) -> RepositoryResult<()> {
            Ok(())
        }

        async fn get_by_id(&self, _id: Uuid) -> RepositoryResult<Option<Event>> {
            Ok(None)
        }

        async fn list_for_target(&self, _target_id: Uuid) -> RepositoryResult<Vec<Event>> {
            Ok(vec![])
        }

        async fn list_recent(&self, _limit: i64) -> RepositoryResult<Vec<Event>> {
            Ok(vec![])
        }

        async fn update(&self, _event: &Event) -> RepositoryResult<()> {
            Ok(())
        }

        async fn delete(&self, _id: Uuid) -> RepositoryResult<()> {
            Ok(())
        }

        async fn count(&self) -> RepositoryResult<i64> {
            Ok(0)
        }
    }

    struct MockSnapshotRepository;
    
    #[async_trait]
    impl SnapshotRepository for MockSnapshotRepository {
        async fn create(&self, _snapshot: &Snapshot) -> RepositoryResult<()> {
            Ok(())
        }

        async fn get_by_id(&self, _id: Uuid) -> RepositoryResult<Option<Snapshot>> {
            Ok(None)
        }

        async fn get_latest_for_target(&self, _target_id: Uuid) -> RepositoryResult<Option<Snapshot>> {
            Ok(None)
        }

        async fn list_for_target(&self, _target_id: Uuid) -> RepositoryResult<Vec<Snapshot>> {
            Ok(vec![])
        }

        async fn delete(&self, _id: Uuid) -> RepositoryResult<()> {
            Ok(())
        }

        async fn count(&self) -> RepositoryResult<i64> {
            Ok(0)
        }
    }

    fn create_test_target(domain: &str, due_for_scan: bool) -> Target {
        let now = Utc::now();
        Target {
            id: Uuid::new_v4(),
            domain: domain.to_string(),
            priority: Priority::Medium,
            status: TargetStatus::Active,
            consent_scope: ConsentScope::Passive,
            tags: HashSet::new(),
            created_at: now,
            updated_at: now,
            last_scan_at: None,
            next_scan_at: if due_for_scan { 
                Some(now - chrono::Duration::minutes(5)) 
            } else { 
                Some(now + chrono::Duration::hours(1)) 
            },
            scan_interval: chrono::Duration::hours(24),
            metadata: HashMap::new(),
        }
    }

    #[tokio::test]
    async fn test_run_cycle_no_targets_due() {
        let targets = vec![
            create_test_target("example.com", false),
            create_test_target("test.com", false),
        ];
        
        let target_repo = MockTargetRepository::new_with_targets(targets);
        let event_repo = MockEventRepository;
        let snapshot_repo = MockSnapshotRepository;
        let scheduler = ReconScheduler::new();
        let diff_engine = DiffEngine::new();
        let suppression_engine = SuppressionEngine::new();
        let retention_manager = RetentionManager::new();
        let consent_guard = ConsentGuard::new();

        let result = execute_run_cycle(
            Some(3),
            Some(30),
            false,
            None,
            &target_repo,
            &event_repo,
            &snapshot_repo,
            &scheduler,
            &diff_engine,
            &suppression_engine,
            &retention_manager,
            &consent_guard,
        ).await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_run_cycle_dry_run() {
        let targets = vec![
            create_test_target("example.com", true),
            create_test_target("test.com", true),
        ];
        
        let target_repo = MockTargetRepository::new_with_targets(targets);
        let event_repo = MockEventRepository;
        let snapshot_repo = MockSnapshotRepository;
        let scheduler = ReconScheduler::new();
        let diff_engine = DiffEngine::new();
        let suppression_engine = SuppressionEngine::new();
        let retention_manager = RetentionManager::new();
        let consent_guard = ConsentGuard::new();

        let result = execute_run_cycle(
            Some(3),
            Some(30),
            true, // dry run
            None,
            &target_repo,
            &event_repo,
            &snapshot_repo,
            &scheduler,
            &diff_engine,
            &suppression_engine,
            &retention_manager,
            &consent_guard,
        ).await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_run_cycle_with_filter() {
        let targets = vec![
            create_test_target("example.com", true),
            create_test_target("test.org", true),
            create_test_target("demo.com", true),
        ];
        
        let target_repo = MockTargetRepository::new_with_targets(targets);
        let event_repo = MockEventRepository;
        let snapshot_repo = MockSnapshotRepository;
        let scheduler = ReconScheduler::new();
        let diff_engine = DiffEngine::new();
        let suppression_engine = SuppressionEngine::new();
        let retention_manager = RetentionManager::new();
        let consent_guard = ConsentGuard::new();

        let result = execute_run_cycle(
            Some(3),
            Some(30),
            true,
            Some(".com".to_string()), // filter for .com domains
            &target_repo,
            &event_repo,
            &snapshot_repo,
            &scheduler,
            &diff_engine,
            &suppression_engine,
            &retention_manager,
            &consent_guard,
        ).await;

        assert!(result.is_ok());
    }

    #[test]
    fn test_simulate_scans() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let targets = vec![
                create_test_target("example.com", true),
                create_test_target("test.com", true),
            ];

            let results = simulate_scans(&targets).await;
            
            assert_eq!(results.len(), 2);
            assert!(results.iter().all(|r| r.success));
            assert!(results.iter().all(|r| r.data.get("dry_run").is_some()));
        });
    }
}
