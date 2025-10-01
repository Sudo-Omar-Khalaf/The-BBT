
use anyhow::{Result, anyhow};
use chrono::{DateTime, Utc, Duration};
use serde_json::{json, Value};
use std::time::Instant;

use crate::persistence::sqlite::{TargetRepository, EventRepository, SnapshotRepository, ConsentRepository};
use crate::core::scheduler::ReconScheduler;
use crate::config::consent::ConsentGuard;
use crate::core::suppression::SuppressionEngine;
use crate::core::retention::RetentionManager;

/// Health check component
#[derive(Debug, Clone)]
pub enum HealthComponent {
    Database,
    Scheduler,
    Consent,
    Suppression,
    Retention,
    All,
}

impl From<&str> for HealthComponent {
    fn from(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "database" | "db" => HealthComponent::Database,
            "scheduler" | "sched" => HealthComponent::Scheduler,
            "consent" => HealthComponent::Consent,
            "suppression" | "suppress" => HealthComponent::Suppression,
            "retention" => HealthComponent::Retention,
            _ => HealthComponent::All,
        }
    }
}

/// Health status
#[derive(Debug, Clone, PartialEq)]
pub enum HealthStatus {
    Healthy,
    Warning,
    Critical,
    Unknown,
}

impl HealthStatus {
    fn icon(&self) -> &str {
        match self {
            HealthStatus::Healthy => "✅",
            HealthStatus::Warning => "⚠️",
            HealthStatus::Critical => "❌",
            HealthStatus::Unknown => "❓",
        }
    }

    fn description(&self) -> &str {
        match self {
            HealthStatus::Healthy => "Healthy",
            HealthStatus::Warning => "Warning",
            HealthStatus::Critical => "Critical",
            HealthStatus::Unknown => "Unknown",
        }
    }
}

/// Health check result
#[derive(Debug, Clone)]
pub struct HealthResult {
    pub component: String,
    pub status: HealthStatus,
    pub message: String,
    pub details: Option<Value>,
    pub check_duration_ms: u64,
}

/// Execute health check
pub async fn execute_health_check(
    detailed: bool,
    component: Option<String>,
    target_repository: &dyn TargetRepository,
    event_repository: &dyn EventRepository,
    snapshot_repository: &dyn SnapshotRepository,
    consent_repository: &dyn ConsentRepository,
    scheduler: &ReconScheduler,
    consent_guard: &ConsentGuard,
    suppression_engine: &SuppressionEngine,
    retention_manager: &RetentionManager,
) -> Result<()> {
    let check_component = component.as_deref().map(HealthComponent::from).unwrap_or(HealthComponent::All);
    let start_time = Instant::now();

    println!("🏥 System Health Check");
    println!("{}", "═".repeat(50));
    println!("Started: {}", Utc::now().format("%Y-%m-%d %H:%M:%S UTC"));
    println!();

    let mut results = Vec::new();
    let mut overall_status = HealthStatus::Healthy;

    // Run checks based on component filter
    match check_component {
        HealthComponent::Database => {
            results.push(check_database_health(
                target_repository,
                event_repository,
                snapshot_repository,
                consent_repository,
                detailed,
            ).await);
        }
        HealthComponent::Scheduler => {
            results.push(check_scheduler_health(scheduler, detailed).await);
        }
        HealthComponent::Consent => {
            results.push(check_consent_health(consent_guard, consent_repository, detailed).await);
        }
        HealthComponent::Suppression => {
            results.push(check_suppression_health(suppression_engine, detailed).await);
        }
        HealthComponent::Retention => {
            results.push(check_retention_health(retention_manager, detailed).await);
        }
        HealthComponent::All => {
            results.push(check_database_health(
                target_repository,
                event_repository,
                snapshot_repository,
                consent_repository,
                detailed,
            ).await);
            results.push(check_scheduler_health(scheduler, detailed).await);
            results.push(check_consent_health(consent_guard, consent_repository, detailed).await);
            results.push(check_suppression_health(suppression_engine, detailed).await);
            results.push(check_retention_health(retention_manager, detailed).await);
        }
    }

    // Determine overall status
    for result in &results {
        match result.status {
            HealthStatus::Critical => overall_status = HealthStatus::Critical,
            HealthStatus::Warning if overall_status != HealthStatus::Critical => {
                overall_status = HealthStatus::Warning;
            }
            _ => {}
        }
    }

    // Print results
    for result in &results {
        println!("{} {} ({}ms)",
            result.status.icon(),
            result.component,
            result.check_duration_ms);
        println!("   Status: {}", result.status.description());
        println!("   Message: {}", result.message);
        
        if detailed && result.details.is_some() {
            println!("   Details:");
            print_health_details(result.details.as_ref().unwrap(), 2);
        }
        println!();
    }

    // Print summary
    let total_duration = start_time.elapsed();
    println!("{}", "─".repeat(50));
    println!("{} Overall Status: {} ({}ms total)",
        overall_status.icon(),
        overall_status.description(),
        total_duration.as_millis());

    // Print recommendations if issues found
    if overall_status != HealthStatus::Healthy {
        println!();
        println!("🔧 Recommendations:");
        print_health_recommendations(&results);
    }

    // Exit with appropriate code
    match overall_status {
        HealthStatus::Healthy => Ok(()),
        HealthStatus::Warning => {
            println!("\n⚠️  System has warnings - monitor closely");
            Ok(())
        }
        HealthStatus::Critical => {
            println!("\n❌ System has critical issues - immediate action required");
            Err(anyhow!("Critical health issues detected"))
        }
        HealthStatus::Unknown => {
            println!("\n❓ Unable to determine system health");
            Err(anyhow!("Health check incomplete"))
        }
    }
}

/// Check database health
async fn check_database_health(
    target_repository: &dyn TargetRepository,
    event_repository: &dyn EventRepository,
    snapshot_repository: &dyn SnapshotRepository,
    consent_repository: &dyn ConsentRepository,
    detailed: bool,
) -> HealthResult {
    let start = Instant::now();
    let mut status = HealthStatus::Healthy;
    let mut message = "Database is operational".to_string();
    let mut details = json!({});

    // Test database connectivity and basic operations
    let mut checks = Vec::new();

    // Check targets
    match target_repository.count().await {
        Ok(target_count) => {
            checks.push(("targets", "ok", target_count.to_string()));
            if detailed {
                details["targets"] = json!({
                    "total_count": target_count,
                    "status": "accessible"
                });
            }
        }
        Err(e) => {
            status = HealthStatus::Critical;
            message = format!("Target repository error: {}", e);
            checks.push(("targets", "error", e.to_string()));
        }
    }

    // Check events
    match event_repository.count().await {
        Ok(event_count) => {
            checks.push(("events", "ok", event_count.to_string()));
            if detailed {
                details["events"] = json!({
                    "total_count": event_count,
                    "status": "accessible"
                });
            }
        }
        Err(e) => {
            status = HealthStatus::Critical;
            message = format!("Event repository error: {}", e);
            checks.push(("events", "error", e.to_string()));
        }
    }

    // Check snapshots
    match snapshot_repository.count().await {
        Ok(snapshot_count) => {
            checks.push(("snapshots", "ok", snapshot_count.to_string()));
            if detailed {
                details["snapshots"] = json!({
                    "total_count": snapshot_count,
                    "status": "accessible"
                });
            }
        }
        Err(e) => {
            status = HealthStatus::Critical;
            message = format!("Snapshot repository error: {}", e);
            checks.push(("snapshots", "error", e.to_string()));
        }
    }

    // Check consents
    match consent_repository.count().await {
        Ok(consent_count) => {
            checks.push(("consents", "ok", consent_count.to_string()));
            if detailed {
                details["consents"] = json!({
                    "total_count": consent_count,
                    "status": "accessible"
                });
            }
        }
        Err(e) => {
            status = HealthStatus::Critical;
            message = format!("Consent repository error: {}", e);
            checks.push(("consents", "error", e.to_string()));
        }
    }

    if detailed {
        details["checks"] = json!(checks);
    }

    HealthResult {
        component: "Database".to_string(),
        status,
        message,
        details: if detailed { Some(details) } else { None },
        check_duration_ms: start.elapsed().as_millis() as u64,
    }
}

/// Check scheduler health
async fn check_scheduler_health(scheduler: &ReconScheduler, detailed: bool) -> HealthResult {
    let start = Instant::now();
    let mut status = HealthStatus::Healthy;
    let mut message = "Scheduler is operational".to_string();
    let mut details = json!({});

    // Check scheduler status
    let scheduler_status = scheduler.get_status().await;
    
    if detailed {
        details = json!({
            "active_scans": scheduler_status.active_scans,
            "queued_scans": scheduler_status.queued_scans,
            "last_scan": scheduler_status.last_scan_time.map(|t| t.to_rfc3339()),
            "uptime_seconds": scheduler_status.uptime.num_seconds(),
        });
    }

    // Check for warning conditions
    if scheduler_status.active_scans > 10 {
        status = HealthStatus::Warning;
        message = format!("High number of active scans: {}", scheduler_status.active_scans);
    }

    if scheduler_status.queued_scans > 50 {
        status = HealthStatus::Warning;
        message = format!("High number of queued scans: {}", scheduler_status.queued_scans);
    }

    // Check if scheduler has been idle too long
    if let Some(last_scan) = scheduler_status.last_scan_time {
        let time_since_last = Utc::now().signed_duration_since(last_scan);
        if time_since_last > Duration::hours(2) {
            status = HealthStatus::Warning;
            message = format!("No scans in {} hours", time_since_last.num_hours());
        }
    }

    HealthResult {
        component: "Scheduler".to_string(),
        status,
        message,
        details: if detailed { Some(details) } else { None },
        check_duration_ms: start.elapsed().as_millis() as u64,
    }
}

/// Check consent system health
async fn check_consent_health(
    consent_guard: &ConsentGuard,
    consent_repository: &dyn ConsentRepository,
    detailed: bool,
) -> HealthResult {
    let start = Instant::now();
    let mut status = HealthStatus::Healthy;
    let mut message = "Consent system is operational".to_string();
    let mut details = json!({});

    // Check consent validation
    let validation_status = consent_guard.get_validation_status().await;
    
    if detailed {
        details = json!({
            "cache_size": validation_status.cache_size,
            "cache_hit_rate": validation_status.cache_hit_rate,
            "validation_errors": validation_status.validation_errors,
        });
    }

    // Check for warning conditions
    if validation_status.cache_hit_rate < 0.8 {
        status = HealthStatus::Warning;
        message = format!("Low cache hit rate: {:.1}%", validation_status.cache_hit_rate * 100.0);
    }

    if validation_status.validation_errors > 10 {
        status = HealthStatus::Warning;
        message = format!("High validation error count: {}", validation_status.validation_errors);
    }

    // Check for expired consents
    match consent_repository.list_valid().await {
        Ok(valid_consents) => {
            let now = Utc::now();
            let expiring_soon = valid_consents.iter()
                .filter(|c| c.expires_at.map_or(false, |exp| (exp - now).num_days() < 7))
                .count();
            
            if expiring_soon > 0 {
                status = HealthStatus::Warning;
                message = format!("{} consents expiring within 7 days", expiring_soon);
            }
            
            if detailed {
                details["valid_consents"] = json!(valid_consents.len());
                details["expiring_soon"] = json!(expiring_soon);
            }
        }
        Err(e) => {
            status = HealthStatus::Critical;
            message = format!("Consent repository error: {}", e);
        }
    }

    HealthResult {
        component: "Consent".to_string(),
        status,
        message,
        details: if detailed { Some(details) } else { None },
        check_duration_ms: start.elapsed().as_millis() as u64,
    }
}

/// Check suppression engine health
async fn check_suppression_health(suppression_engine: &SuppressionEngine, detailed: bool) -> HealthResult {
    let start = Instant::now();
    let status = HealthStatus::Healthy;
    let message = "Suppression engine is operational".to_string();
    let mut details = json!({});

    // Check suppression statistics
    let suppression_stats = suppression_engine.get_statistics().await;
    
    if detailed {
        details = json!({
            "total_events_processed": suppression_stats.total_events_processed,
            "events_suppressed": suppression_stats.events_suppressed,
            "suppression_rate": suppression_stats.suppression_rate,
            "active_suppressions": suppression_stats.active_suppressions,
        });
    }

    HealthResult {
        component: "Suppression".to_string(),
        status,
        message,
        details: if detailed { Some(details) } else { None },
        check_duration_ms: start.elapsed().as_millis() as u64,
    }
}

/// Check retention manager health
async fn check_retention_health(retention_manager: &RetentionManager, detailed: bool) -> HealthResult {
    let start = Instant::now();
    let mut status = HealthStatus::Healthy;
    let mut message = "Retention manager is operational".to_string();
    let mut details = json!({});

    // Check retention status
    let retention_status = retention_manager.get_status().await;
    
    if detailed {
        details = json!({
            "last_cleanup": retention_status.last_cleanup_time.map(|t| t.to_rfc3339()),
            "items_purged_last_run": retention_status.items_purged_last_run,
            "cleanup_errors": retention_status.cleanup_errors,
        });
    }

    // Check if cleanup is overdue
    if let Some(last_cleanup) = retention_status.last_cleanup_time {
        let time_since_cleanup = Utc::now().signed_duration_since(last_cleanup);
        if time_since_cleanup > Duration::days(1) {
            status = HealthStatus::Warning;
            message = format!("Retention cleanup overdue by {} hours", time_since_cleanup.num_hours());
        }
    } else {
        status = HealthStatus::Warning;
        message = "No retention cleanup has been performed".to_string();
    }

    if retention_status.cleanup_errors > 5 {
        status = HealthStatus::Warning;
        message = format!("High cleanup error count: {}", retention_status.cleanup_errors);
    }

    HealthResult {
        component: "Retention".to_string(),
        status,
        message,
        details: if detailed { Some(details) } else { None },
        check_duration_ms: start.elapsed().as_millis() as u64,
    }
}

/// Print health details recursively
fn print_health_details(value: &Value, indent_level: usize) {
    let indent = "   ".repeat(indent_level);
    
    match value {
        Value::Object(map) => {
            for (key, val) in map {
                match val {
                    Value::Object(_) | Value::Array(_) => {
                        println!("{}{}:", indent, key);
                        print_health_details(val, indent_level + 1);
                    }
                    _ => {
                        println!("{}{}: {}", indent, key, format_health_value(val));
                    }
                }
            }
        }
        Value::Array(arr) => {
            for (i, val) in arr.iter().enumerate() {
                match val {
                    Value::Object(_) | Value::Array(_) => {
                        println!("{}[{}]:", indent, i);
                        print_health_details(val, indent_level + 1);
                    }
                    _ => {
                        println!("{}[{}]: {}", indent, i, format_health_value(val));
                    }
                }
            }
        }
        _ => {
            println!("{}{}", indent, format_health_value(value));
        }
    }
}

/// Format a JSON value for health display
fn format_health_value(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_string(),
        _ => value.to_string(),
    }
}

/// Print health recommendations based on issues found
fn print_health_recommendations(results: &[HealthResult]) {
    for result in results {
        match result.status {
            HealthStatus::Critical => {
                println!("   🔴 {}: Immediate attention required", result.component);
                match result.component.as_str() {
                    "Database" => println!("      → Check database connectivity and permissions"),
                    "Scheduler" => println!("      → Restart scheduler service or check resource usage"),
                    "Consent" => println!("      → Review consent configuration and validation logic"),
                    _ => println!("      → Check component logs and configuration"),
                }
            }
            HealthStatus::Warning => {
                println!("   ⚠️  {}: Monitor and consider action", result.component);
                match result.component.as_str() {
                    "Scheduler" => println!("      → Consider adjusting scan concurrency or intervals"),
                    "Consent" => println!("      → Review and renew expiring consents"),
                    "Retention" => println!("      → Schedule retention cleanup or check configuration"),
                    _ => println!("      → Monitor component performance"),
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_health_component_from_str() {
        assert!(matches!(HealthComponent::from("database"), HealthComponent::Database));
        assert!(matches!(HealthComponent::from("DB"), HealthComponent::Database));
        assert!(matches!(HealthComponent::from("scheduler"), HealthComponent::Scheduler));
        assert!(matches!(HealthComponent::from("consent"), HealthComponent::Consent));
        assert!(matches!(HealthComponent::from("invalid"), HealthComponent::All));
    }

    #[test]
    fn test_health_status_display() {
        assert_eq!(HealthStatus::Healthy.icon(), "✅");
        assert_eq!(HealthStatus::Warning.icon(), "⚠️");
        assert_eq!(HealthStatus::Critical.icon(), "❌");
        assert_eq!(HealthStatus::Unknown.icon(), "❓");

        assert_eq!(HealthStatus::Healthy.description(), "Healthy");
        assert_eq!(HealthStatus::Warning.description(), "Warning");
        assert_eq!(HealthStatus::Critical.description(), "Critical");
        assert_eq!(HealthStatus::Unknown.description(), "Unknown");
    }

    #[test]
    fn test_format_health_value() {
        assert_eq!(format_health_value(&json!("test")), "test");
        assert_eq!(format_health_value(&json!(42)), "42");
        assert_eq!(format_health_value(&json!(true)), "true");
        assert_eq!(format_health_value(&json!(null)), "null");
    }
}
