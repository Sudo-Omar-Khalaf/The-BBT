
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde_json;

use crate::models::{Target, TargetStatus, Priority};
use crate::persistence::sqlite::TargetRepository;

/// Output format for list targets command
#[derive(Debug, Clone)]
pub enum OutputFormat {
    Table,
    Json,
    Compact,
}

impl From<&str> for OutputFormat {
    fn from(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "json" => OutputFormat::Json,
            "compact" => OutputFormat::Compact,
            _ => OutputFormat::Table,
        }
    }
}

/// List all targets with optional filtering
pub async fn execute_list_targets(
    status_filter: Option<&str>,
    priority_filter: Option<&str>,
    output_format: OutputFormat,
    repository: &dyn TargetRepository,
) -> Result<()> {
    // Get all targets
    let mut targets = repository.list_all().await
        .map_err(|e| anyhow::anyhow!("Failed to fetch targets: {}", e))?;

    // Apply status filter
    if let Some(status_str) = status_filter {
        let status = parse_target_status(status_str)?;
        targets.retain(|target| target.status == status);
    }

    // Apply priority filter
    if let Some(priority_str) = priority_filter {
        let priority = parse_priority(priority_str)?;
        targets.retain(|target| target.priority == priority);
    }

    // Sort targets by created_at (newest first)
    targets.sort_by(|a, b| b.created_at.cmp(&a.created_at));

    // Output results
    match output_format {
        OutputFormat::Json => output_json(&targets)?,
        OutputFormat::Compact => output_compact(&targets)?,
        OutputFormat::Table => output_table(&targets)?,
    }

    Ok(())
}

/// Parse target status from string
fn parse_target_status(status_str: &str) -> Result<TargetStatus> {
    match status_str.to_lowercase().as_str() {
        "active" => Ok(TargetStatus::Active),
        "paused" => Ok(TargetStatus::Paused),
        "disabled" => Ok(TargetStatus::Disabled),
        _ => Err(anyhow::anyhow!("Invalid status: {}. Must be one of: active, paused, disabled", status_str)),
    }
}

/// Parse priority from string
fn parse_priority(priority_str: &str) -> Result<Priority> {
    match priority_str.to_lowercase().as_str() {
        "low" => Ok(Priority::Low),
        "medium" => Ok(Priority::Medium),
        "high" => Ok(Priority::High),
        "critical" => Ok(Priority::Critical),
        _ => Err(anyhow::anyhow!("Invalid priority: {}. Must be one of: low, medium, high, critical", priority_str)),
    }
}

/// Output targets in JSON format
fn output_json(targets: &[Target]) -> Result<()> {
    let json = serde_json::to_string_pretty(targets)
        .map_err(|e| anyhow::anyhow!("Failed to serialize targets to JSON: {}", e))?;
    println!("{}", json);
    Ok(())
}

/// Output targets in compact format
fn output_compact(targets: &[Target]) -> Result<()> {
    if targets.is_empty() {
        println!("No targets found.");
        return Ok(());
    }

    for target in targets {
        let tags_str = if target.tags.is_empty() {
            String::new()
        } else {
            format!(" ({})", target.tags.iter().cloned().collect::<Vec<_>>().join(","))
        };

        let last_scan = target.last_scan_at
            .map(|dt| format_relative_time(&dt))
            .unwrap_or_else(|| "never".to_string());

        let next_scan = target.next_scan_at
            .map(|dt| format_relative_time(&dt))
            .unwrap_or_else(|| "not scheduled".to_string());

        println!(
            "{} {} [{:?}] {:?} | last: {} | next: {}{}",
            target.id,
            target.domain,
            target.priority,
            target.status,
            last_scan,
            next_scan,
            tags_str
        );
    }

    println!("\nTotal: {} targets", targets.len());
    Ok(())
}

/// Output targets in table format
fn output_table(targets: &[Target]) -> Result<()> {
    if targets.is_empty() {
        println!("No targets found.");
        return Ok(());
    }

    // Print header
    println!("{:<36} {:<25} {:<8} {:<10} {:<8} {:<15} {:<15} {:<20}",
        "ID", "DOMAIN", "PRIORITY", "STATUS", "SCOPE", "LAST_SCAN", "NEXT_SCAN", "TAGS");
    println!("{}", "─".repeat(130));

    // Print targets
    for target in targets {
        let last_scan = target.last_scan_at
            .map(|dt| format_relative_time(&dt))
            .unwrap_or_else(|| "never".to_string());

        let next_scan = target.next_scan_at
            .map(|dt| format_relative_time(&dt))
            .unwrap_or_else(|| "not scheduled".to_string());

        let tags_str = if target.tags.len() > 3 {
            format!("{}...", target.tags.iter().take(3).cloned().collect::<Vec<_>>().join(","))
        } else {
            target.tags.iter().cloned().collect::<Vec<_>>().join(",")
        };

        println!("{:<36} {:<25} {:<8} {:<10} {:<8} {:<15} {:<15} {:<20}",
            format!("{:.8}...", target.id),
            if target.domain.len() > 25 { 
                format!("{}...", &target.domain[..22]) 
            } else { 
                target.domain.clone() 
            },
            format!("{:?}", target.priority),
            format!("{:?}", target.status),
            format!("{:?}", target.consent_scope),
            last_scan,
            next_scan,
            tags_str
        );
    }

    println!("\nTotal: {} targets", targets.len());

    // Print summary statistics
    let active_count = targets.iter().filter(|t| t.status == TargetStatus::Active).count();
    let critical_count = targets.iter().filter(|t| t.priority == Priority::Critical).count();
    let high_count = targets.iter().filter(|t| t.priority == Priority::High).count();

    println!("\nSummary:");
    println!("  Active: {}", active_count);
    println!("  Critical priority: {}", critical_count);
    println!("  High priority: {}", high_count);

    Ok(())
}

/// Format a datetime as a relative time string
fn format_relative_time(dt: &DateTime<Utc>) -> String {
    let now = Utc::now();
    let duration = now.signed_duration_since(*dt);

    if duration.num_seconds() < 0 {
        // Future time
        let future_duration = dt.signed_duration_since(now);
        if future_duration.num_minutes() < 60 {
            format!("in {}m", future_duration.num_minutes())
        } else if future_duration.num_hours() < 24 {
            format!("in {}h", future_duration.num_hours())
        } else {
            format!("in {}d", future_duration.num_days())
        }
    } else {
        // Past time
        if duration.num_minutes() < 60 {
            format!("{}m ago", duration.num_minutes())
        } else if duration.num_hours() < 24 {
            format!("{}h ago", duration.num_hours())
        } else if duration.num_days() < 30 {
            format!("{}d ago", duration.num_days())
        } else {
            dt.format("%Y-%m-%d").to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ConsentScope, TargetStatus};
    use crate::persistence::sqlite::{TargetRepository, RepositoryResult};
    use async_trait::async_trait;
    use chrono::Duration;
    use std::collections::{HashMap, HashSet};
    use std::sync::Arc;
    use tokio::sync::Mutex;
    use uuid::Uuid;

    // Mock repository for testing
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

    fn create_test_target(domain: &str, priority: Priority, status: TargetStatus) -> Target {
        let now = Utc::now();
        Target {
            id: Uuid::new_v4(),
            domain: domain.to_string(),
            priority,
            status,
            consent_scope: ConsentScope::Passive,
            tags: HashSet::new(),
            created_at: now,
            updated_at: now,
            last_scan_at: Some(now - Duration::hours(2)),
            next_scan_at: Some(now + Duration::hours(1)),
            scan_interval: Duration::hours(24),
            metadata: HashMap::new(),
        }
    }

    #[test]
    fn test_parse_target_status() {
        assert_eq!(parse_target_status("active").unwrap(), TargetStatus::Active);
        assert_eq!(parse_target_status("PAUSED").unwrap(), TargetStatus::Paused);
        assert_eq!(parse_target_status("disabled").unwrap(), TargetStatus::Disabled);
        
        assert!(parse_target_status("invalid").is_err());
    }

    #[test]
    fn test_parse_priority() {
        assert_eq!(parse_priority("low").unwrap(), Priority::Low);
        assert_eq!(parse_priority("MEDIUM").unwrap(), Priority::Medium);
        assert_eq!(parse_priority("high").unwrap(), Priority::High);
        assert_eq!(parse_priority("critical").unwrap(), Priority::Critical);
        
        assert!(parse_priority("invalid").is_err());
    }

    #[test]
    fn test_format_relative_time() {
        let now = Utc::now();
        
        // Past times
        let past_5m = now - Duration::minutes(5);
        assert_eq!(format_relative_time(&past_5m), "5m ago");
        
        let past_2h = now - Duration::hours(2);
        assert_eq!(format_relative_time(&past_2h), "2h ago");
        
        let past_3d = now - Duration::days(3);
        assert_eq!(format_relative_time(&past_3d), "3d ago");
        
        // Future times
        let future_30m = now + Duration::minutes(30);
        assert_eq!(format_relative_time(&future_30m), "in 30m");
        
        let future_5h = now + Duration::hours(5);
        assert_eq!(format_relative_time(&future_5h), "in 5h");
    }

    #[tokio::test]
    async fn test_list_targets_empty() {
        let repo = MockTargetRepository::new_with_targets(vec![]);
        
        let result = execute_list_targets(
            None,
            None,
            OutputFormat::Table,
            &repo,
        ).await;
        
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_list_targets_with_filters() {
        let targets = vec![
            create_test_target("example.com", Priority::High, TargetStatus::Active),
            create_test_target("test.com", Priority::Low, TargetStatus::Paused),
            create_test_target("demo.com", Priority::High, TargetStatus::Active),
        ];
        
        let repo = MockTargetRepository::new_with_targets(targets);
        
        // Test with status filter
        let result = execute_list_targets(
            Some("active"),
            None,
            OutputFormat::Compact,
            &repo,
        ).await;
        
        assert!(result.is_ok());
        
        // Test with priority filter
        let result = execute_list_targets(
            None,
            Some("high"),
            OutputFormat::Json,
            &repo,
        ).await;
        
        assert!(result.is_ok());
    }

    #[test]
    fn test_output_format_from_str() {
        assert!(matches!(OutputFormat::from("json"), OutputFormat::Json));
        assert!(matches!(OutputFormat::from("JSON"), OutputFormat::Json));
        assert!(matches!(OutputFormat::from("compact"), OutputFormat::Compact));
        assert!(matches!(OutputFormat::from("table"), OutputFormat::Table));
        assert!(matches!(OutputFormat::from("invalid"), OutputFormat::Table));
    }
}
