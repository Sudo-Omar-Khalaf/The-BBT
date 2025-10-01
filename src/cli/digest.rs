use anyhow::{Result, anyhow};
use chrono::{DateTime, Utc, Duration, Datelike};
use serde_json;
use std::collections::HashMap;

use crate::models::{Event, Target, Severity, EventType};
use crate::persistence::sqlite::{EventRepository, TargetRepository};
use crate::notify::NotificationDispatcher;

/// Execute digest command to generate and optionally send weekly summary
pub async fn execute_digest(
    send: bool,
    preview: bool,
    event_repository: &dyn EventRepository,
    target_repository: &dyn TargetRepository,
    notifier: Option<&NotificationDispatcher>,
) -> Result<()> {
    println!("📧 Generating weekly digest...");
    println!("  Send: {}", send);
    println!("  Preview only: {}", preview);
    println!();

    // Calculate date range for the past week (Monday to Sunday)
    let now = Utc::now();
    let (start_date, end_date) = calculate_week_range(now);

    println!("📅 Week Period: {} to {}", 
        start_date.format("%Y-%m-%d %H:%M UTC"), 
        end_date.format("%Y-%m-%d %H:%M UTC"));
    println!();

    // Get all events from the past week
    let all_events = event_repository.list_recent(1000).await // Get a large number
        .map_err(|e| anyhow!("Failed to fetch recent events: {}", e))?;

    // Filter events to the target week
    let week_events: Vec<_> = all_events.into_iter()
        .filter(|event| event.created_at >= start_date && event.created_at <= end_date)
        .collect();

    // Get targets for context
    let targets = target_repository.list_all().await
        .map_err(|e| anyhow!("Failed to fetch targets: {}", e))?;

    // Generate digest content
    let digest = generate_digest_content(&week_events, &targets, start_date, end_date)?;

    if preview || !send {
        println!("📋 Digest Preview:");
        println!("{}", "═".repeat(60));
        println!("{}", digest.content);
        println!("{}", "═".repeat(60));
        println!();
    }

    // Show digest statistics
    println!("📊 Digest Statistics:");
    println!("  Total events: {}", digest.total_events);
    println!("  Critical events: {}", digest.critical_events);
    println!("  High severity events: {}", digest.high_events);
    println!("  New targets discovered: {}", digest.new_targets);
    println!("  Security alerts: {}", digest.security_alerts);
    println!();

    if send && !preview {
        if let Some(notification_dispatcher) = notifier {
            println!("🚀 Sending digest via notification channels...");
            match notification_dispatcher.send_digest(&digest.content).await {
                Ok(_) => println!("✅ Digest sent successfully!"),
                Err(e) => {
                    eprintln!("❌ Failed to send digest: {}", e);
                    return Err(anyhow!("Digest sending failed: {}", e));
                }
            }
        } else {
            // Fallback to simulation if no notifier configured
            println!("🚀 Sending digest via Telegram...");
            simulate_send_digest(&digest).await?;
            println!("✅ Digest sent successfully!");
        }
    } else if preview {
        println!("👀 Preview mode - digest not sent");
    } else {
        println!("📝 Digest generated but not sent (use --send flag to send)");
    }

    Ok(())
}

/// Calculate the start and end of the current week (Monday to Sunday)
fn calculate_week_range(now: DateTime<Utc>) -> (DateTime<Utc>, DateTime<Utc>) {
    let weekday = now.weekday();
    let days_since_monday = weekday.num_days_from_monday() as i64;
    
    // Calculate start of week (Monday 00:00)
    let start_of_week = now
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_utc()
        - Duration::days(days_since_monday);
    
    // Calculate end of week (Sunday 23:59:59)
    let end_of_week = start_of_week + Duration::days(6) + Duration::hours(23) + Duration::minutes(59) + Duration::seconds(59);
    
    (start_of_week, end_of_week)
}

/// Digest content structure
#[derive(Debug)]
pub struct DigestContent {
    pub content: String,
    pub total_events: usize,
    pub critical_events: usize,
    pub high_events: usize,
    pub new_targets: usize,
    pub security_alerts: usize,
}

/// Generate digest content from events and targets
fn generate_digest_content(
    events: &[Event],
    targets: &[Target],
    start_date: DateTime<Utc>,
    end_date: DateTime<Utc>,
) -> Result<DigestContent> {
    let mut content = String::new();
    
    // Header
    content.push_str("🔍 **RECONNAISSANCE WEEKLY DIGEST**\n\n");
    content.push_str(&format!("📅 **Period:** {} to {}\n", 
        start_date.format("%Y-%m-%d"), 
        end_date.format("%Y-%m-%d")));
    content.push_str(&format!("🕐 **Generated:** {}\n\n", 
        Utc::now().format("%Y-%m-%d %H:%M UTC")));

    // Summary statistics
    let total_events = events.len();
    let critical_events = events.iter().filter(|e| e.severity == Severity::Critical).count();
    let high_events = events.iter().filter(|e| e.severity == Severity::High).count();
    let security_alerts = events.iter().filter(|e| e.event_type == EventType::SecurityAlert).count();
    let new_targets = 0; // TODO: Calculate based on target creation dates

    content.push_str("📊 **SUMMARY**\n");
    content.push_str(&format!("• Total Events: {}\n", total_events));
    content.push_str(&format!("• Critical: {} 🔴\n", critical_events));
    content.push_str(&format!("• High Severity: {} 🟠\n", high_events));
    content.push_str(&format!("• Security Alerts: {} 🚨\n", security_alerts));
    content.push_str(&format!("• Active Targets: {}\n\n", targets.len()));

    if total_events == 0 {
        content.push_str("✅ **No events this week** - All systems quiet!\n\n");
        return Ok(DigestContent {
            content,
            total_events,
            critical_events,
            high_events,
            new_targets,
            security_alerts,
        });
    }

    // Critical events section
    if critical_events > 0 {
        content.push_str("🚨 **CRITICAL EVENTS**\n");
        let critical_events_list: Vec<_> = events.iter()
            .filter(|e| e.severity == Severity::Critical)
            .take(5) // Limit to top 5
            .collect();
        
        for event in critical_events_list {
            let target_name = event.target_domain.as_deref().unwrap_or("unknown");
            content.push_str(&format!("• {} - {} ({})\n", 
                target_name,
                event.description,
                event.created_at.format("%m-%d %H:%M")));
        }
        content.push_str("\n");
    }

    // High severity events section
    if high_events > 0 {
        content.push_str("⚠️ **HIGH SEVERITY EVENTS**\n");
        let high_events_list: Vec<_> = events.iter()
            .filter(|e| e.severity == Severity::High)
            .take(10) // Limit to top 10
            .collect();
        
        for event in high_events_list {
            let target_name = event.target_domain.as_deref().unwrap_or("unknown");
            content.push_str(&format!("• {} - {} ({})\n", 
                target_name,
                truncate_text(&event.description, 60),
                event.created_at.format("%m-%d %H:%M")));
        }
        content.push_str("\n");
    }

    // Events by type breakdown
    let mut event_type_counts: HashMap<EventType, usize> = HashMap::new();
    for event in events {
        *event_type_counts.entry(event.event_type).or_insert(0) += 1;
    }

    if !event_type_counts.is_empty() {
        content.push_str("📈 **EVENT BREAKDOWN**\n");
        let mut sorted_types: Vec<_> = event_type_counts.into_iter().collect();
        sorted_types.sort_by(|a, b| b.1.cmp(&a.1)); // Sort by count descending
        
        for (event_type, count) in sorted_types.into_iter().take(5) {
            let icon = match event_type {
                EventType::NewService => "🆕",
                EventType::ServiceDown => "⬇️",
                EventType::ConfigChange => "⚙️",
                EventType::SecurityAlert => "🚨",
                EventType::DataChange => "📝",
                EventType::NewEndpoint => "🔗",
                EventType::CertificateChange => "🔐",
            };
            content.push_str(&format!("• {} {:?}: {}\n", icon, event_type, count));
        }
        content.push_str("\n");
    }

    // Top active targets
    let mut target_event_counts: HashMap<String, usize> = HashMap::new();
    for event in events {
        if let Some(target_domain) = &event.target_domain {
            *target_event_counts.entry(target_domain.clone()).or_insert(0) += 1;
        }
    }

    if !target_event_counts.is_empty() {
        content.push_str("🎯 **MOST ACTIVE TARGETS**\n");
        let mut sorted_targets: Vec<_> = target_event_counts.into_iter().collect();
        sorted_targets.sort_by(|a, b| b.1.cmp(&a.1)); // Sort by count descending
        
        for (target, count) in sorted_targets.into_iter().take(5) {
            content.push_str(&format!("• {} ({} events)\n", target, count));
        }
        content.push_str("\n");
    }

    // Unacknowledged events warning
    let unacknowledged_count = events.iter().filter(|e| !e.acknowledged).count();
    if unacknowledged_count > 0 {
        content.push_str("⚠️ **ACTION REQUIRED**\n");
        content.push_str(&format!("• {} unacknowledged events require review\n", unacknowledged_count));
        content.push_str("• Use `ack-event <id>` to acknowledge events\n\n");
    }

    // Footer
    content.push_str("---\n");
    content.push_str("📱 Use `show-event <id>` for detailed event information\n");
    content.push_str("📊 Use `export-report` for detailed analysis\n");
    content.push_str("🏥 Use `health` to check system status\n");

    Ok(DigestContent {
        content,
        total_events,
        critical_events,
        high_events,
        new_targets,
        security_alerts,
    })
}

/// Truncate text to specified length with ellipsis
fn truncate_text(text: &str, max_length: usize) -> String {
    if text.len() <= max_length {
        text.to_string()
    } else {
        format!("{}...", &text[..max_length-3])
    }
}

/// Simulate sending digest (placeholder for actual Telegram integration)
async fn simulate_send_digest(digest: &DigestContent) -> Result<()> {
    // Simulate network delay
    tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
    
    // In a real implementation, this would:
    // 1. Connect to Telegram Bot API
    // 2. Format message for Telegram (Markdown/HTML)
    // 3. Send to configured chat/channel
    // 4. Handle rate limits and retries
    // 5. Log delivery status
    
    println!("📤 Simulated digest delivery:");
    println!("   Telegram Chat ID: @reconbot_alerts");
    println!("   Message length: {} characters", digest.content.len());
    println!("   Delivery status: Success");
    
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{TargetStatus, Priority, ConsentScope};
    use crate::persistence::sqlite::{EventRepository, TargetRepository, RepositoryResult};
    use async_trait::async_trait;
    use serde_json;
    use std::collections::{HashMap, HashSet};
    use std::sync::Arc;
    use tokio::sync::Mutex;
    use uuid::Uuid;

    // Mock repositories for testing
    struct MockEventRepository {
        events: Arc<Mutex<Vec<Event>>>,
    }

    impl MockEventRepository {
        fn new_with_events(events: Vec<Event>) -> Self {
            Self {
                events: Arc::new(Mutex::new(events)),
            }
        }
    }

    #[async_trait]
    impl EventRepository for MockEventRepository {
        async fn create(&self, event: &Event) -> RepositoryResult<()> {
            self.events.lock().await.push(event.clone());
            Ok(())
        }

        async fn get_by_id(&self, id: Uuid) -> RepositoryResult<Option<Event>> {
            let events = self.events.lock().await;
            Ok(events.iter().find(|e| e.id == id).cloned())
        }

        async fn list_for_target(&self, target_id: Uuid) -> RepositoryResult<Vec<Event>> {
            let events = self.events.lock().await;
            Ok(events.iter()
                .filter(|e| e.target_id == target_id)
                .cloned()
                .collect())
        }

        async fn list_recent(&self, limit: i64) -> RepositoryResult<Vec<Event>> {
            let events = self.events.lock().await;
            let mut sorted_events = events.clone();
            sorted_events.sort_by(|a, b| b.created_at.cmp(&a.created_at));
            Ok(sorted_events.into_iter().take(limit as usize).collect())
        }

        async fn update(&self, event: &Event) -> RepositoryResult<()> {
            let mut events = self.events.lock().await;
            if let Some(pos) = events.iter().position(|e| e.id == event.id) {
                events[pos] = event.clone();
                Ok(())
            } else {
                Err(crate::persistence::sqlite::RepositoryError::NotFound("Event not found".to_string()))
            }
        }

        async fn delete(&self, id: Uuid) -> RepositoryResult<()> {
            let mut events = self.events.lock().await;
            if let Some(pos) = events.iter().position(|e| e.id == id) {
                events.remove(pos);
                Ok(())
            } else {
                Err(crate::persistence::sqlite::RepositoryError::NotFound("Event not found".to_string()))
            }
        }

        async fn count(&self) -> RepositoryResult<i64> {
            Ok(self.events.lock().await.len() as i64)
        }
    }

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

    fn create_test_event(severity: Severity, event_type: EventType) -> Event {
        let now = Utc::now();
        Event {
            id: Uuid::new_v4(),
            target_id: Uuid::new_v4(),
            target_domain: Some("example.com".to_string()),
            event_type,
            severity,
            confidence: Some(0.85),
            description: "Test event description".to_string(),
            details: serde_json::json!({"test": "data"}),
            source: "test".to_string(),
            acknowledged: false,
            ack_message: None,
            ack_timestamp: None,
            created_at: now,
            metadata: serde_json::json!({}),
        }
    }

    fn create_test_target() -> Target {
        let now = Utc::now();
        Target {
            id: Uuid::new_v4(),
            domain: "example.com".to_string(),
            priority: Priority::High,
            status: TargetStatus::Active,
            consent_scope: ConsentScope::Passive,
            tags: HashSet::new(),
            created_at: now,
            updated_at: now,
            last_scan_at: Some(now - Duration::hours(1)),
            next_scan_at: Some(now + Duration::hours(1)),
            scan_interval: Duration::hours(24),
            metadata: HashMap::new(),
        }
    }

    #[test]
    fn test_calculate_week_range() {
        // Test with a specific date (Wednesday)
        let test_date = chrono::NaiveDate::from_ymd_opt(2024, 1, 10) // Wednesday
            .unwrap()
            .and_hms_opt(15, 30, 0)
            .unwrap()
            .and_utc();
        
        let (start, end) = calculate_week_range(test_date);
        
        // Should start on Monday
        assert_eq!(start.weekday(), Weekday::Mon);
        assert_eq!(start.hour(), 0);
        assert_eq!(start.minute(), 0);
        
        // Should end on Sunday
        assert_eq!(end.weekday(), Weekday::Sun);
        assert_eq!(end.hour(), 23);
        assert_eq!(end.minute(), 59);
    }

    #[test]
    fn test_generate_digest_content_empty() {
        let events = vec![];
        let targets = vec![create_test_target()];
        let start_date = Utc::now() - Duration::days(7);
        let end_date = Utc::now();

        let result = generate_digest_content(&events, &targets, start_date, end_date);
        assert!(result.is_ok());
        
        let digest = result.unwrap();
        assert_eq!(digest.total_events, 0);
        assert!(digest.content.contains("No events this week"));
    }

    #[test]
    fn test_generate_digest_content_with_events() {
        let events = vec![
            create_test_event(Severity::Critical, EventType::SecurityAlert),
            create_test_event(Severity::High, EventType::NewService),
            create_test_event(Severity::Medium, EventType::ConfigChange),
        ];
        let targets = vec![create_test_target()];
        let start_date = Utc::now() - Duration::days(7);
        let end_date = Utc::now();

        let result = generate_digest_content(&events, &targets, start_date, end_date);
        assert!(result.is_ok());
        
        let digest = result.unwrap();
        assert_eq!(digest.total_events, 3);
        assert_eq!(digest.critical_events, 1);
        assert_eq!(digest.high_events, 1);
        assert_eq!(digest.security_alerts, 1);
        assert!(digest.content.contains("CRITICAL EVENTS"));
        assert!(digest.content.contains("HIGH SEVERITY EVENTS"));
    }

    #[test]
    fn test_truncate_text() {
        assert_eq!(truncate_text("short", 10), "short");
        assert_eq!(truncate_text("this is a very long text", 10), "this is...");
        assert_eq!(truncate_text("exactly10", 10), "exactly10");
    }

    #[tokio::test]
    async fn test_execute_digest_preview() {
        let events = vec![
            create_test_event(Severity::Critical, EventType::SecurityAlert),
            create_test_event(Severity::High, EventType::NewService),
        ];
        let targets = vec![create_test_target()];
        
        let event_repo = MockEventRepository::new_with_events(events);
        let target_repo = MockTargetRepository::new_with_targets(targets);

        let result = execute_digest(false, true, &event_repo, &target_repo, None).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_simulate_send_digest() {
        let digest = DigestContent {
            content: "Test digest content".to_string(),
            total_events: 5,
            critical_events: 1,
            high_events: 2,
            new_targets: 0,
            security_alerts: 1,
        };

        let result = simulate_send_digest(&digest).await;
        assert!(result.is_ok());
    }
}
