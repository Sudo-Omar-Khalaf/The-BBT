//! Event weekly digest generation for automated reporting
//!
//! This module provides core functionality for generating comprehensive weekly
//! digests of reconnaissance events, target activities, and system status.
//! 
//! ## Key Features
//!
//! - **Weekly Digest Generation**: Automated weekly summaries of all events
//! - **Event Categorization**: Groups events by severity, type, and target
//! - **Statistical Analysis**: Provides metrics and trend analysis
//! - **Customizable Templates**: Supports multiple output formats
//! - **Scheduling Integration**: Works with the scheduler for automated delivery
//! - **Performance Metrics**: Tracks system performance and scan statistics
//! - **Action Items**: Identifies events requiring attention
//!
//! ## Usage
//!
//! ```rust,no_run
//! use crate::core::digest::{DigestGenerator, DigestConfig, DigestPeriod};
//! use chrono::{DateTime, Utc};
//!
//! // Create digest generator
//! let config = DigestConfig::default();
//! let generator = DigestGenerator::new(config, repository, notifier);
//!
//! // Generate weekly digest
//! let digest = generator.generate_weekly_digest().await?;
//!
//! // Send digest
//! generator.send_digest(&digest).await?;
//! ```

use anyhow::{Result, anyhow};
use chrono::{DateTime, Utc, Duration, Weekday, Datelike};
use serde::{Serialize, Deserialize};
use std::collections::HashMap;
use std::sync::Arc;
use tracing::{debug, info, warn, instrument};
use uuid::Uuid;

use crate::models::{Event, Target, Severity, EventType, TargetStatus};
use crate::persistence::sqlite::{Repository, EventRepository, TargetRepository};
use crate::notify::NotificationDispatcher;

/// Configuration for digest generation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestConfig {
    /// Enable digest generation
    pub enabled: bool,
    /// Default digest period
    pub default_period: DigestPeriod,
    /// Maximum events per digest
    pub max_events_per_digest: usize,
    /// Include performance metrics
    pub include_performance_metrics: bool,
    /// Include target statistics
    pub include_target_stats: bool,
    /// Minimum severity level to include
    pub min_severity: Severity,
    /// Template format
    pub template_format: DigestFormat,
    /// Time zone for scheduling
    pub timezone: String,
}

impl Default for DigestConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_period: DigestPeriod::Weekly,
            max_events_per_digest: 100,
            include_performance_metrics: true,
            include_target_stats: true,
            min_severity: Severity::Low,
            template_format: DigestFormat::Markdown,
            timezone: "UTC".to_string(),
        }
    }
}

/// Digest time periods
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DigestPeriod {
    Daily,
    Weekly,
    Monthly,
    Custom { days: u32 },
}

/// Digest output formats
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DigestFormat {
    Markdown,
    Html,
    Json,
    Plain,
}

/// Complete digest content with metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Digest {
    /// Unique digest identifier
    pub id: Uuid,
    /// Period covered by this digest
    pub period: DigestPeriod,
    /// Start time of coverage period
    pub period_start: DateTime<Utc>,
    /// End time of coverage period
    pub period_end: DateTime<Utc>,
    /// When this digest was generated
    pub generated_at: DateTime<Utc>,
    /// Content format
    pub format: DigestFormat,
    /// Formatted digest content
    pub content: String,
    /// Summary statistics
    pub summary: DigestSummary,
    /// Detailed sections
    pub sections: Vec<DigestSection>,
}

/// Summary statistics for the digest
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestSummary {
    /// Total events in period
    pub total_events: usize,
    /// Events by severity
    pub events_by_severity: HashMap<Severity, usize>,
    /// Events by type
    pub events_by_type: HashMap<EventType, usize>,
    /// Active targets count
    pub active_targets: usize,
    /// New targets discovered
    pub new_targets: usize,
    /// Targets scanned
    pub targets_scanned: usize,
    /// Security alerts count
    pub security_alerts: usize,
    /// Unacknowledged events
    pub unacknowledged_events: usize,
    /// Performance metrics
    pub performance_metrics: Option<PerformanceMetrics>,
}

/// Performance metrics for the period
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceMetrics {
    /// Average scan duration
    pub avg_scan_duration_seconds: f64,
    /// Total scan time
    pub total_scan_time_seconds: f64,
    /// Scans completed
    pub scans_completed: usize,
    /// Scans failed
    pub scans_failed: usize,
    /// Success rate percentage
    pub success_rate: f64,
    /// System uptime percentage
    pub uptime_percentage: f64,
}

/// Individual digest section
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestSection {
    /// Section title
    pub title: String,
    /// Section content
    pub content: String,
    /// Section priority
    pub priority: u32,
    /// Number of items in section
    pub item_count: usize,
}

/// Main digest generator
pub struct DigestGenerator {
    config: DigestConfig,
    repository: Arc<dyn Repository>,
    notifier: Option<Arc<NotificationDispatcher>>,
}

impl DigestGenerator {
    /// Create a new digest generator
    pub fn new(
        config: DigestConfig,
        repository: Arc<dyn Repository>,
        notifier: Option<Arc<NotificationDispatcher>>,
    ) -> Self {
        Self {
            config,
            repository,
            notifier,
        }
    }

    /// Generate digest for the specified period
    #[instrument(skip(self))]
    pub async fn generate_digest(&self, period: DigestPeriod) -> Result<Digest> {
        if !self.config.enabled {
            return Err(anyhow!("Digest generation is disabled"));
        }

        info!("Generating digest for period: {:?}", period);

        let (start_time, end_time) = self.calculate_period_range(&period)?;
        
        debug!("Digest period: {} to {}", start_time, end_time);

        // Gather data from repositories
        let events = self.get_events_for_period(start_time, end_time).await?;
        let targets = self.repository.targets().list_all().await
            .map_err(|e| anyhow!("Failed to fetch targets: {}", e))?;

        // Generate summary statistics
        let summary = self.generate_summary(&events, &targets, start_time, end_time).await?;

        // Generate sections
        let sections = self.generate_sections(&events, &targets, &summary).await?;

        // Format content
        let content = self.format_digest_content(&summary, &sections)?;

        let digest = Digest {
            id: Uuid::new_v4(),
            period,
            period_start: start_time,
            period_end: end_time,
            generated_at: Utc::now(),
            format: self.config.template_format.clone(),
            content,
            summary,
            sections,
        };

        info!(
            "Generated digest: {} events, {} targets, {} sections",
            digest.summary.total_events,
            digest.summary.active_targets,
            digest.sections.len()
        );

        Ok(digest)
    }

    /// Generate weekly digest (convenience method)
    pub async fn generate_weekly_digest(&self) -> Result<Digest> {
        self.generate_digest(DigestPeriod::Weekly).await
    }

    /// Generate daily digest (convenience method)
    pub async fn generate_daily_digest(&self) -> Result<Digest> {
        self.generate_digest(DigestPeriod::Daily).await
    }

    /// Send digest via configured notifiers
    #[instrument(skip(self, digest))]
    pub async fn send_digest(&self, digest: &Digest) -> Result<()> {
        if let Some(notifier) = &self.notifier {
            info!("Sending digest {} via notification channels", digest.id);
            
            notifier.send_digest(&digest.content).await
                .map_err(|e| anyhow!("Failed to send digest: {}", e))?;

            info!("Digest sent successfully");
        } else {
            warn!("No notifier configured, digest not sent");
        }

        Ok(())
    }

    /// Calculate time range for the given period
    fn calculate_period_range(&self, period: &DigestPeriod) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
        let now = Utc::now();
        
        match period {
            DigestPeriod::Daily => {
                let start = now.date_naive().and_hms_opt(0, 0, 0)
                    .ok_or_else(|| anyhow!("Failed to create start time"))?
                    .and_utc() - Duration::days(1);
                let end = start + Duration::days(1) - Duration::seconds(1);
                Ok((start, end))
            }
            DigestPeriod::Weekly => {
                // Calculate Monday to Sunday week
                let days_since_monday = match now.weekday() {
                    Weekday::Mon => 0,
                    Weekday::Tue => 1,
                    Weekday::Wed => 2,
                    Weekday::Thu => 3,
                    Weekday::Fri => 4,
                    Weekday::Sat => 5,
                    Weekday::Sun => 6,
                };
                
                let monday = now.date_naive() - Duration::days(days_since_monday as i64 + 7);
                let start = monday.and_hms_opt(0, 0, 0)
                    .ok_or_else(|| anyhow!("Failed to create start time"))?
                    .and_utc();
                let end = start + Duration::days(7) - Duration::seconds(1);
                Ok((start, end))
            }
            DigestPeriod::Monthly => {
                let start_of_month = now.date_naive().with_day(1)
                    .ok_or_else(|| anyhow!("Failed to calculate start of month"))?;
                let start = start_of_month.and_hms_opt(0, 0, 0)
                    .ok_or_else(|| anyhow!("Failed to create start time"))?
                    .and_utc() - Duration::days(30); // Previous month approximately
                let end = start + Duration::days(30) - Duration::seconds(1);
                Ok((start, end))
            }
            DigestPeriod::Custom { days } => {
                let start = now - Duration::days(*days as i64);
                let end = now;
                Ok((start, end))
            }
        }
    }

    /// Get events for the specified period
    async fn get_events_for_period(
        &self,
        start_time: DateTime<Utc>,
        end_time: DateTime<Utc>,
    ) -> Result<Vec<Event>> {
        let all_events = self.repository.events().list_recent(self.config.max_events_per_digest as i64).await
            .map_err(|e| anyhow!("Failed to fetch events: {}", e))?;

        let filtered_events: Vec<_> = all_events.into_iter()
            .filter(|event| {
                event.created_at >= start_time && 
                event.created_at <= end_time &&
                self.severity_meets_threshold(event.severity)
            })
            .collect();

        debug!("Found {} events for period", filtered_events.len());
        Ok(filtered_events)
    }

    /// Check if severity meets the configured threshold
    fn severity_meets_threshold(&self, severity: Severity) -> bool {
        use Severity::*;
        let severity_level = match severity {
            Critical => 4,
            High => 3,
            Medium => 2,
            Low => 1,
        };
        let threshold_level = match self.config.min_severity {
            Critical => 4,
            High => 3,
            Medium => 2,
            Low => 1,
        };
        severity_level >= threshold_level
    }

    /// Generate summary statistics
    async fn generate_summary(
        &self,
        events: &[Event],
        targets: &[Target],
        start_time: DateTime<Utc>,
        end_time: DateTime<Utc>,
    ) -> Result<DigestSummary> {
        let total_events = events.len();
        
        // Events by severity
        let mut events_by_severity = HashMap::new();
        for event in events {
            *events_by_severity.entry(event.severity).or_insert(0) += 1;
        }

        // Events by type
        let mut events_by_type = HashMap::new();
        for event in events {
            *events_by_type.entry(event.event_type).or_insert(0) += 1;
        }

        // Target statistics
        let active_targets = targets.iter().filter(|t| t.status == TargetStatus::Active).count();
        let new_targets = targets.iter()
            .filter(|t| t.created_at >= start_time && t.created_at <= end_time)
            .count();
        let targets_scanned = targets.iter()
            .filter(|t| t.last_scan_at.map_or(false, |scan_time| scan_time >= start_time))
            .count();

        // Security alerts
        let security_alerts = events.iter()
            .filter(|e| e.event_type == EventType::SecurityAlert)
            .count();

        // Unacknowledged events
        let unacknowledged_events = events.iter()
            .filter(|e| !e.acknowledged)
            .count();

        // Performance metrics (simplified)
        let performance_metrics = if self.config.include_performance_metrics {
            Some(self.calculate_performance_metrics(targets, start_time, end_time).await?)
        } else {
            None
        };

        Ok(DigestSummary {
            total_events,
            events_by_severity,
            events_by_type,
            active_targets,
            new_targets,
            targets_scanned,
            security_alerts,
            unacknowledged_events,
            performance_metrics,
        })
    }

    /// Calculate performance metrics
    async fn calculate_performance_metrics(
        &self,
        targets: &[Target],
        _start_time: DateTime<Utc>,
        _end_time: DateTime<Utc>,
    ) -> Result<PerformanceMetrics> {
        // Simplified performance metrics calculation
        let total_targets = targets.len();
        let scanned_targets = targets.iter()
            .filter(|t| t.last_scan_at.is_some())
            .count();

        let success_rate = if total_targets > 0 {
            (scanned_targets as f64 / total_targets as f64) * 100.0
        } else {
            100.0
        };

        Ok(PerformanceMetrics {
            avg_scan_duration_seconds: 30.0, // Placeholder
            total_scan_time_seconds: (scanned_targets as f64) * 30.0,
            scans_completed: scanned_targets,
            scans_failed: total_targets - scanned_targets,
            success_rate,
            uptime_percentage: 99.5, // Placeholder
        })
    }

    /// Generate digest sections
    async fn generate_sections(
        &self,
        events: &[Event],
        targets: &[Target],
        summary: &DigestSummary,
    ) -> Result<Vec<DigestSection>> {
        let mut sections = Vec::new();

        // Executive Summary
        sections.push(self.generate_executive_summary(summary)?);

        // Critical Events
        if summary.events_by_severity.get(&Severity::Critical).unwrap_or(&0) > &0 {
            sections.push(self.generate_critical_events_section(events)?);
        }

        // Security Alerts
        if summary.security_alerts > 0 {
            sections.push(self.generate_security_alerts_section(events)?);
        }

        // Target Activity
        sections.push(self.generate_target_activity_section(targets, summary)?);

        // Event Breakdown
        sections.push(self.generate_event_breakdown_section(summary)?);

        // Performance Metrics
        if let Some(metrics) = &summary.performance_metrics {
            sections.push(self.generate_performance_section(metrics)?);
        }

        // Action Items
        if summary.unacknowledged_events > 0 {
            sections.push(self.generate_action_items_section(events)?);
        }

        // Sort sections by priority
        sections.sort_by(|a, b| a.priority.cmp(&b.priority));

        Ok(sections)
    }

    /// Generate executive summary section
    fn generate_executive_summary(&self, summary: &DigestSummary) -> Result<DigestSection> {
        let content = format!(
            "Total events: {}\nCritical: {}\nHigh: {}\nSecurity alerts: {}\nActive targets: {}",
            summary.total_events,
            summary.events_by_severity.get(&Severity::Critical).unwrap_or(&0),
            summary.events_by_severity.get(&Severity::High).unwrap_or(&0),
            summary.security_alerts,
            summary.active_targets
        );

        Ok(DigestSection {
            title: "Executive Summary".to_string(),
            content,
            priority: 1,
            item_count: 5,
        })
    }

    /// Generate critical events section
    fn generate_critical_events_section(&self, events: &[Event]) -> Result<DigestSection> {
        let critical_events: Vec<_> = events.iter()
            .filter(|e| e.severity == Severity::Critical)
            .take(10)
            .collect();

        let mut content = String::new();
        for event in critical_events.iter() {
            content.push_str(&format!(
                "• {} - {} ({})\n",
                event.target_domain.as_deref().unwrap_or("unknown"),
                event.description,
                event.created_at.format("%m-%d %H:%M")
            ));
        }

        Ok(DigestSection {
            title: "Critical Events".to_string(),
            content,
            priority: 2,
            item_count: critical_events.len(),
        })
    }

    /// Generate security alerts section
    fn generate_security_alerts_section(&self, events: &[Event]) -> Result<DigestSection> {
        let security_events: Vec<_> = events.iter()
            .filter(|e| e.event_type == EventType::SecurityAlert)
            .take(10)
            .collect();

        let mut content = String::new();
        for event in security_events.iter() {
            content.push_str(&format!(
                "• {} - {} ({})\n",
                event.target_domain.as_deref().unwrap_or("unknown"),
                event.description,
                event.created_at.format("%m-%d %H:%M")
            ));
        }

        Ok(DigestSection {
            title: "Security Alerts".to_string(),
            content,
            priority: 3,
            item_count: security_events.len(),
        })
    }

    /// Generate target activity section
    fn generate_target_activity_section(&self, targets: &[Target], summary: &DigestSummary) -> Result<DigestSection> {
        let content = format!(
            "Active targets: {}\nNew targets: {}\nTargets scanned: {}",
            summary.active_targets,
            summary.new_targets,
            summary.targets_scanned
        );

        Ok(DigestSection {
            title: "Target Activity".to_string(),
            content,
            priority: 4,
            item_count: 3,
        })
    }

    /// Generate event breakdown section
    fn generate_event_breakdown_section(&self, summary: &DigestSummary) -> Result<DigestSection> {
        let mut content = String::new();
        
        content.push_str("Events by Type:\n");
        for (event_type, count) in &summary.events_by_type {
            content.push_str(&format!("• {:?}: {}\n", event_type, count));
        }

        Ok(DigestSection {
            title: "Event Breakdown".to_string(),
            content,
            priority: 5,
            item_count: summary.events_by_type.len(),
        })
    }

    /// Generate performance section
    fn generate_performance_section(&self, metrics: &PerformanceMetrics) -> Result<DigestSection> {
        let content = format!(
            "Scans completed: {}\nSuccess rate: {:.1}%\nUptime: {:.1}%\nAvg scan duration: {:.1}s",
            metrics.scans_completed,
            metrics.success_rate,
            metrics.uptime_percentage,
            metrics.avg_scan_duration_seconds
        );

        Ok(DigestSection {
            title: "Performance Metrics".to_string(),
            content,
            priority: 6,
            item_count: 4,
        })
    }

    /// Generate action items section
    fn generate_action_items_section(&self, events: &[Event]) -> Result<DigestSection> {
        let unacknowledged: Vec<_> = events.iter()
            .filter(|e| !e.acknowledged)
            .take(5)
            .collect();

        let mut content = String::new();
        content.push_str(&format!("Unacknowledged events: {}\n", unacknowledged.len()));
        
        for event in unacknowledged.iter() {
            content.push_str(&format!(
                "• Event {} requires acknowledgment\n",
                event.id
            ));
        }

        Ok(DigestSection {
            title: "Action Items".to_string(),
            content,
            priority: 7,
            item_count: unacknowledged.len(),
        })
    }

    /// Format digest content based on configured format
    fn format_digest_content(&self, summary: &DigestSummary, sections: &[DigestSection]) -> Result<String> {
        match self.config.template_format {
            DigestFormat::Markdown => self.format_markdown(summary, sections),
            DigestFormat::Html => self.format_html(summary, sections),
            DigestFormat::Json => self.format_json(summary, sections),
            DigestFormat::Plain => self.format_plain(summary, sections),
        }
    }

    /// Format as Markdown
    fn format_markdown(&self, _summary: &DigestSummary, sections: &[DigestSection]) -> Result<String> {
        let mut content = String::new();
        content.push_str("# Reconnaissance Digest\n\n");

        for section in sections {
            content.push_str(&format!("## {}\n\n", section.title));
            content.push_str(&section.content);
            content.push_str("\n\n");
        }

        Ok(content)
    }

    /// Format as HTML
    fn format_html(&self, _summary: &DigestSummary, sections: &[DigestSection]) -> Result<String> {
        let mut content = String::new();
        content.push_str("<html><body>\n");
        content.push_str("<h1>Reconnaissance Digest</h1>\n");

        for section in sections {
            content.push_str(&format!("<h2>{}</h2>\n", section.title));
            content.push_str(&format!("<pre>{}</pre>\n", section.content));
        }

        content.push_str("</body></html>\n");
        Ok(content)
    }

    /// Format as JSON
    fn format_json(&self, summary: &DigestSummary, sections: &[DigestSection]) -> Result<String> {
        let digest_data = serde_json::json!({
            "summary": summary,
            "sections": sections
        });

        serde_json::to_string_pretty(&digest_data)
            .map_err(|e| anyhow!("Failed to serialize digest as JSON: {}", e))
    }

    /// Format as plain text
    fn format_plain(&self, _summary: &DigestSummary, sections: &[DigestSection]) -> Result<String> {
        let mut content = String::new();
        content.push_str("RECONNAISSANCE DIGEST\n");
        content.push_str("===================\n\n");

        for section in sections {
            content.push_str(&format!("{}\n", section.title.to_uppercase()));
            content.push_str(&"-".repeat(section.title.len()));
            content.push_str("\n");
            content.push_str(&section.content);
            content.push_str("\n\n");
        }

        Ok(content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ConsentScope, Priority};
    use crate::persistence::sqlite::{EventRepository, TargetRepository, RepositoryResult};
    use async_trait::async_trait;
    use std::collections::HashSet;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    // Mock repositories for testing
    struct MockEventRepository {
        events: Arc<Mutex<Vec<Event>>>,
    }

    struct MockTargetRepository {
        targets: Arc<Mutex<Vec<Target>>>,
    }

    struct MockRepository {
        events: Arc<MockEventRepository>,
        targets: Arc<MockTargetRepository>,
    }

    impl MockRepository {
        fn new() -> Self {
            Self {
                events: Arc::new(MockEventRepository {
                    events: Arc::new(Mutex::new(Vec::new())),
                }),
                targets: Arc::new(MockTargetRepository {
                    targets: Arc::new(Mutex::new(Vec::new())),
                }),
            }
        }
    }

    impl Repository for MockRepository {
        fn targets(&self) -> &dyn TargetRepository {
            self.targets.as_ref()
        }
        
        fn consents(&self) -> &dyn crate::persistence::sqlite::ConsentRepository {
            panic!("Not implemented for test")
        }
        
        fn snapshots(&self) -> &dyn crate::persistence::sqlite::SnapshotRepository {
            panic!("Not implemented for test")
        }
        
        fn events(&self) -> &dyn EventRepository {
            self.events.as_ref()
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
            Ok(events.iter().filter(|e| e.target_id == target_id).cloned().collect())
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
            Ok(targets.iter().filter(|t| t.status == TargetStatus::Active).cloned().collect())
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
            description: "Test event".to_string(),
            confidence: 0.9,
            evidence: Some("Test evidence".to_string()),
            acknowledged: false,
            created_at: now,
            updated_at: now,
            metadata: HashMap::new(),
        }
    }

    fn create_test_target() -> Target {
        let now = Utc::now();
        Target {
            id: Uuid::new_v4(),
            domain: "example.com".to_string(),
            ip_address: None,
            priority: Priority::High,
            status: TargetStatus::Active,
            consent_scope: ConsentScope::Passive,
            created_at: now,
            updated_at: now,
            last_scan_at: Some(now - Duration::hours(1)),
            scan_interval_hours: 24,
            metadata: None,
        }
    }

    #[tokio::test]
    async fn test_digest_generator_creation() {
        let config = DigestConfig::default();
        let repository = Arc::new(MockRepository::new()) as Arc<dyn Repository>;
        
        let generator = DigestGenerator::new(config, repository, None);
        assert!(generator.config.enabled);
    }

    #[tokio::test]
    async fn test_calculate_period_range_weekly() {
        let config = DigestConfig::default();
        let repository = Arc::new(MockRepository::new()) as Arc<dyn Repository>;
        let generator = DigestGenerator::new(config, repository, None);
        
        let (start, end) = generator.calculate_period_range(&DigestPeriod::Weekly).unwrap();
        
        assert_eq!(start.weekday(), Weekday::Mon);
        assert_eq!(end.weekday(), Weekday::Sun);
        assert!(end > start);
        assert_eq!((end - start).num_days(), 6); // 7 days minus 1 second
    }

    #[tokio::test]
    async fn test_severity_threshold() {
        let mut config = DigestConfig::default();
        config.min_severity = Severity::High;
        let repository = Arc::new(MockRepository::new()) as Arc<dyn Repository>;
        let generator = DigestGenerator::new(config, repository, None);
        
        assert!(generator.severity_meets_threshold(Severity::Critical));
        assert!(generator.severity_meets_threshold(Severity::High));
        assert!(!generator.severity_meets_threshold(Severity::Medium));
        assert!(!generator.severity_meets_threshold(Severity::Low));
    }

    #[tokio::test]
    async fn test_generate_weekly_digest() {
        let config = DigestConfig::default();
        let repository = Arc::new(MockRepository::new()) as Arc<dyn Repository>;
        
        // Add test data
        let test_event = create_test_event(Severity::Critical, EventType::SecurityAlert);
        let test_target = create_test_target();
        
        repository.events().create(&test_event).await.unwrap();
        repository.targets().create(&test_target).await.unwrap();
        
        let generator = DigestGenerator::new(config, repository, None);
        let digest = generator.generate_weekly_digest().await.unwrap();
        
        assert_eq!(digest.period, DigestPeriod::Weekly);
        assert!(!digest.content.is_empty());
        assert!(!digest.sections.is_empty());
    }

    #[test]
    fn test_digest_config_default() {
        let config = DigestConfig::default();
        assert!(config.enabled);
        assert_eq!(config.default_period, DigestPeriod::Weekly);
        assert_eq!(config.template_format, DigestFormat::Markdown);
    }

    #[tokio::test]
    async fn test_format_markdown() {
        let config = DigestConfig::default();
        let repository = Arc::new(MockRepository::new()) as Arc<dyn Repository>;
        let generator = DigestGenerator::new(config, repository, None);
        
        let summary = DigestSummary {
            total_events: 5,
            events_by_severity: HashMap::new(),
            events_by_type: HashMap::new(),
            active_targets: 3,
            new_targets: 1,
            targets_scanned: 2,
            security_alerts: 1,
            unacknowledged_events: 0,
            performance_metrics: None,
        };
        
        let sections = vec![
            DigestSection {
                title: "Test Section".to_string(),
                content: "Test content".to_string(),
                priority: 1,
                item_count: 1,
            }
        ];
        
        let formatted = generator.format_markdown(&summary, &sections).unwrap();
        assert!(formatted.contains("# Reconnaissance Digest"));
        assert!(formatted.contains("## Test Section"));
        assert!(formatted.contains("Test content"));
    }
}
