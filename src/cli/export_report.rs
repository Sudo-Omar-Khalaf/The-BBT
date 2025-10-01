
use anyhow::{Result, anyhow};
use chrono::{DateTime, Utc, Duration};
use serde_json;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use uuid::Uuid;

use crate::models::{Event, Target};
use crate::persistence::sqlite::{EventRepository, TargetRepository, SnapshotRepository};

/// Export format for reports
#[derive(Debug, Clone)]
pub enum ExportFormat {
    Json,
    Csv,
    Html,
    Markdown,
}

impl From<&str> for ExportFormat {
    fn from(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "json" => ExportFormat::Json,
            "csv" => ExportFormat::Csv,
            "html" => ExportFormat::Html,
            "markdown" | "md" => ExportFormat::Markdown,
            _ => ExportFormat::Json,
        }
    }
}

/// Execute export report command
pub async fn execute_export_report(
    target_filter: Option<String>,
    format: ExportFormat,
    output_path: Option<String>,
    days: u32,
    event_repository: &dyn EventRepository,
    target_repository: &dyn TargetRepository,
    snapshot_repository: &dyn SnapshotRepository,
) -> Result<()> {
    println!("📊 Generating report...");
    println!("  Target filter: {:?}", target_filter);
    println!("  Format: {:?}", format);
    println!("  Days: {}", days);
    println!();

    // Calculate date range
    let end_date = Utc::now();
    let start_date = end_date - Duration::days(days as i64);

    // Get targets
    let targets = if let Some(filter) = &target_filter {
        let all_targets = target_repository.list_all().await
            .map_err(|e| anyhow!("Failed to fetch targets: {}", e))?;
        all_targets.into_iter()
            .filter(|t| t.domain.contains(filter))
            .collect()
    } else {
        target_repository.list_all().await
            .map_err(|e| anyhow!("Failed to fetch targets: {}", e))?
    };

    if targets.is_empty() {
        println!("⚠️  No targets found matching filter");
        return Ok(());
    }

    // Get events for the time period
    let mut all_events = Vec::new();
    for target in &targets {
        let target_events = event_repository.list_for_target(target.id).await
            .map_err(|e| anyhow!("Failed to fetch events for target {}: {}", target.domain, e))?;
        
        // Filter by date range
        let filtered_events: Vec<_> = target_events.into_iter()
            .filter(|event| event.created_at >= start_date && event.created_at <= end_date)
            .collect();
        
        all_events.extend(filtered_events);
    }

    // Sort events by date (newest first)
    all_events.sort_by(|a, b| b.created_at.cmp(&a.created_at));

    // Get snapshot counts
    let mut snapshot_counts = std::collections::HashMap::new();
    for target in &targets {
        match snapshot_repository.list_for_target(target.id).await {
            Ok(snapshots) => {
                let count = snapshots.iter()
                    .filter(|snapshot| snapshot.created_at >= start_date && snapshot.created_at <= end_date)
                    .count();
                snapshot_counts.insert(target.id, count);
            }
            Err(_) => {
                snapshot_counts.insert(target.id, 0);
            }
        }
    }

    println!("📋 Report Summary:");
    println!("  Targets: {}", targets.len());
    println!("  Events: {}", all_events.len());
    println!("  Date range: {} to {}", 
        start_date.format("%Y-%m-%d"), 
        end_date.format("%Y-%m-%d"));
    println!();

    // Generate report based on format
    let report_content = match format {
        ExportFormat::Json => generate_json_report(&targets, &all_events, &snapshot_counts, start_date, end_date)?,
        ExportFormat::Csv => generate_csv_report(&targets, &all_events, &snapshot_counts)?,
        ExportFormat::Html => generate_html_report(&targets, &all_events, &snapshot_counts, start_date, end_date)?,
        ExportFormat::Markdown => generate_markdown_report(&targets, &all_events, &snapshot_counts, start_date, end_date)?,
    };

    // Output to file or stdout
    if let Some(output_path) = output_path {
        let mut file = File::create(&output_path)
            .map_err(|e| anyhow!("Failed to create output file {}: {}", output_path, e))?;
        
        file.write_all(report_content.as_bytes())
            .map_err(|e| anyhow!("Failed to write to output file: {}", e))?;
        
        println!("✓ Report exported to: {}", output_path);
        
        // Show file size
        if let Ok(metadata) = std::fs::metadata(&output_path) {
            println!("  File size: {} bytes", metadata.len());
        }
    } else {
        println!("📄 Report Content:");
        println!("{}", "═".repeat(60));
        println!("{}", report_content);
    }

    Ok(())
}

/// Generate JSON format report
fn generate_json_report(
    targets: &[Target],
    events: &[Event],
    snapshot_counts: &std::collections::HashMap<Uuid, usize>,
    start_date: DateTime<Utc>,
    end_date: DateTime<Utc>,
) -> Result<String> {
    let report = serde_json::json!({
        "report_metadata": {
            "generated_at": Utc::now().to_rfc3339(),
            "start_date": start_date.to_rfc3339(),
            "end_date": end_date.to_rfc3339(),
            "targets_count": targets.len(),
            "events_count": events.len(),
        },
        "targets": targets,
        "events": events,
        "snapshot_counts": snapshot_counts,
        "summary": {
            "total_targets": targets.len(),
            "total_events": events.len(),
            "events_by_severity": events.iter().fold(std::collections::HashMap::new(), |mut acc, event| {
                *acc.entry(format!("{:?}", event.severity)).or_insert(0) += 1;
                acc
            }),
            "events_by_type": events.iter().fold(std::collections::HashMap::new(), |mut acc, event| {
                *acc.entry(format!("{:?}", event.event_type)).or_insert(0) += 1;
                acc
            }),
        }
    });

    serde_json::to_string_pretty(&report)
        .map_err(|e| anyhow!("Failed to serialize report to JSON: {}", e))
}

/// Generate CSV format report
fn generate_csv_report(
    targets: &[Target],
    events: &[Event],
    _snapshot_counts: &std::collections::HashMap<Uuid, usize>,
) -> Result<String> {
    let mut csv_content = String::new();
    
    // Header
    csv_content.push_str("timestamp,target_domain,event_type,severity,description,acknowledged\n");
    
    // Events
    for event in events {
        let target_domain = event.target_domain.as_deref().unwrap_or("unknown");
        csv_content.push_str(&format!(
            "{},{},{:?},{:?},{},{}\n",
            event.created_at.format("%Y-%m-%d %H:%M:%S"),
            target_domain,
            event.event_type,
            event.severity,
            event.description.replace(',', ";").replace('\n', " "),
            event.acknowledged
        ));
    }
    
    Ok(csv_content)
}

/// Generate HTML format report
fn generate_html_report(
    targets: &[Target],
    events: &[Event],
    snapshot_counts: &std::collections::HashMap<Uuid, usize>,
    start_date: DateTime<Utc>,
    end_date: DateTime<Utc>,
) -> Result<String> {
    let mut html = String::new();
    
    html.push_str("<!DOCTYPE html>\n<html>\n<head>\n");
    html.push_str("<title>Reconnaissance Report</title>\n");
    html.push_str("<style>\n");
    html.push_str("body { font-family: Arial, sans-serif; margin: 20px; }\n");
    html.push_str("table { border-collapse: collapse; width: 100%; }\n");
    html.push_str("th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }\n");
    html.push_str("th { background-color: #f2f2f2; }\n");
    html.push_str(".critical { color: #d32f2f; font-weight: bold; }\n");
    html.push_str(".high { color: #f57c00; font-weight: bold; }\n");
    html.push_str(".medium { color: #fbc02d; }\n");
    html.push_str(".low { color: #388e3c; }\n");
    html.push_str("</style>\n");
    html.push_str("</head>\n<body>\n");
    
    // Header
    html.push_str("<h1>Reconnaissance Report</h1>\n");
    html.push_str(&format!("<p><strong>Period:</strong> {} to {}</p>\n", 
        start_date.format("%Y-%m-%d"), end_date.format("%Y-%m-%d")));
    html.push_str(&format!("<p><strong>Generated:</strong> {}</p>\n", 
        Utc::now().format("%Y-%m-%d %H:%M:%S UTC")));
    
    // Summary
    html.push_str("<h2>Summary</h2>\n");
    html.push_str("<ul>\n");
    html.push_str(&format!("<li>Total Targets: {}</li>\n", targets.len()));
    html.push_str(&format!("<li>Total Events: {}</li>\n", events.len()));
    html.push_str("</ul>\n");
    
    // Events table
    html.push_str("<h2>Events</h2>\n");
    html.push_str("<table>\n");
    html.push_str("<tr><th>Timestamp</th><th>Target</th><th>Type</th><th>Severity</th><th>Description</th><th>Status</th></tr>\n");
    
    for event in events.iter().take(100) { // Limit to first 100 events
        let target_domain = event.target_domain.as_deref().unwrap_or("unknown");
        let severity_class = match event.severity {
            crate::models::Severity::Critical => "critical",
            crate::models::Severity::High => "high",
            crate::models::Severity::Medium => "medium",
            crate::models::Severity::Low => "low",
        };
        
        html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{:?}</td><td class=\"{}\">{:?}</td><td>{}</td><td>{}</td></tr>\n",
            event.created_at.format("%Y-%m-%d %H:%M"),
            target_domain,
            event.event_type,
            severity_class,
            event.severity,
            event.description,
            if event.acknowledged { "Acknowledged" } else { "Pending" }
        ));
    }
    
    html.push_str("</table>\n");
    
    if events.len() > 100 {
        html.push_str(&format!("<p><em>Showing first 100 of {} events</em></p>\n", events.len()));
    }
    
    html.push_str("</body>\n</html>\n");
    
    Ok(html)
}

/// Generate Markdown format report
fn generate_markdown_report(
    targets: &[Target],
    events: &[Event],
    _snapshot_counts: &std::collections::HashMap<Uuid, usize>,
    start_date: DateTime<Utc>,
    end_date: DateTime<Utc>,
) -> Result<String> {
    let mut md = String::new();
    
    md.push_str("# Reconnaissance Report\n\n");
    md.push_str(&format!("**Period:** {} to {}\n\n", 
        start_date.format("%Y-%m-%d"), end_date.format("%Y-%m-%d")));
    md.push_str(&format!("**Generated:** {}\n\n", 
        Utc::now().format("%Y-%m-%d %H:%M:%S UTC")));
    
    // Summary
    md.push_str("## Summary\n\n");
    md.push_str(&format!("- Total Targets: {}\n", targets.len()));
    md.push_str(&format!("- Total Events: {}\n\n", events.len()));
    
    // Events by severity
    let mut severity_counts = std::collections::HashMap::new();
    for event in events {
        *severity_counts.entry(format!("{:?}", event.severity)).or_insert(0) += 1;
    }
    
    md.push_str("### Events by Severity\n\n");
    for (severity, count) in severity_counts {
        md.push_str(&format!("- {}: {}\n", severity, count));
    }
    md.push_str("\n");
    
    // Recent events
    md.push_str("## Recent Events\n\n");
    md.push_str("| Timestamp | Target | Type | Severity | Description |\n");
    md.push_str("|-----------|--------|------|----------|-------------|\n");
    
    for event in events.iter().take(50) { // Limit to first 50 events
        let target_domain = event.target_domain.as_deref().unwrap_or("unknown");
        md.push_str(&format!(
            "| {} | {} | {:?} | {:?} | {} |\n",
            event.created_at.format("%Y-%m-%d %H:%M"),
            target_domain,
            event.event_type,
            event.severity,
            event.description.replace('|', "\\|").replace('\n', " ")
        ));
    }
    
    if events.len() > 50 {
        md.push_str(&format!("\n*Showing first 50 of {} events*\n", events.len()));
    }
    
    Ok(md)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{EventType, Severity, TargetStatus, Priority, ConsentScope};
    use crate::persistence::sqlite::{EventRepository, TargetRepository, SnapshotRepository, RepositoryResult};
    use async_trait::async_trait;
    use serde_json;
    use std::collections::{HashMap, HashSet};
    use std::sync::Arc;
    use tokio::sync::Mutex;

    #[test]
    fn test_export_format_from_str() {
        assert!(matches!(ExportFormat::from("json"), ExportFormat::Json));
        assert!(matches!(ExportFormat::from("JSON"), ExportFormat::Json));
        assert!(matches!(ExportFormat::from("csv"), ExportFormat::Csv));
        assert!(matches!(ExportFormat::from("html"), ExportFormat::Html));
        assert!(matches!(ExportFormat::from("markdown"), ExportFormat::Markdown));
        assert!(matches!(ExportFormat::from("md"), ExportFormat::Markdown));
        assert!(matches!(ExportFormat::from("invalid"), ExportFormat::Json));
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

    fn create_test_event() -> Event {
        let now = Utc::now();
        Event {
            id: Uuid::new_v4(),
            target_id: Uuid::new_v4(),
            target_domain: Some("example.com".to_string()),
            event_type: EventType::NewService,
            severity: Severity::High,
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

    #[test]
    fn test_generate_json_report() {
        let targets = vec![create_test_target()];
        let events = vec![create_test_event()];
        let snapshot_counts = HashMap::new();
        let start_date = Utc::now() - Duration::days(7);
        let end_date = Utc::now();

        let result = generate_json_report(&targets, &events, &snapshot_counts, start_date, end_date);
        assert!(result.is_ok());
        
        let json_str = result.unwrap();
        assert!(json_str.contains("report_metadata"));
        assert!(json_str.contains("targets"));
        assert!(json_str.contains("events"));
    }

    #[test]
    fn test_generate_csv_report() {
        let targets = vec![create_test_target()];
        let events = vec![create_test_event()];
        let snapshot_counts = HashMap::new();

        let result = generate_csv_report(&targets, &events, &snapshot_counts);
        assert!(result.is_ok());
        
        let csv_str = result.unwrap();
        assert!(csv_str.contains("timestamp,target_domain,event_type"));
        assert!(csv_str.contains("example.com"));
    }

    #[test]
    fn test_generate_markdown_report() {
        let targets = vec![create_test_target()];
        let events = vec![create_test_event()];
        let snapshot_counts = HashMap::new();
        let start_date = Utc::now() - Duration::days(7);
        let end_date = Utc::now();

        let result = generate_markdown_report(&targets, &events, &snapshot_counts, start_date, end_date);
        assert!(result.is_ok());
        
        let md_str = result.unwrap();
        assert!(md_str.contains("# Reconnaissance Report"));
        assert!(md_str.contains("## Summary"));
        assert!(md_str.contains("| Timestamp | Target |"));
    }

    #[test]
    fn test_generate_html_report() {
        let targets = vec![create_test_target()];
        let events = vec![create_test_event()];
        let snapshot_counts = HashMap::new();
        let start_date = Utc::now() - Duration::days(7);
        let end_date = Utc::now();

        let result = generate_html_report(&targets, &events, &snapshot_counts, start_date, end_date);
        assert!(result.is_ok());
        
        let html_str = result.unwrap();
        assert!(html_str.contains("<!DOCTYPE html>"));
        assert!(html_str.contains("<title>Reconnaissance Report</title>"));
        assert!(html_str.contains("<table>"));
    }
}
