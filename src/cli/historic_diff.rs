
use anyhow::{Result, anyhow};
use chrono::{DateTime, Utc, Duration, Timelike};
use serde_json::{json, Value};
use std::collections::HashMap;
use uuid::Uuid;

use crate::models::{Target, Snapshot, Event};
use crate::persistence::sqlite::{TargetRepository, SnapshotRepository, EventRepository};
use crate::core::historic_diff::HistoricDiffAnalyzer;

/// Trend direction indicator
#[derive(Debug, Clone, PartialEq)]
pub enum TrendDirection {
    Increasing,
    Decreasing,
    Stable,
    Volatile,
    Unknown,
}

impl TrendDirection {
    fn icon(&self) -> &str {
        match self {
            TrendDirection::Increasing => "📈",
            TrendDirection::Decreasing => "📉",
            TrendDirection::Stable => "➡️",
            TrendDirection::Volatile => "📊",
            TrendDirection::Unknown => "❓",
        }
    }

    fn description(&self) -> &str {
        match self {
            TrendDirection::Increasing => "Increasing",
            TrendDirection::Decreasing => "Decreasing",
            TrendDirection::Stable => "Stable",
            TrendDirection::Volatile => "Volatile",
            TrendDirection::Unknown => "Unknown",
        }
    }
}

/// Historic diff analysis result
#[derive(Debug)]
pub struct HistoricAnalysis {
    pub target_domain: String,
    pub analysis_period: Duration,
    pub snapshots_analyzed: usize,
    pub events_analyzed: usize,
    pub trend_summary: HashMap<String, TrendDirection>,
    pub significant_changes: Vec<ChangePoint>,
    pub patterns: Vec<Pattern>,
    pub recommendations: Vec<String>,
}

/// Significant change point in time
#[derive(Debug, Clone)]
pub struct ChangePoint {
    pub timestamp: DateTime<Utc>,
    pub change_type: String,
    pub description: String,
    pub impact_score: f64,
    pub confidence: f64,
}

/// Identified pattern in the data
#[derive(Debug, Clone)]
pub struct Pattern {
    pub pattern_type: String,
    pub description: String,
    pub frequency: String,
    pub confidence: f64,
    pub examples: Vec<String>,
}

/// Execute historic diff analysis command
pub async fn execute_historic_diff(
    target_identifier: &str,
    days: u32,
    trends_only: bool,
    target_repository: &dyn TargetRepository,
    snapshot_repository: &dyn SnapshotRepository,
    event_repository: &dyn EventRepository,
    historic_analyzer: &HistoricDiffAnalyzer,
) -> Result<()> {
    println!("📊 Historic Diff Analysis");
    println!("{}", "═".repeat(50));
    println!("Target: {}", target_identifier);
    println!("Analysis period: {} days", days);
    println!("Trends only: {}", trends_only);
    println!();

    // Resolve target
    let target = resolve_target(target_identifier, target_repository).await?;
    println!("🎯 Analyzing target: {} ({})", target.domain, target.id);
    println!();

    // Calculate analysis period
    let end_date = Utc::now();
    let start_date = end_date - Duration::days(days as i64);

    // Get snapshots for the period
    let all_snapshots = snapshot_repository.list_for_target(target.id).await
        .map_err(|e| anyhow!("Failed to fetch snapshots: {}", e))?;

    let snapshots: Vec<_> = all_snapshots.into_iter()
        .filter(|snapshot| snapshot.created_at >= start_date && snapshot.created_at <= end_date)
        .collect();

    if snapshots.is_empty() {
        println!("⚠️  No snapshots found for the specified period");
        println!("   Try increasing the analysis period or check if scans have been running");
        return Ok(());
    }

    // Get events for the period
    let all_events = event_repository.list_for_target(target.id).await
        .map_err(|e| anyhow!("Failed to fetch events: {}", e))?;

    let events: Vec<_> = all_events.into_iter()
        .filter(|event| event.created_at >= start_date && event.created_at <= end_date)
        .collect();

    println!("📈 Analysis Data:");
    println!("  Snapshots: {} (from {} to {})", 
        snapshots.len(),
        start_date.format("%Y-%m-%d"),
        end_date.format("%Y-%m-%d"));
    println!("  Events: {}", events.len());
    println!();

    // Perform historic analysis
    let analysis = perform_analysis(&target, &snapshots, &events, historic_analyzer).await?;

    // Display results
    if trends_only {
        display_trends_only(&analysis)?;
    } else {
        display_full_analysis(&analysis)?;
    }

    Ok(())
}

/// Resolve target by ID or domain
async fn resolve_target(
    identifier: &str,
    target_repository: &dyn TargetRepository,
) -> Result<Target> {
    // Try parsing as UUID first
    if let Ok(target_id) = Uuid::parse_str(identifier) {
        if let Ok(Some(target)) = target_repository.get_by_id(target_id).await {
            return Ok(target);
        }
    }

    // Try as domain
    target_repository.get_by_domain(identifier).await
        .map_err(|e| anyhow!("Failed to lookup target: {}", e))?
        .ok_or_else(|| anyhow!("Target '{}' not found", identifier))
}

/// Perform historic analysis using the analyzer
async fn perform_analysis(
    target: &Target,
    snapshots: &[Snapshot],
    events: &[Event],
    historic_analyzer: &HistoricDiffAnalyzer,
) -> Result<HistoricAnalysis> {
    // Analyze trends
    let trend_analysis = historic_analyzer.analyze_trends(target.id, snapshots).await
        .map_err(|e| anyhow!("Trend analysis failed: {}", e))?;

    // Detect change points
    let change_points = detect_change_points(snapshots, events)?;

    // Identify patterns
    let patterns = identify_patterns(snapshots, events)?;

    // Generate recommendations
    let recommendations = generate_recommendations(&trend_analysis, &change_points, &patterns)?;

    Ok(HistoricAnalysis {
        target_domain: target.domain.clone(),
        analysis_period: Duration::days(snapshots.len() as i64),
        snapshots_analyzed: snapshots.len(),
        events_analyzed: events.len(),
        trend_summary: trend_analysis,
        significant_changes: change_points,
        patterns,
        recommendations,
    })
}

/// Detect significant change points in the data
fn detect_change_points(snapshots: &[Snapshot], events: &[Event]) -> Result<Vec<ChangePoint>> {
    let mut change_points = Vec::new();

    // Analyze snapshot size changes
    for window in snapshots.windows(2) {
        let prev = &window[0];
        let curr = &window[1];

        let prev_size = estimate_data_size(&prev.data);
        let curr_size = estimate_data_size(&curr.data);

        let size_change = (curr_size as f64 - prev_size as f64) / prev_size as f64;

        // Significant size change (>20%)
        if size_change.abs() > 0.2 {
            change_points.push(ChangePoint {
                timestamp: curr.created_at,
                change_type: "data_size".to_string(),
                description: format!("Data size changed by {:.1}%", size_change * 100.0),
                impact_score: size_change.abs(),
                confidence: 0.8,
            });
        }
    }

    // Analyze event clusters
    let mut event_timestamps: Vec<_> = events.iter().map(|e| e.created_at).collect();
    event_timestamps.sort();

    // Find clusters of events (3+ events within 1 hour)
    for window in event_timestamps.windows(3) {
        let time_span = window[2] - window[0];
        if time_span < Duration::hours(1) {
            change_points.push(ChangePoint {
                timestamp: window[1], // Middle timestamp
                change_type: "event_cluster".to_string(),
                description: "Cluster of events detected".to_string(),
                impact_score: 0.6,
                confidence: 0.7,
            });
        }
    }

    // Sort by timestamp
    change_points.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));

    Ok(change_points)
}

/// Identify patterns in the data
fn identify_patterns(snapshots: &[Snapshot], events: &[Event]) -> Result<Vec<Pattern>> {
    let mut patterns = Vec::new();

    // Daily activity pattern
    if snapshots.len() >= 7 {
        let hour_counts = analyze_hourly_activity(snapshots);
        if let Some((peak_hour, _)) = hour_counts.iter().max_by_key(|(_, count)| *count) {
            patterns.push(Pattern {
                pattern_type: "daily_activity".to_string(),
                description: format!("Peak activity around hour {}", peak_hour),
                frequency: "Daily".to_string(),
                confidence: 0.7,
                examples: vec![format!("Most snapshots taken around {}:00", peak_hour)],
            });
        }
    }

    // Event frequency pattern
    if events.len() >= 5 {
        let event_intervals = analyze_event_intervals(events);
        if let Some(avg_interval) = calculate_average_interval(&event_intervals) {
            patterns.push(Pattern {
                pattern_type: "event_frequency".to_string(),
                description: format!("Events occur approximately every {:.1} hours", avg_interval.num_minutes() as f64 / 60.0),
                frequency: "Regular".to_string(),
                confidence: 0.6,
                examples: vec!["Regular event generation pattern detected".to_string()],
            });
        }
    }

    // Data growth pattern
    if snapshots.len() >= 5 {
        let growth_trend = analyze_data_growth(snapshots);
        if growth_trend.abs() > 0.1 {
            patterns.push(Pattern {
                pattern_type: "data_growth".to_string(),
                description: if growth_trend > 0.0 {
                    "Consistent data growth detected".to_string()
                } else {
                    "Consistent data reduction detected".to_string()
                },
                frequency: "Continuous".to_string(),
                confidence: 0.8,
                examples: vec![format!("Average growth rate: {:.1}% per snapshot", growth_trend * 100.0)],
            });
        }
    }

    Ok(patterns)
}

/// Analyze hourly activity distribution
fn analyze_hourly_activity(snapshots: &[Snapshot]) -> HashMap<u32, u32> {
    let mut hour_counts = HashMap::new();
    
    for snapshot in snapshots {
        let hour = snapshot.created_at.hour();
        *hour_counts.entry(hour).or_insert(0) += 1;
    }
    
    hour_counts
}

/// Analyze intervals between events
fn analyze_event_intervals(events: &[Event]) -> Vec<Duration> {
    let mut intervals = Vec::new();
    
    for window in events.windows(2) {
        let interval = window[1].created_at - window[0].created_at;
        intervals.push(interval);
    }
    
    intervals
}

/// Calculate average interval from a list of durations
fn calculate_average_interval(intervals: &[Duration]) -> Option<Duration> {
    if intervals.is_empty() {
        return None;
    }
    
    let total_seconds: i64 = intervals.iter().map(|d| d.num_seconds()).sum();
    let avg_seconds = total_seconds / intervals.len() as i64;
    
    Some(Duration::seconds(avg_seconds))
}

/// Analyze data growth trend
fn analyze_data_growth(snapshots: &[Snapshot]) -> f64 {
    if snapshots.len() < 2 {
        return 0.0;
    }
    
    let first_size = estimate_data_size(&snapshots[0].data) as f64;
    let last_size = estimate_data_size(&snapshots[snapshots.len() - 1].data) as f64;
    
    if first_size == 0.0 {
        return 0.0;
    }
    
    (last_size - first_size) / first_size / snapshots.len() as f64
}

/// Estimate data size from JSON value
fn estimate_data_size(data: &Value) -> usize {
    match data {
        Value::String(s) => s.len(),
        Value::Array(arr) => arr.len() * 50, // Estimate 50 bytes per item
        Value::Object(obj) => obj.len() * 100, // Estimate 100 bytes per field
        _ => 10, // Small fixed size for primitives
    }
}

/// Generate recommendations based on analysis
fn generate_recommendations(
    trends: &HashMap<String, TrendDirection>,
    change_points: &[ChangePoint],
    patterns: &[Pattern],
) -> Result<Vec<String>> {
    let mut recommendations = Vec::new();

    // Trend-based recommendations
    for (metric, direction) in trends {
        match direction {
            TrendDirection::Increasing => {
                if metric.contains("size") || metric.contains("data") {
                    recommendations.push(format!("Consider monitoring {} growth - may indicate data expansion or potential issues", metric));
                }
            }
            TrendDirection::Volatile => {
                recommendations.push(format!("High volatility in {} - investigate potential causes", metric));
            }
            _ => {}
        }
    }

    // Change point recommendations
    if change_points.len() > 5 {
        recommendations.push("High number of significant changes detected - review system stability".to_string());
    }

    for change_point in change_points.iter().take(3) {
        if change_point.impact_score > 0.5 {
            recommendations.push(format!("Investigate {} change on {}", 
                change_point.change_type, 
                change_point.timestamp.format("%Y-%m-%d %H:%M")));
        }
    }

    // Pattern-based recommendations
    for pattern in patterns {
        match pattern.pattern_type.as_str() {
            "event_frequency" => {
                recommendations.push("Regular event pattern detected - consider adjusting scan intervals".to_string());
            }
            "data_growth" => {
                recommendations.push("Monitor data growth pattern for capacity planning".to_string());
            }
            _ => {}
        }
    }

    // General recommendations
    if recommendations.is_empty() {
        recommendations.push("No significant issues detected - system appears stable".to_string());
        recommendations.push("Continue regular monitoring and consider extending analysis period".to_string());
    }

    Ok(recommendations)
}

/// Display trends-only output
fn display_trends_only(analysis: &HistoricAnalysis) -> Result<()> {
    println!("📊 **TREND ANALYSIS**");
    println!("{}", "─".repeat(40));
    
    for (metric, direction) in &analysis.trend_summary {
        println!("{} {}: {}", 
            direction.icon(), 
            metric, 
            direction.description());
    }
    
    if analysis.trend_summary.is_empty() {
        println!("No significant trends detected");
    }
    
    println!();
    println!("📋 **QUICK SUMMARY**");
    println!("  Snapshots analyzed: {}", analysis.snapshots_analyzed);
    println!("  Analysis period: {} days", analysis.analysis_period.num_days());
    
    Ok(())
}

/// Display full analysis output
fn display_full_analysis(analysis: &HistoricAnalysis) -> Result<()> {
    println!("📊 **HISTORIC DIFF ANALYSIS REPORT**");
    println!("{}", "═".repeat(60));
    println!("Target: {}", analysis.target_domain);
    println!("Analysis Period: {} days", analysis.analysis_period.num_days());
    println!("Data Points: {} snapshots, {} events", analysis.snapshots_analyzed, analysis.events_analyzed);
    println!();

    // Trends
    println!("📈 **TREND ANALYSIS**");
    if analysis.trend_summary.is_empty() {
        println!("   No significant trends detected");
    } else {
        for (metric, direction) in &analysis.trend_summary {
            println!("   {} {}: {}", 
                direction.icon(), 
                metric, 
                direction.description());
        }
    }
    println!();

    // Significant changes
    println!("🔍 **SIGNIFICANT CHANGES**");
    if analysis.significant_changes.is_empty() {
        println!("   No significant change points detected");
    } else {
        for (i, change) in analysis.significant_changes.iter().take(10).enumerate() {
            println!("   {}. {} ({})", 
                i + 1,
                change.description,
                change.timestamp.format("%Y-%m-%d %H:%M"));
            println!("      Impact: {:.1}, Confidence: {:.1}%", 
                change.impact_score,
                change.confidence * 100.0);
        }
        
        if analysis.significant_changes.len() > 10 {
            println!("   ... and {} more changes", analysis.significant_changes.len() - 10);
        }
    }
    println!();

    // Patterns
    println!("🔄 **IDENTIFIED PATTERNS**");
    if analysis.patterns.is_empty() {
        println!("   No clear patterns identified");
    } else {
        for (i, pattern) in analysis.patterns.iter().enumerate() {
            println!("   {}. {} ({})", 
                i + 1,
                pattern.description,
                pattern.frequency);
            println!("      Type: {}, Confidence: {:.1}%", 
                pattern.pattern_type,
                pattern.confidence * 100.0);
            
            if !pattern.examples.is_empty() {
                println!("      Example: {}", pattern.examples[0]);
            }
        }
    }
    println!();

    // Recommendations
    println!("💡 **RECOMMENDATIONS**");
    if analysis.recommendations.is_empty() {
        println!("   No specific recommendations at this time");
    } else {
        for (i, recommendation) in analysis.recommendations.iter().enumerate() {
            println!("   {}. {}", i + 1, recommendation);
        }
    }
    println!();

    println!("{}", "─".repeat(60));
    println!("Use 'export-report' for detailed data export");
    println!("Use 'show-event <id>' to investigate specific events");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{EventType, Severity, TargetStatus, Priority, ConsentScope};
    use serde_json;
    use std::collections::{HashMap, HashSet};

    fn create_test_snapshot(created_at: DateTime<Utc>, data_size: usize) -> Snapshot {
        Snapshot {
            id: Uuid::new_v4(),
            target_id: Uuid::new_v4(),
            data: json!({"test_data": "x".repeat(data_size)}),
            created_at,
            metadata: json!({}),
        }
    }

    fn create_test_event(created_at: DateTime<Utc>) -> Event {
        Event {
            id: Uuid::new_v4(),
            target_id: Uuid::new_v4(),
            target_domain: Some("example.com".to_string()),
            event_type: EventType::NewService,
            severity: Severity::Medium,
            confidence: Some(0.85),
            description: "Test event".to_string(),
            details: json!({}),
            source: "test".to_string(),
            acknowledged: false,
            ack_message: None,
            ack_timestamp: None,
            created_at,
            metadata: json!({}),
        }
    }

    #[test]
    fn test_trend_direction_display() {
        assert_eq!(TrendDirection::Increasing.icon(), "📈");
        assert_eq!(TrendDirection::Decreasing.icon(), "📉");
        assert_eq!(TrendDirection::Stable.icon(), "➡️");
        assert_eq!(TrendDirection::Volatile.icon(), "📊");
        assert_eq!(TrendDirection::Unknown.icon(), "❓");
    }

    #[test]
    fn test_estimate_data_size() {
        assert_eq!(estimate_data_size(&json!("test")), 4);
        assert_eq!(estimate_data_size(&json!(["a", "b", "c"])), 150);
        assert_eq!(estimate_data_size(&json!({"key": "value"})), 100);
        assert_eq!(estimate_data_size(&json!(42)), 10);
    }

    #[test]
    fn test_detect_change_points() {
        let now = Utc::now();
        let snapshots = vec![
            create_test_snapshot(now - Duration::hours(2), 100),
            create_test_snapshot(now - Duration::hours(1), 200), // 100% increase
            create_test_snapshot(now, 50), // 75% decrease
        ];
        
        let events = vec![];
        
        let change_points = detect_change_points(&snapshots, &events).unwrap();
        assert!(change_points.len() >= 2); // Should detect both size changes
    }

    #[test]
    fn test_analyze_hourly_activity() {
        let now = chrono::NaiveDateTime::from_timestamp_opt(1640995200, 0) // 2022-01-01 00:00:00
            .unwrap()
            .and_utc();
        
        let snapshots = vec![
            create_test_snapshot(now, 100),
            create_test_snapshot(now + Duration::hours(1), 100),
            create_test_snapshot(now + Duration::hours(1), 100), // Same hour
            create_test_snapshot(now + Duration::hours(5), 100),
        ];
        
        let hour_counts = analyze_hourly_activity(&snapshots);
        assert_eq!(hour_counts.get(&0), Some(&1)); // Hour 0: 1 snapshot
        assert_eq!(hour_counts.get(&1), Some(&2)); // Hour 1: 2 snapshots  
        assert_eq!(hour_counts.get(&5), Some(&1)); // Hour 5: 1 snapshot
    }

    #[test]
    fn test_analyze_event_intervals() {
        let now = Utc::now();
        let events = vec![
            create_test_event(now - Duration::hours(2)),
            create_test_event(now - Duration::hours(1)),
            create_test_event(now),
        ];
        
        let intervals = analyze_event_intervals(&events);
        assert_eq!(intervals.len(), 2);
        assert_eq!(intervals[0], Duration::hours(1));
        assert_eq!(intervals[1], Duration::hours(1));
    }

    #[test]
    fn test_calculate_average_interval() {
        let intervals = vec![
            Duration::hours(1),
            Duration::hours(2),
            Duration::hours(3),
        ];
        
        let avg = calculate_average_interval(&intervals).unwrap();
        assert_eq!(avg, Duration::hours(2));
    }

    #[test]
    fn test_analyze_data_growth() {
        let now = Utc::now();
        let snapshots = vec![
            create_test_snapshot(now - Duration::hours(2), 100),
            create_test_snapshot(now - Duration::hours(1), 150),
            create_test_snapshot(now, 200),
        ];
        
        let growth = analyze_data_growth(&snapshots);
        assert!(growth > 0.0); // Should detect positive growth
    }

    #[test]
    fn test_generate_recommendations() {
        let mut trends = HashMap::new();
        trends.insert("data_size".to_string(), TrendDirection::Increasing);
        trends.insert("events".to_string(), TrendDirection::Volatile);
        
        let change_points = vec![
            ChangePoint {
                timestamp: Utc::now(),
                change_type: "data_size".to_string(),
                description: "Large change".to_string(),
                impact_score: 0.8,
                confidence: 0.9,
            }
        ];
        
        let patterns = vec![
            Pattern {
                pattern_type: "event_frequency".to_string(),
                description: "Regular pattern".to_string(),
                frequency: "Daily".to_string(),
                confidence: 0.8,
                examples: vec![],
            }
        ];
        
        let recommendations = generate_recommendations(&trends, &change_points, &patterns).unwrap();
        assert!(!recommendations.is_empty());
        assert!(recommendations.iter().any(|r| r.contains("data_size growth")));
        assert!(recommendations.iter().any(|r| r.contains("volatility")));
    }
}
