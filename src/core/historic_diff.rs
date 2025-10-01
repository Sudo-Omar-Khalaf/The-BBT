//! Historic diff analysis for tracking changes over time
//! 
//! This module provides functionality to:
//! - Compare snapshots across different time periods
//! - Detect trends and patterns in changes
//! - Generate reports showing evolution of targets
//! - Re-process historic data with updated algorithms
//! - Analyze change velocity and impact

use std::collections::HashMap;
use serde::{Deserialize, Serialize};
use chrono::{DateTime, Utc, Duration};
use anyhow::{Result, anyhow};
use uuid::Uuid;
use crate::models::{Snapshot, Severity};

/// Configuration for historic diff analysis
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoricDiffConfig {
    /// Maximum time range for analysis (in days)
    pub max_time_range_days: i64,
    
    /// Minimum time between snapshots for comparison
    pub min_snapshot_interval_hours: i64,
    
    /// Whether to include minor changes in analysis
    pub include_minor_changes: bool,
    
    /// Whether to detect change patterns and trends
    pub enable_trend_analysis: bool,
    
    /// Number of snapshots to consider for trend analysis
    pub trend_analysis_window: usize,
}

impl Default for HistoricDiffConfig {
    fn default() -> Self {
        Self {
            max_time_range_days: 365, // 1 year
            min_snapshot_interval_hours: 1,
            include_minor_changes: false,
            enable_trend_analysis: true,
            trend_analysis_window: 10,
        }
    }
}

/// Represents a difference between two snapshots
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HistoricDifference {
    /// Type of change detected
    pub change_type: ChangeType,
    
    /// Field or attribute that changed
    pub field: String,
    
    /// Previous value (None if added)
    pub old_value: Option<String>,
    
    /// New value (None if removed)
    pub new_value: Option<String>,
    
    /// Timestamp when the change was detected
    pub detected_at: DateTime<Utc>,
    
    /// Confidence score for this difference (0.0 - 1.0)
    pub confidence: f64,
    
    /// Impact severity of this change
    pub impact: Severity,
}

/// Types of changes that can be detected
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum ChangeType {
    Added,
    Removed,
    Modified,
    Moved,
}

/// Result of historic diff analysis
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoricDiffResult {
    /// Target ID that was analyzed
    pub target_id: Uuid,
    
    /// Date range of the analysis
    pub date_range: DateRange,
    
    /// Number of snapshots compared
    pub snapshots_compared: usize,
    
    /// Individual differences found
    pub differences: Vec<HistoricDifference>,
    
    /// Trend analysis if enabled
    pub trends: Option<TrendAnalysis>,
    
    /// Summary statistics
    pub summary: DiffSummary,
    
    /// Timestamp when analysis was performed
    pub generated_at: DateTime<Utc>,
}

/// Date range for analysis
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DateRange {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
}

/// Trend analysis results
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrendAnalysis {
    /// Change velocity (changes per day)
    pub change_velocity: f64,
    
    /// Patterns detected in changes
    pub patterns: Vec<ChangePattern>,
    
    /// Prediction for future changes
    pub predictions: Vec<ChangePrediction>,
}

/// Detected change pattern
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangePattern {
    /// Type of pattern
    pub pattern_type: PatternType,
    
    /// Confidence in pattern detection
    pub confidence: f64,
    
    /// Description of the pattern
    pub description: String,
    
    /// Frequency of pattern occurrence
    pub frequency: String,
}

/// Types of change patterns
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PatternType {
    Periodic,
    Increasing,
    Decreasing,
    Cyclical,
    Random,
}

/// Prediction for future changes
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangePrediction {
    /// Predicted change type
    pub predicted_change: ChangeType,
    
    /// Field likely to change
    pub field: String,
    
    /// Confidence in prediction
    pub confidence: f64,
    
    /// Estimated time until change
    pub estimated_time: Duration,
}

/// Summary statistics for diff analysis
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffSummary {
    /// Total number of changes
    pub total_changes: usize,
    
    /// Changes by type
    pub changes_by_type: HashMap<ChangeType, usize>,
    
    /// Changes by severity
    pub changes_by_severity: HashMap<Severity, usize>,
    
    /// Most active time periods
    pub most_active_periods: Vec<ActivePeriod>,
    
    /// Average time between changes
    pub avg_time_between_changes: Option<Duration>,
}

/// Time period with high change activity
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivePeriod {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub change_count: usize,
}

/// Main historic diff analyzer
pub struct HistoricDiffAnalyzer {
    config: HistoricDiffConfig,
}

impl HistoricDiffAnalyzer {
    /// Create a new historic diff analyzer
    pub fn new(config: HistoricDiffConfig) -> Self {
        Self { config }
    }
    
    /// Analyze differences between snapshots in a date range
    pub async fn analyze_date_range(
        &self,
        target_id: Uuid,
        snapshots: &[Snapshot],
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<HistoricDiffResult> {
        // Validate time range
        let time_range = to.signed_duration_since(from);
        if time_range.num_days() > self.config.max_time_range_days {
            return Err(anyhow!(
                "Time range exceeds maximum allowed ({} days)",
                self.config.max_time_range_days
            ));
        }
        
        // Filter snapshots by date range and target
        let filtered_snapshots: Vec<&Snapshot> = snapshots
            .iter()
            .filter(|s| {
                s.target_id == target_id
                    && s.created_at >= from
                    && s.created_at <= to
            })
            .collect();
        
        if filtered_snapshots.len() < 2 {
            return Err(anyhow!(
                "Need at least 2 snapshots for diff analysis, found {}",
                filtered_snapshots.len()
            ));
        }
        
        // Sort snapshots by timestamp
        let mut sorted_snapshots = filtered_snapshots;
        sorted_snapshots.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        
        // Perform pairwise comparison
        let mut all_differences = Vec::new();
        for i in 1..sorted_snapshots.len() {
            let prev_snapshot = sorted_snapshots[i - 1];
            let curr_snapshot = sorted_snapshots[i];
            
            // Check minimum interval
            let interval = curr_snapshot.created_at.signed_duration_since(prev_snapshot.created_at);
            if interval.num_hours() < self.config.min_snapshot_interval_hours {
                continue;
            }
            
            let differences = self.compare_snapshots(prev_snapshot, curr_snapshot)?;
            all_differences.extend(differences);
        }
        
        // Filter differences based on configuration
        if !self.config.include_minor_changes {
            all_differences.retain(|diff| diff.impact != Severity::Low);
        }
        
        // Generate summary statistics
        let summary = self.generate_summary(&all_differences);
        
        // Perform trend analysis if enabled
        let trends = if self.config.enable_trend_analysis {
            Some(self.analyze_trends(&sorted_snapshots, &all_differences)?)
        } else {
            None
        };
        
        Ok(HistoricDiffResult {
            target_id,
            date_range: DateRange { from, to },
            snapshots_compared: sorted_snapshots.len(),
            differences: all_differences,
            trends,
            summary,
            generated_at: Utc::now(),
        })
    }
    
    /// Compare two specific snapshots
    pub async fn compare_snapshots_by_id(
        &self,
        snapshots: &[Snapshot],
        snapshot1_id: Uuid,
        snapshot2_id: Uuid,
    ) -> Result<HistoricDiffResult> {
        let snapshot1 = snapshots
            .iter()
            .find(|s| s.id == snapshot1_id)
            .ok_or_else(|| anyhow!("Snapshot {} not found", snapshot1_id))?;
        
        let snapshot2 = snapshots
            .iter()
            .find(|s| s.id == snapshot2_id)
            .ok_or_else(|| anyhow!("Snapshot {} not found", snapshot2_id))?;
        
        if snapshot1.target_id != snapshot2.target_id {
            return Err(anyhow!(
                "Snapshots are for different targets: {} vs {}",
                snapshot1.target_id,
                snapshot2.target_id
            ));
        }
        
        let differences = self.compare_snapshots(snapshot1, snapshot2)?;
        let summary = self.generate_summary(&differences);
        
        let (from, to) = if snapshot1.created_at < snapshot2.created_at {
            (snapshot1.created_at, snapshot2.created_at)
        } else {
            (snapshot2.created_at, snapshot1.created_at)
        };
        
        Ok(HistoricDiffResult {
            target_id: snapshot1.target_id,
            date_range: DateRange { from, to },
            snapshots_compared: 2,
            differences,
            trends: None, // Not applicable for single comparison
            summary,
            generated_at: Utc::now(),
        })
    }
    
    /// Compare two snapshots and detect differences
    fn compare_snapshots(
        &self,
        snapshot1: &Snapshot,
        snapshot2: &Snapshot,
    ) -> Result<Vec<HistoricDifference>> {
        let mut differences = Vec::new();
        
        // Compare snapshot data (simplified for now)
        // In a real implementation, this would parse and compare the actual snapshot content
        
        // For demonstration, we'll simulate some differences based on metadata changes
        if snapshot1.metadata != snapshot2.metadata {
            // Find specific metadata differences
            match (&snapshot1.metadata, &snapshot2.metadata) {
                (Some(meta1), Some(meta2)) => {
                    if let (Some(obj1), Some(obj2)) = (meta1.as_object(), meta2.as_object()) {
                        // Compare metadata objects
                        for (key, value2) in obj2 {
                            match obj1.get(key) {
                                Some(value1) if value1 != value2 => {
                                    differences.push(HistoricDifference {
                                        change_type: ChangeType::Modified,
                                        field: format!("metadata.{}", key),
                                        old_value: Some(value1.to_string()),
                                        new_value: Some(value2.to_string()),
                                        detected_at: snapshot2.created_at,
                                        confidence: 0.95,
                                        impact: self.determine_impact(key, &value1.to_string(), &value2.to_string()),
                                    });
                                }
                                None => {
                                    differences.push(HistoricDifference {
                                        change_type: ChangeType::Added,
                                        field: format!("metadata.{}", key),
                                        old_value: None,
                                        new_value: Some(value2.to_string()),
                                        detected_at: snapshot2.created_at,
                                        confidence: 0.98,
                                        impact: self.determine_impact_for_addition(key, &value2.to_string()),
                                    });
                                }
                                _ => {} // No change
                            }
                        }
                        
                        // Check for removed metadata
                        for key in obj1.keys() {
                            if !obj2.contains_key(key) {
                                differences.push(HistoricDifference {
                                    change_type: ChangeType::Removed,
                                    field: format!("metadata.{}", key),
                                    old_value: obj1.get(key).map(|v| v.to_string()),
                                    new_value: None,
                                    detected_at: snapshot2.created_at,
                                    confidence: 0.98,
                                    impact: self.determine_impact_for_removal(key),
                                });
                            }
                        }
                    }
                }
                (Some(_), None) => {
                    differences.push(HistoricDifference {
                        change_type: ChangeType::Removed,
                        field: "metadata".to_string(),
                        old_value: Some("present".to_string()),
                        new_value: None,
                        detected_at: snapshot2.created_at,
                        confidence: 1.0,
                        impact: Severity::Medium,
                    });
                }
                (None, Some(_)) => {
                    differences.push(HistoricDifference {
                        change_type: ChangeType::Added,
                        field: "metadata".to_string(),
                        old_value: None,
                        new_value: Some("added".to_string()),
                        detected_at: snapshot2.created_at,
                        confidence: 1.0,
                        impact: Severity::Medium,
                    });
                }
                _ => {} // Both None, no change
            }
        }
        
        Ok(differences)
    }
    
    /// Determine impact severity for a changed field
    fn determine_impact(&self, _field: &str, _old_value: &str, _new_value: &str) -> Severity {
        // Simplified impact assessment
        // In a real implementation, this would use sophisticated rules
        Severity::Medium
    }
    
    /// Determine impact severity for an added field
    fn determine_impact_for_addition(&self, field: &str, _value: &str) -> Severity {
        // Example rules for different field types
        if field.contains("cert") || field.contains("ssl") {
            Severity::High
        } else if field.contains("subdomain") || field.contains("port") {
            Severity::Medium
        } else {
            Severity::Low
        }
    }
    
    /// Determine impact severity for a removed field
    fn determine_impact_for_removal(&self, field: &str) -> Severity {
        // Removal often indicates service shutdown or configuration change
        if field.contains("service") || field.contains("port") {
            Severity::High
        } else {
            Severity::Medium
        }
    }
    
    /// Generate summary statistics
    fn generate_summary(&self, differences: &[HistoricDifference]) -> DiffSummary {
        let mut changes_by_type = HashMap::new();
        let mut changes_by_severity = HashMap::new();
        
        for diff in differences {
            *changes_by_type.entry(diff.change_type.clone()).or_insert(0) += 1;
            *changes_by_severity.entry(diff.impact.clone()).or_insert(0) += 1;
        }
        
        // TODO: Implement more sophisticated analysis for active periods and timing
        let most_active_periods = Vec::new();
        let avg_time_between_changes = None;
        
        DiffSummary {
            total_changes: differences.len(),
            changes_by_type,
            changes_by_severity,
            most_active_periods,
            avg_time_between_changes,
        }
    }
    
    /// Analyze trends in the changes
    fn analyze_trends(
        &self,
        _snapshots: &[&Snapshot],
        differences: &[HistoricDifference],
    ) -> Result<TrendAnalysis> {
        // Simplified trend analysis
        let change_velocity = if differences.is_empty() {
            0.0
        } else {
            // Calculate changes per day (simplified)
            differences.len() as f64 / 7.0 // Assume 7-day window
        };
        
        let patterns = vec![
            ChangePattern {
                pattern_type: PatternType::Random,
                confidence: 0.5,
                description: "Changes appear to be random".to_string(),
                frequency: "Variable".to_string(),
            }
        ];
        
        let predictions = Vec::new(); // TODO: Implement ML-based predictions
        
        Ok(TrendAnalysis {
            change_velocity,
            patterns,
            predictions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    
    #[tokio::test]
    async fn test_historic_diff_analyzer_basic() {
        let config = HistoricDiffConfig::default();
        let analyzer = HistoricDiffAnalyzer::new(config);
        
        let target_id = Uuid::new_v4();
        let snap1_id = Uuid::new_v4();
        let snap2_id = Uuid::new_v4();
        let execution_id = Uuid::new_v4();
        
        // Create test metadata
        let metadata1 = serde_json::json!({
            "service": "web",
            "port": "80"
        });
        
        let metadata2 = serde_json::json!({
            "service": "web",
            "port": "443", // Changed
            "ssl": "enabled" // Added
        });
        
        let snapshot1 = Snapshot {
            id: snap1_id,
            target_id,
            tool_name: "test_tool".to_string(),
            tool_version: Some("1.0".to_string()),
            execution_id,
            content_hash: "hash1".to_string(),
            raw_output_path: None,
            parsed_data: None,
            exit_code: Some(0),
            execution_time_ms: 1000,
            created_at: Utc::now() - Duration::hours(2),
            metadata: Some(metadata1),
        };
        
        let snapshot2 = Snapshot {
            id: snap2_id,
            target_id,
            tool_name: "test_tool".to_string(),
            tool_version: Some("1.0".to_string()),
            execution_id,
            content_hash: "hash2".to_string(),
            raw_output_path: None,
            parsed_data: None,
            exit_code: Some(0),
            execution_time_ms: 1200,
            created_at: Utc::now(),
            metadata: Some(metadata2),
        };
        
        let snapshots = vec![snapshot1, snapshot2];
        
        // Test snapshot comparison by ID
        let result = analyzer
            .compare_snapshots_by_id(&snapshots, snap1_id, snap2_id)
            .await
            .unwrap();
        
        assert_eq!(result.target_id, target_id);
        assert_eq!(result.snapshots_compared, 2);
        assert!(!result.differences.is_empty());
        
        // Should detect port change and SSL addition
        let port_change = result.differences.iter().find(|d| d.field == "metadata.port");
        assert!(port_change.is_some());
        assert_eq!(port_change.unwrap().change_type, ChangeType::Modified);
        
        let ssl_addition = result.differences.iter().find(|d| d.field == "metadata.ssl");
        assert!(ssl_addition.is_some());
        assert_eq!(ssl_addition.unwrap().change_type, ChangeType::Added);
    }
}
