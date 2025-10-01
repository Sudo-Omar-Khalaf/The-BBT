use crate::models::{Snapshot, Event, TargetId, EventType, Priority, Severity};
use anyhow::{Result, anyhow};
use serde_json::{Value, Map};
use std::collections::{HashMap, HashSet};
use chrono::Utc;
use uuid::Uuid;

/// Represents a detected difference between snapshots
#[derive(Debug, Clone, PartialEq)]
pub struct SnapshotDiff {
    pub target_id: TargetId,
    pub change_type: ChangeType,
    pub field_path: String,
    pub old_value: Option<Value>,
    pub new_value: Option<Value>,
    pub severity: DiffSeverity,
    pub confidence: f64,
}

/// Types of changes detected in snapshots
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ChangeType {
    Added,
    Removed,
    Modified,
    Critical,    // High-impact changes (new services, exposed endpoints)
    Suspicious,  // Potentially malicious changes
}

/// Severity classification for diffs
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DiffSeverity {
    Low,
    Medium,
    High,
    Critical,
}

/// Configuration for diff analysis
#[derive(Debug, Clone)]
pub struct DiffConfig {
    pub ignore_fields: HashSet<String>,
    pub critical_paths: HashMap<String, DiffSeverity>,
    pub suspicious_keywords: Vec<String>,
    pub max_field_depth: usize,
    pub min_confidence_threshold: f64,
}

impl Default for DiffConfig {
    fn default() -> Self {
        let mut critical_paths = HashMap::new();
        critical_paths.insert("ports.open".to_string(), DiffSeverity::High);
        critical_paths.insert("subdomains".to_string(), DiffSeverity::Medium);
        critical_paths.insert("technologies".to_string(), DiffSeverity::Medium);
        critical_paths.insert("certificates".to_string(), DiffSeverity::High);
        critical_paths.insert("dns_records".to_string(), DiffSeverity::Medium);
        critical_paths.insert("endpoints".to_string(), DiffSeverity::High);
        critical_paths.insert("headers.security".to_string(), DiffSeverity::High);
        
        Self {
            ignore_fields: HashSet::from([
                "timestamp".to_string(),
                "scan_duration".to_string(),
                "metadata.scan_time".to_string(),
            ]),
            critical_paths,
            suspicious_keywords: vec![
                "admin".to_string(),
                "debug".to_string(),
                "test".to_string(),
                "staging".to_string(),
                "dev".to_string(),
                "backup".to_string(),
                "api".to_string(),
                "dashboard".to_string(),
                "phpmyadmin".to_string(),
                "wp-admin".to_string(),
            ],
            max_field_depth: 10,
            min_confidence_threshold: 0.3,
        }
    }
}

/// Engine for computing differences between snapshots
pub struct DiffEngine {
    config: DiffConfig,
}

impl DiffEngine {
    pub fn new(config: DiffConfig) -> Self {
        Self { config }
    }

    pub fn with_default_config() -> Self {
        Self::new(DiffConfig::default())
    }

    /// Compare two snapshots and return detected differences
    pub fn compare_snapshots(&self, baseline: &Snapshot, current: &Snapshot) -> Result<Vec<SnapshotDiff>> {
        if baseline.target_id != current.target_id {
            return Err(anyhow!("Cannot compare snapshots from different targets"));
        }

        let baseline_data = baseline.data.as_object()
            .ok_or_else(|| anyhow!("Baseline snapshot data is not a JSON object"))?;
        let current_data = current.data.as_object()
            .ok_or_else(|| anyhow!("Current snapshot data is not a JSON object"))?;

        let mut diffs = Vec::new();
        
        // Compare fields in both directions
        self.compare_objects("", baseline_data, current_data, &mut diffs, baseline.target_id)?;
        self.compare_objects("", current_data, baseline_data, &mut diffs, baseline.target_id)?;

        // Filter out low-confidence diffs
        diffs.retain(|diff| diff.confidence >= self.config.min_confidence_threshold);

        // Sort by severity and confidence
        diffs.sort_by(|a, b| {
            b.severity.priority().cmp(&a.severity.priority())
                .then_with(|| b.confidence.partial_cmp(&a.confidence).unwrap_or(std::cmp::Ordering::Equal))
        });

        Ok(diffs)
    }

    /// Convert diffs to events for the event system
    pub fn diffs_to_events(&self, diffs: &[SnapshotDiff], snapshot_id: Uuid) -> Vec<Event> {
        diffs.iter().map(|diff| {
            let event_type = match diff.change_type {
                ChangeType::Added => EventType::NewService,
                ChangeType::Removed => EventType::ContentChange,
                ChangeType::Modified => EventType::ContentChange,
                ChangeType::Critical => EventType::VulnFound,
                ChangeType::Suspicious => EventType::VulnFound,
            };

            let (priority, severity) = match diff.severity {
                DiffSeverity::Critical => (Priority::Critical, Severity::Critical),
                DiffSeverity::High => (Priority::High, Severity::High),
                DiffSeverity::Medium => (Priority::Medium, Severity::Medium),
                DiffSeverity::Low => (Priority::Low, Severity::Low),
            };

            let title = format!("{}: {}", 
                diff.change_type.display_name(), 
                diff.field_path);

            let description = self.generate_diff_description(diff);

            let mut metadata = Map::new();
            metadata.insert("field_path".to_string(), Value::String(diff.field_path.clone()));
            metadata.insert("change_type".to_string(), Value::String(format!("{:?}", diff.change_type)));
            metadata.insert("confidence".to_string(), serde_json::to_value(diff.confidence).unwrap_or(Value::Null));
            metadata.insert("snapshot_id".to_string(), Value::String(snapshot_id.to_string()));
            
            if let Some(old_val) = &diff.old_value {
                metadata.insert("old_value".to_string(), old_val.clone());
            }
            if let Some(new_val) = &diff.new_value {
                metadata.insert("new_value".to_string(), new_val.clone());
            }

            Event {
                id: Uuid::new_v4(),
                target_id: diff.target_id,
                target_domain: None,
                event_type,
                severity,
                score: (diff.confidence * 100.0) as u32,
                title,
                description,
                old_snapshot_id: None,
                new_snapshot_id: snapshot_id,
                diff_data: Some(Value::Object(metadata)),
                acknowledged: false,
                acknowledged_at: None,
                acknowledged_by: None,
                suppressed_until: None,
                created_at: Utc::now(),
            }
        }).collect()
    }

    fn compare_objects(
        &self,
        path: &str,
        obj1: &Map<String, Value>,
        obj2: &Map<String, Value>,
        diffs: &mut Vec<SnapshotDiff>,
        target_id: TargetId,
    ) -> Result<()> {
        for (key, value1) in obj1 {
            let field_path = if path.is_empty() {
                key.clone()
            } else {
                format!("{}.{}", path, key)
            };

            // Skip ignored fields
            if self.config.ignore_fields.contains(&field_path) {
                continue;
            }

            // Prevent infinite recursion
            if field_path.split('.').count() > self.config.max_field_depth {
                continue;
            }

            match obj2.get(key) {
                Some(value2) => {
                    // Field exists in both, compare values
                    if value1 != value2 {
                        match (value1, value2) {
                            (Value::Object(obj1), Value::Object(obj2)) => {
                                // Recursively compare nested objects
                                self.compare_objects(&field_path, obj1, obj2, diffs, target_id)?;
                            }
                            (Value::Array(arr1), Value::Array(arr2)) => {
                                // Compare arrays (simplified - could be more sophisticated)
                                if arr1.len() != arr2.len() || arr1 != arr2 {
                                    let diff = self.create_diff(
                                        target_id,
                                        ChangeType::Modified,
                                        field_path,
                                        Some(value1.clone()),
                                        Some(value2.clone()),
                                    );
                                    diffs.push(diff);
                                }
                            }
                            _ => {
                                // Different primitive values
                                let diff = self.create_diff(
                                    target_id,
                                    ChangeType::Modified,
                                    field_path,
                                    Some(value1.clone()),
                                    Some(value2.clone()),
                                );
                                diffs.push(diff);
                            }
                        }
                    }
                }
                None => {
                    // Field exists in obj1 but not in obj2 (removed)
                    let diff = self.create_diff(
                        target_id,
                        ChangeType::Removed,
                        field_path,
                        Some(value1.clone()),
                        None,
                    );
                    diffs.push(diff);
                }
            }
        }

        // Check for fields that exist in obj2 but not in obj1 (added)
        for (key, value2) in obj2 {
            let field_path = if path.is_empty() {
                key.clone()
            } else {
                format!("{}.{}", path, key)
            };

            if self.config.ignore_fields.contains(&field_path) {
                continue;
            }

            if field_path.split('.').count() > self.config.max_field_depth {
                continue;
            }

            if !obj1.contains_key(key) {
                let diff = self.create_diff(
                    target_id,
                    ChangeType::Added,
                    field_path,
                    None,
                    Some(value2.clone()),
                );
                diffs.push(diff);
            }
        }

        Ok(())
    }

    fn create_diff(
        &self,
        target_id: TargetId,
        change_type: ChangeType,
        field_path: String,
        old_value: Option<Value>,
        new_value: Option<Value>,
    ) -> SnapshotDiff {
        let severity = self.calculate_severity(&field_path, &change_type, &old_value, &new_value);
        let confidence = self.calculate_confidence(&field_path, &change_type, &old_value, &new_value);

        SnapshotDiff {
            target_id,
            change_type,
            field_path,
            old_value,
            new_value,
            severity,
            confidence,
        }
    }

    fn calculate_severity(
        &self,
        field_path: &str,
        change_type: &ChangeType,
        _old_value: &Option<Value>,
        new_value: &Option<Value>,
    ) -> DiffSeverity {
        // Check if field path matches critical paths
        for (critical_path, severity) in &self.config.critical_paths {
            if field_path.starts_with(critical_path) {
                return severity.clone();
            }
        }

        // Check for suspicious content
        if let Some(value) = new_value {
            if let Some(value_str) = value.as_str() {
                for keyword in &self.config.suspicious_keywords {
                    if value_str.to_lowercase().contains(&keyword.to_lowercase()) {
                        return DiffSeverity::High;
                    }
                }
            }
        }

        // Default severity based on change type
        match change_type {
            ChangeType::Critical => DiffSeverity::Critical,
            ChangeType::Suspicious => DiffSeverity::High,
            ChangeType::Added | ChangeType::Removed => DiffSeverity::Medium,
            ChangeType::Modified => DiffSeverity::Low,
        }
    }

    fn calculate_confidence(
        &self,
        field_path: &str,
        change_type: &ChangeType,
        old_value: &Option<Value>,
        new_value: &Option<Value>,
    ) -> f64 {
        let mut confidence = 0.8; // Base confidence

        // Higher confidence for critical paths
        for critical_path in self.config.critical_paths.keys() {
            if field_path.starts_with(critical_path) {
                confidence += 0.15;
                break;
            }
        }

        // Adjust based on change type
        match change_type {
            ChangeType::Added | ChangeType::Removed => confidence += 0.1,
            ChangeType::Critical => confidence += 0.2,
            ChangeType::Suspicious => confidence += 0.15,
            ChangeType::Modified => {
                // For modifications, check the magnitude of change
                if let (Some(old), Some(new)) = (old_value, new_value) {
                    if old.is_string() && new.is_string() {
                        let old_str = old.as_str().unwrap_or("");
                        let new_str = new.as_str().unwrap_or("");
                        let diff_ratio = 1.0 - (edit_distance(old_str, new_str) as f64 / old_str.len().max(new_str.len()) as f64);
                        confidence += diff_ratio * 0.1;
                    }
                }
            }
        }

        confidence.min(1.0)
    }

    fn generate_diff_description(&self, diff: &SnapshotDiff) -> String {
        match &diff.change_type {
            ChangeType::Added => {
                if let Some(new_val) = &diff.new_value {
                    format!("New {} detected: {}", diff.field_path, format_value_brief(new_val))
                } else {
                    format!("New field added: {}", diff.field_path)
                }
            }
            ChangeType::Removed => {
                if let Some(old_val) = &diff.old_value {
                    format!("Removed {}: {}", diff.field_path, format_value_brief(old_val))
                } else {
                    format!("Field removed: {}", diff.field_path)
                }
            }
            ChangeType::Modified => {
                format!("Modified {}: {} → {}", 
                    diff.field_path,
                    diff.old_value.as_ref().map(format_value_brief).unwrap_or_else(|| "null".to_string()),
                    diff.new_value.as_ref().map(format_value_brief).unwrap_or_else(|| "null".to_string())
                )
            }
            ChangeType::Critical => {
                format!("Critical change in {}: {} → {}", 
                    diff.field_path,
                    diff.old_value.as_ref().map(format_value_brief).unwrap_or_else(|| "null".to_string()),
                    diff.new_value.as_ref().map(format_value_brief).unwrap_or_else(|| "null".to_string())
                )
            }
            ChangeType::Suspicious => {
                format!("Suspicious activity detected in {}: {}", 
                    diff.field_path,
                    diff.new_value.as_ref().map(format_value_brief).unwrap_or_else(|| "null".to_string())
                )
            }
        }
    }
}

impl ChangeType {
    fn display_name(&self) -> &'static str {
        match self {
            ChangeType::Added => "New Asset",
            ChangeType::Removed => "Asset Removed",
            ChangeType::Modified => "Asset Modified",
            ChangeType::Critical => "Critical Change",
            ChangeType::Suspicious => "Suspicious Activity",
        }
    }
}

impl DiffSeverity {
    fn priority(&self) -> u8 {
        match self {
            DiffSeverity::Critical => 4,
            DiffSeverity::High => 3,
            DiffSeverity::Medium => 2,
            DiffSeverity::Low => 1,
        }
    }
}

// Helper function to format values briefly for descriptions
fn format_value_brief(value: &Value) -> String {
    match value {
        Value::String(s) => {
            if s.len() > 50 {
                format!("{}...", &s[..47])
            } else {
                s.clone()
            }
        }
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Array(arr) => format!("[{} items]", arr.len()),
        Value::Object(obj) => format!("{{{}fields}}", obj.len()),
        Value::Null => "null".to_string(),
    }
}

// Simple edit distance calculation (Levenshtein distance)
fn edit_distance(s1: &str, s2: &str) -> usize {
    let len1 = s1.chars().count();
    let len2 = s2.chars().count();
    
    if len1 == 0 { return len2; }
    if len2 == 0 { return len1; }
    
    let mut matrix = vec![vec![0; len2 + 1]; len1 + 1];
    
    // Initialize first row and column
    for i in 0..=len1 {
        matrix[i][0] = i;
    }
    for j in 0..=len2 {
        matrix[0][j] = j;
    }
    
    let chars1: Vec<char> = s1.chars().collect();
    let chars2: Vec<char> = s2.chars().collect();
    
    for i in 1..=len1 {
        for j in 1..=len2 {
            let cost = if chars1[i-1] == chars2[j-1] { 0 } else { 1 };
            matrix[i][j] = std::cmp::min(
                std::cmp::min(
                    matrix[i-1][j] + 1,     // deletion
                    matrix[i][j-1] + 1      // insertion
                ),
                matrix[i-1][j-1] + cost     // substitution
            );
        }
    }
    
    matrix[len1][len2]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn create_test_snapshot(target_id: TargetId, data: Value) -> Snapshot {
        Snapshot {
            id: Uuid::new_v4(),
            target_id,
            tool_name: "test".to_string(),
            tool_version: Some("1.0.0".to_string()),
            execution_id: Uuid::new_v4(),
            content_hash: "test_hash".to_string(),
            raw_output_path: None,
            parsed_data: Some(data.clone()),
            data,
            exit_code: Some(0),
            execution_time_ms: 100,
            created_at: Utc::now(),
            metadata: None,
        }
    }

    #[test]
    fn test_diff_engine_basic_comparison() {
        let engine = DiffEngine::with_default_config();
        let target_id = Uuid::new_v4();

        let baseline = create_test_snapshot(target_id, json!({
            "ports": {"open": [80, 443]},
            "subdomains": ["www", "api"]
        }));

        let current = create_test_snapshot(target_id, json!({
            "ports": {"open": [80, 443, 8080]},
            "subdomains": ["www", "api", "admin"]
        }));

        let diffs = engine.compare_snapshots(&baseline, &current).unwrap();
        assert!(!diffs.is_empty());
        
        // Should detect new port and subdomain
        let port_diff = diffs.iter().find(|d| d.field_path == "ports.open");
        let subdomain_diff = diffs.iter().find(|d| d.field_path == "subdomains");
        
        assert!(port_diff.is_some());
        assert!(subdomain_diff.is_some());
    }

    #[test]
    fn test_diff_engine_suspicious_content() {
        let engine = DiffEngine::with_default_config();
        let target_id = Uuid::new_v4();

        let baseline = create_test_snapshot(target_id, json!({
            "endpoints": ["/login", "/dashboard"]
        }));

        let current = create_test_snapshot(target_id, json!({
            "endpoints": ["/login", "/dashboard", "/admin/debug"]
        }));

        let diffs = engine.compare_snapshots(&baseline, &current).unwrap();
        let suspicious_diff = diffs.iter().find(|d| d.field_path == "endpoints");
        
        assert!(suspicious_diff.is_some());
        assert_eq!(suspicious_diff.unwrap().severity, DiffSeverity::High);
    }

    #[test]
    fn test_diff_engine_ignore_fields() {
        let engine = DiffEngine::with_default_config();
        let target_id = Uuid::new_v4();

        let baseline = create_test_snapshot(target_id, json!({
            "timestamp": "2023-01-01T00:00:00Z",
            "ports": {"open": [80]}
        }));

        let current = create_test_snapshot(target_id, json!({
            "timestamp": "2023-01-02T00:00:00Z",
            "ports": {"open": [80, 443]}
        }));

        let diffs = engine.compare_snapshots(&baseline, &current).unwrap();
        
        // Should not include timestamp diff but should include ports diff
        assert!(!diffs.iter().any(|d| d.field_path == "timestamp"));
        assert!(diffs.iter().any(|d| d.field_path == "ports.open"));
    }

    #[test]
    fn test_diff_to_events_conversion() {
        let engine = DiffEngine::with_default_config();
        let target_id = Uuid::new_v4();
        let snapshot_id = Uuid::new_v4();

        let diff = SnapshotDiff {
            target_id,
            change_type: ChangeType::Added,
            field_path: "ports.open".to_string(),
            old_value: None,
            new_value: Some(json!([80, 443, 8080])),
            severity: DiffSeverity::High,
            confidence: 0.95,
        };

        let events = engine.diffs_to_events(&[diff], snapshot_id);
        assert_eq!(events.len(), 1);
        
        let event = &events[0];
        assert_eq!(event.target_id, target_id);
        assert_eq!(event.event_type, EventType::NewPort);
        assert_eq!(event.severity, Severity::High);
        assert_eq!(event.score, 95);
    }

    #[test]
    fn test_edit_distance() {
        assert_eq!(edit_distance("", ""), 0);
        assert_eq!(edit_distance("hello", "hello"), 0);
        assert_eq!(edit_distance("hello", "world"), 4);
        assert_eq!(edit_distance("kitten", "sitting"), 3);
    }
}
