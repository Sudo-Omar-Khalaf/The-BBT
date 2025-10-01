use anyhow::{Result, anyhow};
use regex::Regex;
use serde::{Serialize, Deserialize};
use std::collections::HashMap;
use chrono::{DateTime, Utc};
use uuid::Uuid;

/// Configuration for secret detection
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretDetectionConfig {
    /// Enable secret detection
    pub enabled: bool,
    /// Patterns to detect (pattern name -> regex)
    pub patterns: HashMap<String, String>,
    /// Minimum entropy threshold for generic secrets
    pub min_entropy_threshold: f64,
    /// Maximum length to analyze for entropy
    pub max_entropy_length: usize,
    /// Keywords that indicate potential secrets
    pub secret_keywords: Vec<String>,
    /// File extensions to scan
    pub file_extensions: Vec<String>,
    /// Maximum file size to scan (in bytes)
    pub max_file_size: usize,
    /// Enable entropy-based detection
    pub enable_entropy_detection: bool,
}

impl Default for SecretDetectionConfig {
    fn default() -> Self {
        let mut patterns = HashMap::new();
        
        // Common secret patterns
        patterns.insert("aws_access_key".to_string(), r"AKIA[0-9A-Z]{16}".to_string());
        patterns.insert("aws_secret_key".to_string(), r"[A-Za-z0-9/+=]{40}".to_string());
        patterns.insert("github_token".to_string(), r"ghp_[a-zA-Z0-9]{36}".to_string());
        patterns.insert("slack_token".to_string(), r"xox[baprs]-([0-9a-zA-Z]{10,48})".to_string());
        patterns.insert("google_api_key".to_string(), r"AIza[0-9A-Za-z\\-_]{35}".to_string());
        patterns.insert("stripe_api_key".to_string(), r"sk_live_[0-9a-zA-Z]{24}".to_string());
        patterns.insert("mailgun_api_key".to_string(), r"key-[0-9a-zA-Z]{32}".to_string());
        patterns.insert("twilio_api_key".to_string(), r"SK[0-9a-fA-F]{32}".to_string());
        patterns.insert("sendgrid_api_key".to_string(), r"SG\.[0-9A-Za-z\\-_]{22}\.[0-9A-Za-z\\-_]{43}".to_string());
        patterns.insert("jwt_token".to_string(), r"eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*".to_string());
        patterns.insert("private_key".to_string(), r"-----BEGIN (RSA |EC |DSA |PGP )?PRIVATE KEY-----".to_string());
        patterns.insert("ssh_private_key".to_string(), r"-----BEGIN OPENSSH PRIVATE KEY-----".to_string());
        patterns.insert("generic_password".to_string(), r#"(?i)(password|passwd|pwd)["'\s]*[:=]["'\s]*[a-zA-Z0-9!@#$%^&*()_+-=]{8,}"#.to_string());
        patterns.insert("generic_secret".to_string(), r#"(?i)(secret|key|token)["'\s]*[:=]["'\s]*[a-zA-Z0-9!@#$%^&*()_+-=]{16,}"#.to_string());
        patterns.insert("database_url".to_string(), r#"(?i)(database_url|db_url)["'\s]*[:=]["'\s]*(mysql|postgresql|mongodb)://[^\s"']+"#.to_string());
        patterns.insert("connection_string".to_string(), r#"(?i)(connection_string|conn_str)["'\s]*[:=]["'\s]*[^\s"']{20,}"#.to_string());

        Self {
            enabled: true,
            patterns,
            min_entropy_threshold: 4.0,
            max_entropy_length: 100,
            secret_keywords: vec![
                "password".to_string(), "passwd".to_string(), "pwd".to_string(),
                "secret".to_string(), "key".to_string(), "token".to_string(),
                "api_key".to_string(), "apikey".to_string(), "access_key".to_string(),
                "private_key".to_string(), "client_secret".to_string(), "auth".to_string(),
                "credential".to_string(), "cred".to_string(), "cert".to_string(),
                "database_url".to_string(), "db_url".to_string(), "conn_str".to_string(),
            ],
            file_extensions: vec![
                ".js".to_string(), ".ts".to_string(), ".py".to_string(), ".rb".to_string(),
                ".php".to_string(), ".java".to_string(), ".go".to_string(), ".rs".to_string(),
                ".c".to_string(), ".cpp".to_string(), ".h".to_string(), ".hpp".to_string(),
                ".json".to_string(), ".yaml".to_string(), ".yml".to_string(), ".xml".to_string(),
                ".env".to_string(), ".config".to_string(), ".conf".to_string(), ".ini".to_string(),
                ".txt".to_string(), ".md".to_string(), ".sh".to_string(), ".bat".to_string(),
                ".ps1".to_string(), ".dockerfile".to_string(), ".sql".to_string(),
            ],
            max_file_size: 10 * 1024 * 1024, // 10MB
            enable_entropy_detection: true,
        }
    }
}

/// Represents a detected secret
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DetectedSecret {
    pub id: Uuid,
    pub secret_type: String,
    pub pattern_name: Option<String>,
    pub file_path: Option<String>,
    pub line_number: Option<usize>,
    pub column_start: Option<usize>,
    pub column_end: Option<usize>,
    pub confidence: f64,
    pub entropy: Option<f64>,
    pub snippet: String,       // Redacted snippet showing context
    pub detection_method: DetectionMethod,
    pub severity: SecretSeverity,
    pub detected_at: DateTime<Utc>,
}

/// Method used to detect the secret
#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum DetectionMethod {
    Pattern,
    Entropy,
    Keyword,
    Composite,
}

/// Severity level of detected secrets
#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum SecretSeverity {
    Low,
    Medium,
    High,
    Critical,
}

/// Result of secret detection scan
#[derive(Debug, Clone, Serialize)]
pub struct SecretScanResult {
    pub secrets: Vec<DetectedSecret>,
    pub files_scanned: usize,
    pub total_size_scanned: usize,
    pub scan_duration_ms: u64,
    pub errors: Vec<String>,
}

/// Core secret detection engine
pub struct SecretDetector {
    config: SecretDetectionConfig,
    compiled_patterns: HashMap<String, Regex>,
}

impl SecretDetector {
    pub fn new(config: SecretDetectionConfig) -> Result<Self> {
        let mut compiled_patterns = HashMap::new();
        
        for (name, pattern) in &config.patterns {
            match Regex::new(pattern) {
                Ok(regex) => {
                    compiled_patterns.insert(name.clone(), regex);
                }
                Err(e) => {
                    return Err(anyhow!("Invalid regex pattern for '{}': {}", name, e));
                }
            }
        }

        Ok(Self {
            config,
            compiled_patterns,
        })
    }

    pub fn with_default_config() -> Result<Self> {
        Self::new(SecretDetectionConfig::default())
    }

    /// Scan text content for secrets
    pub fn scan_text(&self, content: &str, file_path: Option<&str>) -> Result<Vec<DetectedSecret>> {
        if !self.config.enabled {
            return Ok(Vec::new());
        }

        let mut secrets = Vec::new();
        let lines: Vec<&str> = content.lines().collect();

        for (line_num, line) in lines.iter().enumerate() {
            // Skip very long lines to avoid performance issues
            if line.len() > self.config.max_entropy_length * 10 {
                continue;
            }

            // Pattern-based detection
            for (pattern_name, regex) in &self.compiled_patterns {
                for mat in regex.find_iter(line) {
                    let snippet = self.create_redacted_snippet(line, mat.start(), mat.end());
                    let confidence = self.calculate_pattern_confidence(pattern_name, mat.as_str());
                    let severity = self.determine_severity(pattern_name, mat.as_str());

                    secrets.push(DetectedSecret {
                        id: Uuid::new_v4(),
                        secret_type: pattern_name.clone(),
                        pattern_name: Some(pattern_name.clone()),
                        file_path: file_path.map(|s| s.to_string()),
                        line_number: Some(line_num + 1),
                        column_start: Some(mat.start()),
                        column_end: Some(mat.end()),
                        confidence,
                        entropy: None,
                        snippet,
                        detection_method: DetectionMethod::Pattern,
                        severity,
                        detected_at: Utc::now(),
                    });
                }
            }

            // Entropy-based detection
            if self.config.enable_entropy_detection {
                secrets.extend(self.detect_by_entropy(line, line_num, file_path)?);
            }

            // Keyword-based detection
            secrets.extend(self.detect_by_keywords(line, line_num, file_path)?);
        }

        // Remove duplicates and sort by confidence
        secrets.sort_by(|a, b| b.confidence.partial_cmp(&a.confidence).unwrap_or(std::cmp::Ordering::Equal));
        secrets.dedup_by(|a, b| {
            a.file_path == b.file_path && 
            a.line_number == b.line_number && 
            a.column_start == b.column_start &&
            a.secret_type == b.secret_type
        });

        Ok(secrets)
    }

    /// Detect secrets using entropy analysis
    fn detect_by_entropy(&self, line: &str, line_num: usize, file_path: Option<&str>) -> Result<Vec<DetectedSecret>> {
        let mut secrets = Vec::new();
        
        // Look for potential secret patterns (alphanumeric sequences)
        let potential_secrets = self.extract_potential_secrets(line);
        
        for (start, end, candidate) in potential_secrets {
            if candidate.len() >= 16 && candidate.len() <= self.config.max_entropy_length {
                let entropy = self.calculate_entropy(&candidate);
                
                if entropy >= self.config.min_entropy_threshold {
                    let snippet = self.create_redacted_snippet(line, start, end);
                    let confidence = (entropy - self.config.min_entropy_threshold) / 4.0; // Normalize to 0-1
                    let severity = if entropy >= 5.0 { SecretSeverity::High } 
                                 else if entropy >= 4.5 { SecretSeverity::Medium } 
                                 else { SecretSeverity::Low };

                    secrets.push(DetectedSecret {
                        id: Uuid::new_v4(),
                        secret_type: "high_entropy_string".to_string(),
                        pattern_name: None,
                        file_path: file_path.map(|s| s.to_string()),
                        line_number: Some(line_num + 1),
                        column_start: Some(start),
                        column_end: Some(end),
                        confidence: confidence.min(1.0),
                        entropy: Some(entropy),
                        snippet,
                        detection_method: DetectionMethod::Entropy,
                        severity,
                        detected_at: Utc::now(),
                    });
                }
            }
        }

        Ok(secrets)
    }

    /// Detect secrets using keyword analysis
    fn detect_by_keywords(&self, line: &str, line_num: usize, file_path: Option<&str>) -> Result<Vec<DetectedSecret>> {
        let mut secrets = Vec::new();
        let line_lower = line.to_lowercase();

        for keyword in &self.config.secret_keywords {
            if let Some(keyword_pos) = line_lower.find(&keyword.to_lowercase()) {
                // Look for assignment patterns after the keyword
                let after_keyword = &line[keyword_pos + keyword.len()..];
                if let Some(value_match) = self.find_assignment_value(after_keyword) {
                    let value_start = keyword_pos + keyword.len() + value_match.0;
                    let value_end = value_start + value_match.1.len();
                    
                    // Only consider if the value looks like a secret
                    if self.looks_like_secret(&value_match.1) {
                        let snippet = self.create_redacted_snippet(line, value_start, value_end);
                        let confidence = self.calculate_keyword_confidence(keyword, &value_match.1);
                        let severity = self.determine_keyword_severity(keyword);

                        secrets.push(DetectedSecret {
                            id: Uuid::new_v4(),
                            secret_type: format!("{}_assignment", keyword),
                            pattern_name: None,
                            file_path: file_path.map(|s| s.to_string()),
                            line_number: Some(line_num + 1),
                            column_start: Some(value_start),
                            column_end: Some(value_end),
                            confidence,
                            entropy: Some(self.calculate_entropy(&value_match.1)),
                            snippet,
                            detection_method: DetectionMethod::Keyword,
                            severity,
                            detected_at: Utc::now(),
                        });
                    }
                }
            }
        }

        Ok(secrets)
    }

    /// Extract potential secret strings from a line
    fn extract_potential_secrets(&self, line: &str) -> Vec<(usize, usize, String)> {
        let mut candidates = Vec::new();
        let chars: Vec<char> = line.chars().collect();
        let mut start = None;

        for (i, &ch) in chars.iter().enumerate() {
            if ch.is_alphanumeric() || ch == '/' || ch == '+' || ch == '=' || ch == '-' || ch == '_' {
                if start.is_none() {
                    start = Some(i);
                }
            } else {
                if let Some(s) = start {
                    if i - s >= 16 { // Minimum length for potential secrets
                        let candidate: String = chars[s..i].iter().collect();
                        candidates.push((s, i, candidate));
                    }
                    start = None;
                }
            }
        }

        // Check if there's a candidate at the end of the line
        if let Some(s) = start {
            if chars.len() - s >= 16 {
                let candidate: String = chars[s..].iter().collect();
                candidates.push((s, chars.len(), candidate));
            }
        }

        candidates
    }

    /// Calculate entropy of a string
    fn calculate_entropy(&self, s: &str) -> f64 {
        if s.is_empty() {
            return 0.0;
        }

        let mut freq = HashMap::new();
        for ch in s.chars() {
            *freq.entry(ch).or_insert(0) += 1;
        }

        let len = s.len() as f64;
        let mut entropy = 0.0;

        for count in freq.values() {
            let p = *count as f64 / len;
            entropy -= p * p.log2();
        }

        entropy
    }

    /// Find assignment value after a keyword
    fn find_assignment_value(&self, text: &str) -> Option<(usize, String)> {
        let assignment_regex = Regex::new(r#"[\s]*[:=][\s]*['"]?([^'"\s;,}{\]\)]+)['"]?"#).ok()?;
        
        if let Some(mat) = assignment_regex.find(text) {
            if let Some(cap) = assignment_regex.captures(text) {
                if let Some(value) = cap.get(1) {
                    return Some((mat.start(), value.as_str().to_string()));
                }
            }
        }

        None
    }

    /// Check if a string looks like a secret
    fn looks_like_secret(&self, s: &str) -> bool {
        // Basic heuristics
        s.len() >= 8 && 
        s.chars().any(|c| c.is_alphabetic()) && 
        s.chars().any(|c| c.is_numeric()) &&
        !s.chars().all(|c| c.is_alphabetic()) &&
        !s.chars().all(|c| c.is_numeric())
    }

    /// Calculate confidence for pattern-based detection
    fn calculate_pattern_confidence(&self, pattern_name: &str, _matched_text: &str) -> f64 {
        match pattern_name {
            "aws_access_key" | "github_token" | "stripe_api_key" => 0.95,
            "jwt_token" | "private_key" | "ssh_private_key" => 0.90,
            "google_api_key" | "slack_token" => 0.85,
            "generic_password" | "generic_secret" => 0.60,
            _ => 0.75,
        }
    }

    /// Calculate confidence for keyword-based detection
    fn calculate_keyword_confidence(&self, keyword: &str, value: &str) -> f64 {
        let mut confidence: f64 = 0.4; // Base confidence for keyword detection

        // Increase confidence based on value characteristics
        if value.len() >= 32 {
            confidence += 0.2;
        }
        
        let entropy = self.calculate_entropy(value);
        if entropy >= 4.0 {
            confidence += 0.3;
        }

        // Keyword-specific adjustments
        match keyword.to_lowercase().as_str() {
            "password" | "secret" | "key" => confidence += 0.1,
            "api_key" | "access_key" | "private_key" => confidence += 0.2,
            _ => {}
        }

        confidence.min(1.0)
    }

    /// Determine severity based on pattern name
    fn determine_severity(&self, pattern_name: &str, _matched_text: &str) -> SecretSeverity {
        match pattern_name {
            "aws_access_key" | "aws_secret_key" | "private_key" | "ssh_private_key" => SecretSeverity::Critical,
            "github_token" | "stripe_api_key" | "google_api_key" => SecretSeverity::High,
            "slack_token" | "mailgun_api_key" | "sendgrid_api_key" => SecretSeverity::Medium,
            "generic_password" | "generic_secret" => SecretSeverity::Low,
            _ => SecretSeverity::Medium,
        }
    }

    /// Determine severity based on keyword
    fn determine_keyword_severity(&self, keyword: &str) -> SecretSeverity {
        match keyword.to_lowercase().as_str() {
            "private_key" | "secret_key" | "master_key" => SecretSeverity::Critical,
            "api_key" | "access_key" | "auth_token" => SecretSeverity::High,
            "password" | "secret" | "token" => SecretSeverity::Medium,
            _ => SecretSeverity::Low,
        }
    }

    /// Create a redacted snippet showing context
    fn create_redacted_snippet(&self, line: &str, start: usize, end: usize) -> String {
        const CONTEXT_LENGTH: usize = 20;
        
        let before_start = if start > CONTEXT_LENGTH { start - CONTEXT_LENGTH } else { 0 };
        let after_end = std::cmp::min(end + CONTEXT_LENGTH, line.len());
        
        let before = &line[before_start..start];
        let after = &line[end..after_end];
        let secret_len = end - start;
        
        format!("{}[REDACTED:{}chars]{}", before, secret_len, after)
    }

    /// Get configuration
    pub fn get_config(&self) -> &SecretDetectionConfig {
        &self.config
    }

    /// Update configuration
    pub fn update_config(&mut self, config: SecretDetectionConfig) -> Result<()> {
        // Recompile patterns
        let mut compiled_patterns = HashMap::new();
        for (name, pattern) in &config.patterns {
            match Regex::new(pattern) {
                Ok(regex) => {
                    compiled_patterns.insert(name.clone(), regex);
                }
                Err(e) => {
                    return Err(anyhow!("Invalid regex pattern for '{}': {}", name, e));
                }
            }
        }

        self.config = config;
        self.compiled_patterns = compiled_patterns;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secret_detector_creation() {
        let detector = SecretDetector::with_default_config();
        assert!(detector.is_ok());
    }

    #[test]
    fn test_pattern_detection() {
        let detector = SecretDetector::with_default_config().unwrap();
        let content = r#"
            AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
            AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        "#;

        let secrets = detector.scan_text(content, Some("test.txt")).unwrap();
        assert!(!secrets.is_empty());
        
        let aws_key = secrets.iter().find(|s| s.secret_type == "aws_access_key");
        assert!(aws_key.is_some());
    }

    #[test]
    fn test_entropy_detection() {
        let detector = SecretDetector::with_default_config().unwrap();
        let content = "token = 'abcdefghijklmnopqrstuvwxyz1234567890'";

        let secrets = detector.scan_text(content, Some("test.txt")).unwrap();
        let entropy_secret = secrets.iter().find(|s| s.detection_method == DetectionMethod::Entropy);
        assert!(entropy_secret.is_some());
    }

    #[test]
    fn test_keyword_detection() {
        let detector = SecretDetector::with_default_config().unwrap();
        let content = "password = 'my_super_secret_password_123'";

        let secrets = detector.scan_text(content, Some("test.txt")).unwrap();
        let keyword_secret = secrets.iter().find(|s| s.detection_method == DetectionMethod::Keyword);
        assert!(keyword_secret.is_some());
    }

    #[test]
    fn test_entropy_calculation() {
        let detector = SecretDetector::with_default_config().unwrap();
        
        // Low entropy string
        let low_entropy = detector.calculate_entropy("aaaaaaaaaa");
        assert!(low_entropy < 1.0);
        
        // High entropy string
        let high_entropy = detector.calculate_entropy("aB3$eF9&kL2@");
        assert!(high_entropy > 3.0);
    }

    #[test]
    fn test_redacted_snippet() {
        let detector = SecretDetector::with_default_config().unwrap();
        let line = "This is a secret: abcdef123456 and some more text";
        let snippet = detector.create_redacted_snippet(line, 18, 30);
        
        assert!(snippet.contains("[REDACTED:"));
        assert!(snippet.contains("chars]"));
        assert!(!snippet.contains("abcdef123456"));
    }

    #[test]
    fn test_looks_like_secret() {
        let detector = SecretDetector::with_default_config().unwrap();
        
        assert!(detector.looks_like_secret("abc123def456"));
        assert!(!detector.looks_like_secret("abcdefghijk"));
        assert!(!detector.looks_like_secret("123456789"));
        assert!(!detector.looks_like_secret("short"));
    }

    #[test]
    fn test_disabled_detection() {
        let mut config = SecretDetectionConfig::default();
        config.enabled = false;
        let detector = SecretDetector::new(config).unwrap();
        
        let content = "AWS_ACCESS_KEY = 'AKIAIOSFODNN7EXAMPLE'";
        let secrets = detector.scan_text(content, Some("test.txt")).unwrap();
        assert!(secrets.is_empty());
    }
}
