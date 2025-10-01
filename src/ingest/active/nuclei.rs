use anyhow::{Result, anyhow};
use async_trait::async_trait;
use chrono::Utc;
use serde_json;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use uuid::Uuid;
use tracing;

use crate::core::rate_limit::{RateLimitManager, RateLimitType};
use crate::ingest::{
    execute_command, ActiveReconTool, ReconTool, ToolCapability, ToolConfig, ToolContext,
    ToolResult, ToolType,
};
use crate::models::{Snapshot, Target};

/// Nuclei tool for vulnerability scanning based on templates
pub struct NucleiTool {
    config: ToolConfig,
    rate_limiter: RateLimitManager,
}

impl NucleiTool {
    /// Create a new Nuclei tool instance
    pub async fn new() -> Result<Self> {
        let config = ToolConfig {
            name: "nuclei".to_string(),
            version: None,
            executable: PathBuf::from("nuclei"),
            default_args: vec![
                "-silent".to_string(),        // Silent mode
                "-json".to_string(),          // JSON output
                "-severity".to_string(),      // Filter by severity
                "medium,high,critical".to_string(), // Only medium+ severity
                "-rl".to_string(),            // Rate limit
                "10".to_string(),             // 10 requests per second
            ],
            timeout: Duration::from_secs(600), // Nuclei can take time for comprehensive scans
            max_retries: 1,
            working_dir: None,
            environment: HashMap::new(),
            available: false,
        };
        
        // Create production rate limiter for vulnerability scanning
        let rate_limiter = RateLimitManager::new_production();
        
        let mut tool = Self { config, rate_limiter };
        
        // Check availability and get version
        tool.config.available = tool.is_available().await.unwrap_or(false);
        if tool.config.available {
            tool.config.version = tool.get_version().await.unwrap_or(None);
        }
        
        Ok(tool)
    }
}

#[async_trait]
impl ReconTool for NucleiTool {
    fn name(&self) -> &str {
        &self.config.name
    }
    
    fn tool_type(&self) -> ToolType {
        ToolType::Active
    }
    
    fn capabilities(&self) -> Vec<ToolCapability> {
        vec![
            ToolCapability::VulnerabilityScanning,
            ToolCapability::HttpProbing,
            ToolCapability::TechnologyDetection,
        ]
    }
    
    fn config(&self) -> &ToolConfig {
        &self.config
    }
    
    async fn is_available(&self) -> Result<bool> {
        match execute_command(
            "nuclei",
            &["-version".to_string()],
            None,
            Duration::from_secs(5),
            &HashMap::new(),
        ).await {
            Ok(result) => Ok(result.exit_code == 0),
            Err(_) => Ok(false),
        }
    }
    
    async fn get_version(&self) -> Result<Option<String>> {
        match execute_command(
            "nuclei",
            &["-version".to_string()],
            None,
            Duration::from_secs(5),
            &HashMap::new(),
        ).await {
            Ok(result) => {
                if result.exit_code == 0 {
                    // Parse version from output
                    let version_line = result.stdout.lines().next().unwrap_or("");
                    if let Some(version) = version_line.split_whitespace().last() {
                        Ok(Some(version.to_string()))
                    } else {
                        Ok(None)
                    }
                } else {
                    Ok(None)
                }
            }
            Err(_) => Ok(None),
        }
    }
    
    async fn execute(&self, context: &ToolContext) -> Result<ToolResult> {
        let mut args = self.config.default_args.clone();
        
        // Add target URL
        args.push("-u".to_string());
        args.push(format!("https://{}", context.target.domain));
        
        // Add any custom arguments
        args.extend(context.args.clone());
        
        execute_command(
            "nuclei",
            &args,
            self.config.working_dir.as_ref(),
            self.config.timeout,
            &context.env,
        ).await
    }
    
    async fn parse_output(&self, result: &ToolResult) -> Result<serde_json::Value> {
        if !result.success {
            return Err(anyhow!("Nuclei execution failed: {}", result.stderr));
        }
        
        let mut vulnerabilities = Vec::new();
        let mut technologies = Vec::new();
        
        // Parse nuclei JSON output
        for line in result.stdout.lines() {
            if line.trim().is_empty() {
                continue;
            }
            
            match serde_json::from_str::<serde_json::Value>(line) {
                Ok(finding) => {
                    let template_id = finding.get("template-id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    
                    let info = finding.get("info").unwrap_or(&serde_json::Value::Null);
                    let severity = info.get("severity")
                        .and_then(|v| v.as_str())
                        .unwrap_or("info");
                    
                    let name = info.get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Unknown");
                    
                    let matched_at = finding.get("matched-at")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    
                    let vulnerability = serde_json::json!({
                        "template_id": template_id,
                        "name": name,
                        "severity": severity,
                        "matched_at": matched_at,
                        "raw": finding
                    });
                    
                    // Classify as vulnerability or technology based on template
                    if template_id.contains("tech-detect") || template_id.contains("tech/") {
                        technologies.push(vulnerability);
                    } else {
                        vulnerabilities.push(vulnerability);
                    }
                }
                Err(_) => {
                    // Skip malformed JSON lines
                    continue;
                }
            }
        }
        
        Ok(serde_json::json!({
            "tool": "nuclei",
            "target": result.command,
            "vulnerabilities": vulnerabilities,
            "technologies": technologies,
            "vulnerability_count": vulnerabilities.len(),
            "technology_count": technologies.len(),
            "execution_time_ms": result.execution_time_ms
        }))
    }
    
    async fn to_snapshot(&self, context: &ToolContext, parsed_data: serde_json::Value) -> Result<Snapshot> {
        Ok(Snapshot {
            id: Uuid::new_v4(),
            target_id: context.target.id,
            tool_name: self.name().to_string(),
            tool_version: self.config.version.clone(),
            execution_id: context.execution_id,
            content_hash: "placeholder_hash".to_string(),
            raw_output_path: None,
            parsed_data: Some(parsed_data.clone()),
            data: parsed_data,
            exit_code: Some(0),
            execution_time_ms: 0,
            created_at: Utc::now(),
            metadata: Some(serde_json::json!({
                "tool_type": "active",
                "capabilities": self.capabilities(),
                "scan_type": "template_based_vulnerability"
            })),
        })
    }
    
    fn supports_target(&self, _target: &Target) -> bool {
        // Nuclei works with any web target
        true
    }
    
    fn estimated_duration(&self, _target: &Target) -> Duration {
        // Nuclei can take significant time depending on template count
        Duration::from_secs(300)
    }
}

#[async_trait]
impl ActiveReconTool for NucleiTool {
    fn check_rate_limits(&self, target: &Target) -> Result<bool> {
        // Check HTTP request rate limits - Nuclei makes many requests for templates
        let rate_check = self.rate_limiter.check_rate_limit(
            target,
            RateLimitType::HttpRequest,
            10.0, // Requesting up to 10 HTTP requests for template scanning
        )?;

        if !rate_check.allowed {
            tracing::warn!(
                "Rate limit exceeded for nuclei on {}: {}",
                target.domain,
                rate_check.denial_reason.unwrap_or_else(|| "Unknown reason".to_string())
            );
        }

        Ok(rate_check.allowed)
    }
    
    fn get_scan_delay(&self, target: &Target) -> Duration {
        // Get recommended delay from rate limiter
        let base_delay = self.rate_limiter.get_scan_delay(target, RateLimitType::HttpRequest);
        
        // Vulnerability scanning should be conservative - long delay between scans
        let min_delay = Duration::from_secs(300); // 5 minutes
        
        if base_delay.as_secs() < min_delay.as_secs() {
            min_delay
        } else {
            Duration::from_secs(base_delay.as_secs())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Priority, TargetStatus, ConsentScope};
    
    fn create_test_target() -> Target {
        let now = Utc::now();
        Target {
            id: Uuid::new_v4(),
            domain: "example.com".to_string(),
            ip_address: Some("93.184.216.34".to_string()),
            priority: Priority::Medium,
            status: TargetStatus::Active,
            consent_scope: ConsentScope::Active,
            created_at: now,
            updated_at: now,
            last_scan_at: None,
            scan_interval_hours: 24,
            metadata: None,
        }
    }
    
    #[tokio::test]
    async fn test_nuclei_creation() {
        let tool = NucleiTool::new().await.unwrap();
        assert_eq!(tool.name(), "nuclei");
        assert_eq!(tool.tool_type(), ToolType::Active);
        assert!(tool.capabilities().contains(&ToolCapability::VulnerabilityScanning));
        assert!(tool.capabilities().contains(&ToolCapability::HttpProbing));
    }
    
    #[tokio::test]
    async fn test_nuclei_supports_target() {
        let tool = NucleiTool::new().await.unwrap();
        let target = create_test_target();
        assert!(tool.supports_target(&target));
    }
    
    #[test]
    fn test_parse_output() {
        let tool = NucleiTool {
            config: ToolConfig {
                name: "nuclei".to_string(),
                version: Some("v3.1.0".to_string()),
                executable: PathBuf::from("nuclei"),
                default_args: vec![],
                timeout: Duration::from_secs(600),
                max_retries: 1,
                working_dir: None,
                environment: HashMap::new(),
                available: true,
            },
            rate_limiter: RateLimitManager::new_disabled(),
        };
        
        let mock_output = r#"
{"template-id":"ssl-tls-version","info":{"name":"SSL/TLS Version Detection","severity":"info"},"matched-at":"https://example.com:443"}
{"template-id":"apache-version","info":{"name":"Apache HTTP Server Version","severity":"low"},"matched-at":"https://example.com"}
{"template-id":"xss-reflected","info":{"name":"Reflected XSS","severity":"high"},"matched-at":"https://example.com/search"}
"#;
        
        let mock_result = ToolResult {
            tool_name: "nuclei".to_string(),
            tool_version: Some("v3.1.0".to_string()),
            exit_code: 0,
            stdout: mock_output.to_string(),
            stderr: "".to_string(),
            execution_time_ms: 45000,
            success: true,
            command: "nuclei -silent -json -severity medium,high,critical".to_string(),
            working_dir: PathBuf::from("."),
            environment: HashMap::new(),
        };
        
        let rt = tokio::runtime::Runtime::new().unwrap();
        let parsed = rt.block_on(tool.parse_output(&mock_result)).unwrap();
        
        assert_eq!(parsed["tool"], "nuclei");
        assert!(parsed["vulnerability_count"].as_u64().unwrap() >= 1);
        
        let vulnerabilities = parsed["vulnerabilities"].as_array().unwrap();
        let xss_vuln = vulnerabilities.iter()
            .find(|v| v["template_id"].as_str().unwrap() == "xss-reflected")
            .unwrap();
        assert_eq!(xss_vuln["severity"], "high");
        assert_eq!(xss_vuln["name"], "Reflected XSS");
    }
}
