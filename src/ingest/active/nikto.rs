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

/// Nikto tool for web vulnerability scanning
pub struct NiktoTool {
    config: ToolConfig,
    rate_limiter: RateLimitManager,
}

impl NiktoTool {
    /// Create a new Nikto tool instance
    pub async fn new() -> Result<Self> {
        let config = ToolConfig {
            name: "nikto".to_string(),
            version: None,
            executable: PathBuf::from("nikto"),
            default_args: vec![
                "-nointeractive".to_string(), // Non-interactive mode
                "-Format".to_string(),        // Output format
                "json".to_string(),           // JSON format
                "-timeout".to_string(),       // Request timeout
                "10".to_string(),             // 10 seconds
            ],
            timeout: Duration::from_secs(900), // Nikto can take a long time
            max_retries: 1,
            working_dir: None,
            environment: HashMap::new(),
            available: false,
        };
        
        // Create production rate limiter for web vulnerability scanning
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
impl ReconTool for NiktoTool {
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
            ToolCapability::ContentDiscovery,
        ]
    }
    
    fn config(&self) -> &ToolConfig {
        &self.config
    }
    
    async fn is_available(&self) -> Result<bool> {
        match execute_command(
            "nikto",
            &["-Version".to_string()],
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
            "nikto",
            &["-Version".to_string()],
            None,
            Duration::from_secs(5),
            &HashMap::new(),
        ).await {
            Ok(result) => {
                if result.exit_code == 0 {
                    // Parse version from output
                    for line in result.stdout.lines() {
                        if line.contains("Nikto") && line.contains("version") {
                            if let Some(version) = line.split_whitespace().last() {
                                return Ok(Some(version.to_string()));
                            }
                        }
                    }
                    Ok(None)
                } else {
                    Ok(None)
                }
            }
            Err(_) => Ok(None),
        }
    }
    
    async fn execute(&self, context: &ToolContext) -> Result<ToolResult> {
        let mut args = self.config.default_args.clone();
        
        // Add target host
        args.push("-host".to_string());
        args.push(context.target.domain.clone());
        
        // Add any custom arguments
        args.extend(context.args.clone());
        
        execute_command(
            "nikto",
            &args,
            self.config.working_dir.as_ref(),
            self.config.timeout,
            &context.env,
        ).await
    }
    
    async fn parse_output(&self, result: &ToolResult) -> Result<serde_json::Value> {
        if !result.success {
            return Err(anyhow!("Nikto execution failed: {}", result.stderr));
        }
        
        let mut vulnerabilities = Vec::new();
        let mut server_info = serde_json::json!({});
        
        // Try to parse JSON output from nikto
        if let Ok(nikto_output) = serde_json::from_str::<serde_json::Value>(&result.stdout) {
            // Handle structured JSON output
            if let Some(vulnerabilities_array) = nikto_output.get("vulnerabilities").and_then(|v| v.as_array()) {
                for vuln in vulnerabilities_array {
                    vulnerabilities.push(vuln.clone());
                }
            }
            
            if let Some(info) = nikto_output.get("server") {
                server_info = info.clone();
            }
        } else {
            // Parse text output if JSON parsing fails
            let mut current_vuln = None;
            
            for line in result.stdout.lines() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                
                // Look for vulnerability indicators
                if line.starts_with("+") || line.contains("OSVDB") || line.contains("CVE") {
                    if let Some(vuln) = current_vuln.take() {
                        vulnerabilities.push(vuln);
                    }
                    
                    current_vuln = Some(serde_json::json!({
                        "description": line,
                        "severity": "info", // Default severity
                        "category": "web_vulnerability"
                    }));
                } else if line.contains("Server:") {
                    server_info["server"] = serde_json::Value::String(
                        line.split("Server:").nth(1).unwrap_or("").trim().to_string()
                    );
                }
            }
            
            // Add the last vulnerability if any
            if let Some(vuln) = current_vuln {
                vulnerabilities.push(vuln);
            }
        }
        
        Ok(serde_json::json!({
            "tool": "nikto",
            "target": result.command,
            "vulnerabilities": vulnerabilities,
            "server_info": server_info,
            "vulnerability_count": vulnerabilities.len(),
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
                "scan_type": "comprehensive_web_vulnerability"
            })),
        })
    }
    
    fn supports_target(&self, _target: &Target) -> bool {
        // Nikto works with any web target
        true
    }
    
    fn estimated_duration(&self, _target: &Target) -> Duration {
        // Nikto can take a very long time for comprehensive scans
        Duration::from_secs(600)
    }
}

#[async_trait]
impl ActiveReconTool for NiktoTool {
    fn check_rate_limits(&self, target: &Target) -> Result<bool> {
        // Check HTTP request rate limits - Nikto can be very aggressive
        let rate_check = self.rate_limiter.check_rate_limit(
            target,
            RateLimitType::HttpRequest,
            20.0, // Requesting up to 20 HTTP requests for comprehensive scanning
        )?;

        if !rate_check.allowed {
            tracing::warn!(
                "Rate limit exceeded for nikto on {}: {}",
                target.domain,
                rate_check.denial_reason.unwrap_or_else(|| "Unknown reason".to_string())
            );
        }

        Ok(rate_check.allowed)
    }
    
    fn get_scan_delay(&self, target: &Target) -> Duration {
        // Get recommended delay from rate limiter
        let base_delay = self.rate_limiter.get_scan_delay(target, RateLimitType::HttpRequest);
        
        // Nikto is aggressive, so use very long delay between scans
        let min_delay = Duration::from_secs(600); // 10 minutes
        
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
    async fn test_nikto_creation() {
        let tool = NiktoTool::new().await.unwrap();
        assert_eq!(tool.name(), "nikto");
        assert_eq!(tool.tool_type(), ToolType::Active);
        assert!(tool.capabilities().contains(&ToolCapability::VulnerabilityScanning));
        assert!(tool.capabilities().contains(&ToolCapability::ContentDiscovery));
    }
    
    #[tokio::test]
    async fn test_nikto_supports_target() {
        let tool = NiktoTool::new().await.unwrap();
        let target = create_test_target();
        assert!(tool.supports_target(&target));
    }
    
    #[test]
    fn test_parse_output() {
        let tool = NiktoTool {
            config: ToolConfig {
                name: "nikto".to_string(),
                version: Some("2.1.6".to_string()),
                executable: PathBuf::from("nikto"),
                default_args: vec![],
                timeout: Duration::from_secs(900),
                max_retries: 1,
                working_dir: None,
                environment: HashMap::new(),
                available: true,
            },
            rate_limiter: RateLimitManager::new_disabled(),
        };
        
        let mock_output = r#"
- Nikto v2.1.6
+ Target IP:          93.184.216.34
+ Target Hostname:    example.com
+ Target Port:        80
+ Start Time:         2024-01-01 12:00:00 (GMT0)
---------------------------------------------------------------------------
+ Server: Apache/2.4.41
+ Retrieved x-powered-by header: PHP/7.4.3
+ The anti-clickjacking X-Frame-Options header is not present.
+ The X-XSS-Protection header is not defined. This header can hint to the user agent to protect against some forms of XSS
+ OSVDB-3268: /config/: Directory indexing found.
+ OSVDB-3092: /admin/: This might be interesting...
"#;
        
        let mock_result = ToolResult {
            tool_name: "nikto".to_string(),
            tool_version: Some("2.1.6".to_string()),
            exit_code: 0,
            stdout: mock_output.to_string(),
            stderr: "".to_string(),
            execution_time_ms: 120000,
            success: true,
            command: "nikto -nointeractive -Format json -host example.com".to_string(),
            working_dir: PathBuf::from("."),
            environment: HashMap::new(),
        };
        
        let rt = tokio::runtime::Runtime::new().unwrap();
        let parsed = rt.block_on(tool.parse_output(&mock_result)).unwrap();
        
        assert_eq!(parsed["tool"], "nikto");
        assert!(parsed["vulnerability_count"].as_u64().unwrap() >= 3);
        assert_eq!(parsed["server_info"]["server"], "Apache/2.4.41");
        
        let vulnerabilities = parsed["vulnerabilities"].as_array().unwrap();
        assert!(!vulnerabilities.is_empty());
        
        // Check that vulnerabilities contain expected information
        let has_osvdb = vulnerabilities.iter()
            .any(|v| v["description"].as_str().unwrap_or("").contains("OSVDB"));
        assert!(has_osvdb);
    }
}
