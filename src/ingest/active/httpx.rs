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

/// httpx tool for HTTP probing and web service discovery
pub struct HttpxTool {
    config: ToolConfig,
    rate_limiter: RateLimitManager,
}

impl HttpxTool {
    /// Create a new httpx tool instance
    pub async fn new() -> Result<Self> {
        let config = ToolConfig {
            name: "httpx".to_string(),
            version: None,
            executable: PathBuf::from("httpx"),
            default_args: vec![
                "-silent".to_string(),     // Silent mode
                "-status-code".to_string(), // Include status codes
                "-title".to_string(),      // Include page titles
                "-tech-detect".to_string(), // Technology detection
                "-follow-redirects".to_string(), // Follow redirects
            ],
            timeout: Duration::from_secs(120),
            max_retries: 2,
            working_dir: None,
            environment: HashMap::new(),
            available: false,
        };
        
        // Create production rate limiter for HTTP probing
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
impl ReconTool for HttpxTool {
    fn name(&self) -> &str {
        &self.config.name
    }
    
    fn tool_type(&self) -> ToolType {
        ToolType::Active
    }
    
    fn capabilities(&self) -> Vec<ToolCapability> {
        vec![
            ToolCapability::HttpProbing,
            ToolCapability::TechnologyDetection,
            ToolCapability::ServiceDetection,
        ]
    }
    
    fn config(&self) -> &ToolConfig {
        &self.config
    }
    
    async fn is_available(&self) -> Result<bool> {
        match execute_command(
            "httpx",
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
            "httpx",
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
        
        // Add target URL (httpx expects URLs or can build them from domains)
        args.push("-u".to_string());
        args.push(format!("https://{}", context.target.domain));
        
        // Also try HTTP
        args.push("-u".to_string());
        args.push(format!("http://{}", context.target.domain));
        
        // Add any custom arguments
        args.extend(context.args.clone());
        
        execute_command(
            "httpx",
            &args,
            self.config.working_dir.as_ref(),
            self.config.timeout,
            &context.env,
        ).await
    }
    
    async fn parse_output(&self, result: &ToolResult) -> Result<serde_json::Value> {
        if !result.success {
            return Err(anyhow!("httpx execution failed: {}", result.stderr));
        }
        
        let mut services = Vec::new();
        
        // Parse httpx output for HTTP services
        for line in result.stdout.lines() {
            if line.contains("://") {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if !parts.is_empty() {
                    let url = parts[0];
                    let mut service = serde_json::json!({
                        "url": url,
                        "status": "unknown",
                        "title": null,
                        "tech": []
                    });
                    
                    // Parse additional fields from httpx output
                    for part in &parts[1..] {
                        if part.starts_with('[') && part.ends_with(']') {
                            let status = part.trim_matches(|c| c == '[' || c == ']');
                            service["status"] = serde_json::Value::String(status.to_string());
                        }
                        if part.starts_with('"') && part.ends_with('"') {
                            let title = part.trim_matches('"');
                            service["title"] = serde_json::Value::String(title.to_string());
                        }
                    }
                    
                    services.push(service);
                }
            }
        }
        
        Ok(serde_json::json!({
            "tool": "httpx",
            "target": result.command,
            "services": services,
            "service_count": services.len(),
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
                "probe_type": "http_https"
            })),
        })
    }
    
    fn supports_target(&self, _target: &Target) -> bool {
        // httpx works with any domain
        true
    }
    
    fn estimated_duration(&self, _target: &Target) -> Duration {
        // HTTP probing is usually fast
        Duration::from_secs(30)
    }
}

#[async_trait]
impl ActiveReconTool for HttpxTool {
    fn check_rate_limits(&self, target: &Target) -> Result<bool> {
        // Check HTTP request rate limits (30 requests/minute per FR-016)
        let rate_check = self.rate_limiter.check_rate_limit(
            target,
            RateLimitType::HttpRequest,
            2.0, // Requesting 2 HTTP requests (HTTP + HTTPS)
        )?;

        if !rate_check.allowed {
            tracing::warn!(
                "Rate limit exceeded for httpx on {}: {}",
                target.domain,
                rate_check.denial_reason.unwrap_or_else(|| "Unknown reason".to_string())
            );
        }

        Ok(rate_check.allowed)
    }
    
    fn get_scan_delay(&self, target: &Target) -> Duration {
        // Get recommended delay from rate limiter
        let base_delay = self.rate_limiter.get_scan_delay(target, RateLimitType::HttpRequest);
        
        // HTTP probing should be gentle, so use minimum delay
        let min_delay = Duration::from_secs(5);
        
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
    async fn test_httpx_creation() {
        let tool = HttpxTool::new().await.unwrap();
        assert_eq!(tool.name(), "httpx");
        assert_eq!(tool.tool_type(), ToolType::Active);
        assert!(tool.capabilities().contains(&ToolCapability::HttpProbing));
        assert!(tool.capabilities().contains(&ToolCapability::TechnologyDetection));
    }
    
    #[tokio::test]
    async fn test_httpx_supports_target() {
        let tool = HttpxTool::new().await.unwrap();
        let target = create_test_target();
        assert!(tool.supports_target(&target));
    }
    
    #[test]
    fn test_parse_output() {
        let tool = HttpxTool {
            config: ToolConfig {
                name: "httpx".to_string(),
                version: Some("v1.3.7".to_string()),
                executable: PathBuf::from("httpx"),
                default_args: vec![],
                timeout: Duration::from_secs(120),
                max_retries: 2,
                working_dir: None,
                environment: HashMap::new(),
                available: true,
            },
            rate_limiter: RateLimitManager::new_disabled(),
        };
        
        let mock_output = r#"
https://example.com [200] "Example Domain"
http://example.com [301] "Moved Permanently"
"#;
        
        let mock_result = ToolResult {
            tool_name: "httpx".to_string(),
            tool_version: Some("v1.3.7".to_string()),
            exit_code: 0,
            stdout: mock_output.to_string(),
            stderr: "".to_string(),
            execution_time_ms: 2000,
            success: true,
            command: "httpx -silent -status-code -title".to_string(),
            working_dir: PathBuf::from("."),
            environment: HashMap::new(),
        };
        
        let rt = tokio::runtime::Runtime::new().unwrap();
        let parsed = rt.block_on(tool.parse_output(&mock_result)).unwrap();
        
        assert_eq!(parsed["tool"], "httpx");
        assert_eq!(parsed["service_count"], 2);
        let services = parsed["services"].as_array().unwrap();
        
        // Find the HTTPS service
        let https_service = services.iter()
            .find(|s| s["url"].as_str().unwrap_or("").starts_with("https://"))
            .unwrap();
        assert_eq!(https_service["status"], "200");
        assert_eq!(https_service["title"], "Example Domain");
    }
}
