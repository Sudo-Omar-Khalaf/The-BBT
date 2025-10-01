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

/// Masscan tool for high-speed port scanning
pub struct MasscanTool {
    config: ToolConfig,
    rate_limiter: RateLimitManager,
}

impl MasscanTool {
    /// Create a new Masscan tool instance
    pub async fn new() -> Result<Self> {
        let config = ToolConfig {
            name: "masscan".to_string(),
            version: None,
            executable: PathBuf::from("masscan"),
            default_args: vec![
                "--rate".to_string(),
                "1000".to_string(),     // Scanning rate
                "-p".to_string(),
                "1-65535".to_string(),  // Port range
                "--open".to_string(),   // Show only open ports
            ],
            timeout: Duration::from_secs(180),
            max_retries: 1,
            working_dir: None,
            environment: HashMap::new(),
            available: false,
        };
        
        // Create production rate limiter for high-speed scanning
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
impl ReconTool for MasscanTool {
    fn name(&self) -> &str {
        &self.config.name
    }
    
    fn tool_type(&self) -> ToolType {
        ToolType::Active
    }
    
    fn capabilities(&self) -> Vec<ToolCapability> {
        vec![
            ToolCapability::PortScanning,
        ]
    }
    
    fn config(&self) -> &ToolConfig {
        &self.config
    }
    
    async fn is_available(&self) -> Result<bool> {
        match execute_command(
            "masscan",
            &["--version".to_string()],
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
            "masscan",
            &["--version".to_string()],
            None,
            Duration::from_secs(5),
            &HashMap::new(),
        ).await {
            Ok(result) => {
                if result.exit_code == 0 {
                    // Parse version from output
                    let version_line = result.stdout.lines().next().unwrap_or("");
                    if let Some(version) = version_line.split_whitespace().nth(1) {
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
        
        // Add target (IP address preferred for masscan)
        if let Some(ip) = &context.target.ip_address {
            args.push(ip.clone());
        } else {
            args.push(context.target.domain.clone());
        }
        
        // Add any custom arguments
        args.extend(context.args.clone());
        
        execute_command(
            "masscan",
            &args,
            self.config.working_dir.as_ref(),
            self.config.timeout,
            &context.env,
        ).await
    }
    
    async fn parse_output(&self, result: &ToolResult) -> Result<serde_json::Value> {
        if !result.success {
            return Err(anyhow!("Masscan execution failed: {}", result.stderr));
        }
        
        let mut open_ports = Vec::new();
        
        // Parse masscan output for open ports
        for line in result.stdout.lines() {
            if line.starts_with("Discovered open port") {
                // Format: "Discovered open port 80/tcp on 192.168.1.1"
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    let port_info = parts[3];
                    if let Some(port) = port_info.split('/').next() {
                        open_ports.push(port.to_string());
                    }
                }
            }
        }
        
        Ok(serde_json::json!({
            "tool": "masscan",
            "target": result.command,
            "open_ports": open_ports,
            "port_count": open_ports.len(),
            "execution_time_ms": result.execution_time_ms,
            "scan_type": "tcp_syn"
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
                "scan_type": "high_speed_tcp"
            })),
        })
    }
    
    fn supports_target(&self, _target: &Target) -> bool {
        // Masscan works best with IP addresses but can handle domains
        true
    }
    
    fn estimated_duration(&self, _target: &Target) -> Duration {
        // Masscan is designed to be fast
        Duration::from_secs(60)
    }
}

#[async_trait]
impl ActiveReconTool for MasscanTool {
    fn check_rate_limits(&self, target: &Target) -> Result<bool> {
        // Check port scanning rate limits - masscan can scan many ports quickly
        let rate_check = self.rate_limiter.check_rate_limit(
            target,
            RateLimitType::PortScan,
            65535.0, // Requesting to scan all ports
        )?;

        if !rate_check.allowed {
            tracing::warn!(
                "Rate limit exceeded for masscan on {}: {}",
                target.domain,
                rate_check.denial_reason.unwrap_or_else(|| "Unknown reason".to_string())
            );
        }

        Ok(rate_check.allowed)
    }
    
    fn get_scan_delay(&self, target: &Target) -> Duration {
        // Get recommended delay from rate limiter
        let base_delay = self.rate_limiter.get_scan_delay(target, RateLimitType::PortScan);
        
        // Masscan is designed for speed, so use a shorter minimum delay
        let min_delay = Duration::from_secs(30);
        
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
    async fn test_masscan_creation() {
        let tool = MasscanTool::new().await.unwrap();
        assert_eq!(tool.name(), "masscan");
        assert_eq!(tool.tool_type(), ToolType::Active);
        assert!(tool.capabilities().contains(&ToolCapability::PortScanning));
    }
    
    #[tokio::test]
    async fn test_masscan_supports_target() {
        let tool = MasscanTool::new().await.unwrap();
        let target = create_test_target();
        assert!(tool.supports_target(&target));
    }
    
    #[test]
    fn test_parse_output() {
        let tool = MasscanTool {
            config: ToolConfig {
                name: "masscan".to_string(),
                version: Some("1.3.2".to_string()),
                executable: PathBuf::from("masscan"),
                default_args: vec![],
                timeout: Duration::from_secs(180),
                max_retries: 1,
                working_dir: None,
                environment: HashMap::new(),
                available: true,
            },
            rate_limiter: RateLimitManager::new_disabled(),
        };
        
        let mock_output = r#"
Starting masscan 1.3.2 (http://bit.ly/14GZzcT) at 2024-01-01 12:00:00 GMT
Initiating SYN Stealth Scan
Scanning 1 hosts [65535 ports/host]
Discovered open port 80/tcp on 93.184.216.34
Discovered open port 443/tcp on 93.184.216.34
Discovered open port 22/tcp on 93.184.216.34
"#;
        
        let mock_result = ToolResult {
            tool_name: "masscan".to_string(),
            tool_version: Some("1.3.2".to_string()),
            exit_code: 0,
            stdout: mock_output.to_string(),
            stderr: "".to_string(),
            execution_time_ms: 30000,
            success: true,
            command: "masscan --rate 1000 -p 1-65535 --open 93.184.216.34".to_string(),
            working_dir: PathBuf::from("."),
            environment: HashMap::new(),
        };
        
        let rt = tokio::runtime::Runtime::new().unwrap();
        let parsed = rt.block_on(tool.parse_output(&mock_result)).unwrap();
        
        assert_eq!(parsed["tool"], "masscan");
        assert_eq!(parsed["port_count"], 3);
        assert_eq!(parsed["scan_type"], "tcp_syn");
        let ports = parsed["open_ports"].as_array().unwrap();
        assert!(ports.contains(&serde_json::Value::String("80".to_string())));
        assert!(ports.contains(&serde_json::Value::String("443".to_string())));
        assert!(ports.contains(&serde_json::Value::String("22".to_string())));
    }
}
