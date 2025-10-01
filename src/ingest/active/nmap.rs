use anyhow::{Result, anyhow};
use async_trait::async_trait;
use chrono::Utc;
use serde_json;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use uuid::Uuid;
use tracing;

use crate::core::rate_limit::{RateLimitManager, RateLimitType, RateLimitConfig};
use crate::ingest::{
    execute_command, ActiveReconTool, ReconTool, ToolCapability, ToolConfig, ToolContext,
    ToolResult, ToolType,
};
use crate::models::{Snapshot, Target};

/// Nmap tool for network discovery and port scanning
pub struct NmapTool {
    config: ToolConfig,
    rate_limiter: RateLimitManager,
}

impl NmapTool {
    /// Create a new Nmap tool instance
    pub async fn new() -> Result<Self> {
        let config = ToolConfig {
            name: "nmap".to_string(),
            version: None,
            executable: PathBuf::from("nmap"),
            default_args: vec![
                "-sS".to_string(),    // SYN scan
                "-T4".to_string(),    // Timing template (aggressive)
                "-Pn".to_string(),    // Skip ping probe (assume host is up)
                "--open".to_string(), // Show only open ports
                "-oN".to_string(),    // Normal output format
                "-".to_string(),      // Output to stdout
            ],
            timeout: Duration::from_secs(300), // Nmap can take time
            max_retries: 1,
            working_dir: None,
            environment: HashMap::new(),
            available: false,
        };
        
        // Create production rate limiter for active scanning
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
impl ReconTool for NmapTool {
    fn name(&self) -> &str {
        &self.config.name
    }
    
    fn tool_type(&self) -> ToolType {
        ToolType::Active
    }
    
    fn capabilities(&self) -> Vec<ToolCapability> {
        vec![
            ToolCapability::PortScanning,
            ToolCapability::ServiceDetection,
        ]
    }
    
    fn config(&self) -> &ToolConfig {
        &self.config
    }
    
    async fn is_available(&self) -> Result<bool> {
        match execute_command(
            "nmap",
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
            "nmap",
            &["--version".to_string()],
            None,
            Duration::from_secs(5),
            &HashMap::new(),
        ).await {
            Ok(result) => {
                if result.exit_code == 0 {
                    // Parse version from first line
                    let version_line = result.stdout.lines().next().unwrap_or("");
                    if let Some(version) = version_line.split_whitespace().nth(2) {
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
        
        // Add target (domain or IP)
        if let Some(ip) = &context.target.ip_address {
            args.push(ip.clone());
        } else {
            args.push(context.target.domain.clone());
        }
        
        // Add any custom arguments
        args.extend(context.args.clone());
        
        execute_command(
            "nmap",
            &args,
            self.config.working_dir.as_ref(),
            self.config.timeout,
            &context.env,
        ).await
    }
    
    async fn parse_output(&self, result: &ToolResult) -> Result<serde_json::Value> {
        if !result.success {
            return Err(anyhow!("Nmap execution failed: {}", result.stderr));
        }
        
        let mut open_ports = Vec::new();
        let mut services = Vec::new();
        
        // Parse nmap output for open ports
        for line in result.stdout.lines() {
            if line.contains("/tcp") && line.contains("open") {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 {
                    let port = parts[0].replace("/tcp", "");
                    let service = parts[2];
                    
                    open_ports.push(port.clone());
                    services.push(serde_json::json!({
                        "port": port,
                        "service": service,
                        "protocol": "tcp"
                    }));
                }
            }
        }
        
        Ok(serde_json::json!({
            "tool": "nmap",
            "target": result.command,
            "open_ports": open_ports,
            "services": services,
            "port_count": open_ports.len(),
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
                "scan_type": "tcp_syn"
            })),
        })
    }
    
    fn supports_target(&self, _target: &Target) -> bool {
        // Nmap supports any target with domain or IP
        true
    }
    
    fn estimated_duration(&self, _target: &Target) -> Duration {
        // Nmap can take significant time depending on target size
        Duration::from_secs(120)
    }
}

#[async_trait]
impl ActiveReconTool for NmapTool {
    fn check_rate_limits(&self, target: &Target) -> Result<bool> {
        // Check port scanning rate limits (100 ports/sec per FR-016)
        let rate_check = self.rate_limiter.check_rate_limit(
            target,
            RateLimitType::PortScan,
            1000.0, // Requesting to scan 1000 ports
        )?;

        if !rate_check.allowed {
            tracing::warn!(
                "Rate limit exceeded for nmap on {}: {}",
                target.domain,
                rate_check.denial_reason.unwrap_or_else(|| "Unknown reason".to_string())
            );
        }

        Ok(rate_check.allowed)
    }
    
    fn get_scan_delay(&self, target: &Target) -> Duration {
        // Get recommended delay from rate limiter
        let base_delay = self.rate_limiter.get_scan_delay(target, RateLimitType::PortScan);
        
        // Ensure minimum conservative delay for active scanning
        let min_delay = Duration::from_secs(60);
        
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
            consent_scope: ConsentScope::Active, // Active scanning requires consent
            created_at: now,
            updated_at: now,
            last_scan_at: None,
            scan_interval_hours: 24,
            metadata: None,
        }
    }
    
    #[tokio::test]
    async fn test_nmap_creation() {
        let tool = NmapTool::new().await.unwrap();
        assert_eq!(tool.name(), "nmap");
        assert_eq!(tool.tool_type(), ToolType::Active);
        assert!(tool.capabilities().contains(&ToolCapability::PortScanning));
        assert!(tool.capabilities().contains(&ToolCapability::ServiceDetection));
    }
    
    #[tokio::test]
    async fn test_nmap_supports_target() {
        let tool = NmapTool::new().await.unwrap();
        let target = create_test_target();
        assert!(tool.supports_target(&target));
    }
    
    #[tokio::test]
    async fn test_nmap_rate_limits() {
        let tool = NmapTool::new().await.unwrap();
        let target = create_test_target();
        assert!(tool.check_rate_limits(&target).unwrap());
        
        let delay = tool.get_scan_delay(&target);
        assert!(delay >= Duration::from_secs(60));
    }
    
    #[test]
    fn test_parse_output() {
        let tool = NmapTool {
            config: ToolConfig {
                name: "nmap".to_string(),
                version: Some("7.80".to_string()),
                executable: PathBuf::from("nmap"),
                default_args: vec![],
                timeout: Duration::from_secs(300),
                max_retries: 1,
                working_dir: None,
                environment: HashMap::new(),
                available: true,
            },
            rate_limiter: RateLimitManager::new_disabled(),
        };
        
        let mock_output = r#"
Nmap scan report for example.com (93.184.216.34)
Host is up (0.12s latency).

PORT     STATE SERVICE
22/tcp   open  ssh
80/tcp   open  http
443/tcp  open  https
8080/tcp open  http-proxy
"#;
        
        let mock_result = ToolResult {
            tool_name: "nmap".to_string(),
            tool_version: Some("7.80".to_string()),
            exit_code: 0,
            stdout: mock_output.to_string(),
            stderr: "".to_string(),
            execution_time_ms: 5000,
            success: true,
            command: "nmap -sS -T4 -Pn --open example.com".to_string(),
            working_dir: PathBuf::from("."),
            environment: HashMap::new(),
        };
        
        let rt = tokio::runtime::Runtime::new().unwrap();
        let parsed = rt.block_on(tool.parse_output(&mock_result)).unwrap();
        
        assert_eq!(parsed["tool"], "nmap");
        assert_eq!(parsed["port_count"], 4);
        let ports = parsed["open_ports"].as_array().unwrap();
        assert!(ports.contains(&serde_json::Value::String("22".to_string())));
        assert!(ports.contains(&serde_json::Value::String("80".to_string())));
        assert!(ports.contains(&serde_json::Value::String("443".to_string())));
    }
}
