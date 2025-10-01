use anyhow::{Result, anyhow};
use async_trait::async_trait;
use chrono::Utc;
use serde_json;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use uuid::Uuid;

use crate::ingest::{
    execute_command, PassiveReconTool, ReconTool, ToolCapability, ToolConfig, ToolContext,
    ToolResult, ToolType,
};
use crate::models::{Snapshot, Target};

/// Chaos tool for subdomain enumeration using ProjectDiscovery's chaos API
pub struct ChaosTool {
    config: ToolConfig,
}

impl ChaosTool {
    /// Create a new Chaos tool instance
    pub async fn new() -> Result<Self> {
        let config = ToolConfig {
            name: "chaos".to_string(),
            version: None,
            executable: PathBuf::from("chaos"),
            default_args: vec![
                "-d".to_string(),
                "-silent".to_string(), // Silent mode for clean output
            ],
            timeout: Duration::from_secs(60),
            max_retries: 2,
            working_dir: None,
            environment: HashMap::new(),
            available: false, // Will be set by is_available check
        };
        
        let mut tool = Self { config };
        
        // Check availability and get version
        tool.config.available = tool.is_available().await.unwrap_or(false);
        if tool.config.available {
            tool.config.version = tool.get_version().await.unwrap_or(None);
        }
        
        Ok(tool)
    }
}

#[async_trait]
impl ReconTool for ChaosTool {
    fn name(&self) -> &str {
        &self.config.name
    }
    
    fn tool_type(&self) -> ToolType {
        ToolType::Passive
    }
    
    fn capabilities(&self) -> Vec<ToolCapability> {
        vec![
            ToolCapability::SubdomainEnumeration,
        ]
    }
    
    fn config(&self) -> &ToolConfig {
        &self.config
    }
    
    async fn is_available(&self) -> Result<bool> {
        match execute_command(
            "chaos",
            &["-h".to_string()],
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
            "chaos",
            &["-version".to_string()],
            None,
            Duration::from_secs(5),
            &HashMap::new(),
        ).await {
            Ok(result) => {
                if result.exit_code == 0 {
                    // Parse version from output
                    let version_line = result.stdout.lines().next().unwrap_or("");
                    if !version_line.is_empty() {
                        Ok(Some(version_line.trim().to_string()))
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
        
        // Add domain argument (-d flag is already in default_args)
        args.push(context.target.domain.clone());
        
        // Add any custom arguments
        args.extend(context.args.clone());
        
        execute_command(
            "chaos",
            &args,
            self.config.working_dir.as_ref(),
            self.config.timeout,
            &context.env,
        ).await
    }
    
    async fn parse_output(&self, result: &ToolResult) -> Result<serde_json::Value> {
        if !result.success {
            return Err(anyhow!("Chaos execution failed: {}", result.stderr));
        }
        
        let subdomains: Vec<String> = result.stdout
            .lines()
            .map(|line| line.trim())
            .filter(|line| !line.is_empty())
            .map(|line| line.to_string())
            .collect();
        
        Ok(serde_json::json!({
            "tool": "chaos",
            "target": result.command,
            "subdomains": subdomains,
            "count": subdomains.len(),
            "execution_time_ms": result.execution_time_ms,
            "source": "projectdiscovery_chaos"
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
                "tool_type": "passive",
                "capabilities": self.capabilities(),
                "data_source": "projectdiscovery_chaos_api"
            })),
        })
    }
    
    fn supports_target(&self, _target: &Target) -> bool {
        // Chaos works with any domain
        true
    }
    
    fn estimated_duration(&self, _target: &Target) -> Duration {
        // Chaos is usually quite fast as it queries an API
        Duration::from_secs(15)
    }
}

#[async_trait]
impl PassiveReconTool for ChaosTool {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Priority, TargetStatus, ConsentScope};
    
    fn create_test_target() -> Target {
        let now = Utc::now();
        Target {
            id: Uuid::new_v4(),
            domain: "example.com".to_string(),
            ip_address: None,
            priority: Priority::Medium,
            status: TargetStatus::Active,
            consent_scope: ConsentScope::Passive,
            created_at: now,
            updated_at: now,
            last_scan_at: None,
            scan_interval_hours: 24,
            metadata: None,
        }
    }
    
    #[tokio::test]
    async fn test_chaos_creation() {
        let tool = ChaosTool::new().await.unwrap();
        assert_eq!(tool.name(), "chaos");
        assert_eq!(tool.tool_type(), ToolType::Passive);
        assert!(tool.capabilities().contains(&ToolCapability::SubdomainEnumeration));
    }
    
    #[tokio::test]
    async fn test_chaos_supports_target() {
        let tool = ChaosTool::new().await.unwrap();
        let target = create_test_target();
        assert!(tool.supports_target(&target));
    }
    
    #[test]
    fn test_parse_output() {
        let tool = ChaosTool {
            config: ToolConfig {
                name: "chaos".to_string(),
                version: Some("v1.0.0".to_string()),
                executable: PathBuf::from("chaos"),
                default_args: vec![],
                timeout: Duration::from_secs(60),
                max_retries: 2,
                working_dir: None,
                environment: HashMap::new(),
                available: true,
            },
        };
        
        let mock_result = ToolResult {
            tool_name: "chaos".to_string(),
            tool_version: Some("v1.0.0".to_string()),
            exit_code: 0,
            stdout: "admin.example.com\napi.example.com\nwww.example.com\n".to_string(),
            stderr: "".to_string(),
            execution_time_ms: 1200,
            success: true,
            command: "chaos -d -silent example.com".to_string(),
            working_dir: PathBuf::from("."),
            environment: HashMap::new(),
        };
        
        let rt = tokio::runtime::Runtime::new().unwrap();
        let parsed = rt.block_on(tool.parse_output(&mock_result)).unwrap();
        
        assert_eq!(parsed["tool"], "chaos");
        assert_eq!(parsed["count"], 3);
        assert_eq!(parsed["source"], "projectdiscovery_chaos");
        assert!(parsed["subdomains"].as_array().unwrap().len() == 3);
        assert!(parsed["subdomains"].as_array().unwrap().contains(&serde_json::Value::String("admin.example.com".to_string())));
    }
}
