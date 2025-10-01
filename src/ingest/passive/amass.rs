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

/// Amass tool for comprehensive subdomain enumeration (passive mode)
pub struct AmassPassiveTool {
    config: ToolConfig,
}

impl AmassPassiveTool {
    /// Create a new Amass passive tool instance
    pub async fn new() -> Result<Self> {
        let config = ToolConfig {
            name: "amass".to_string(),
            version: None,
            executable: PathBuf::from("amass"),
            default_args: vec![
                "enum".to_string(),
                "-passive".to_string(),
                "-o".to_string(),
                "-".to_string(), // Output to stdout
            ],
            timeout: Duration::from_secs(300), // Amass can take longer
            max_retries: 2,
            working_dir: None,
            environment: HashMap::new(),
            available: false,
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
impl ReconTool for AmassPassiveTool {
    fn name(&self) -> &str {
        &self.config.name
    }
    
    fn tool_type(&self) -> ToolType {
        ToolType::Passive
    }
    
    fn capabilities(&self) -> Vec<ToolCapability> {
        vec![
            ToolCapability::SubdomainEnumeration,
            ToolCapability::DnsAnalysis,
            ToolCapability::CertificateAnalysis,
        ]
    }
    
    fn config(&self) -> &ToolConfig {
        &self.config
    }
    
    async fn is_available(&self) -> Result<bool> {
        match execute_command(
            "amass",
            &["-h".to_string()],
            None,
            Duration::from_secs(10),
            &HashMap::new(),
        ).await {
            Ok(result) => Ok(result.exit_code == 0),
            Err(_) => Ok(false),
        }
    }
    
    async fn get_version(&self) -> Result<Option<String>> {
        match execute_command(
            "amass",
            &["-version".to_string()],
            None,
            Duration::from_secs(5),
            &HashMap::new(),
        ).await {
            Ok(result) => {
                if result.exit_code == 0 {
                    // Parse version from output
                    let version_line = result.stdout.lines().next().unwrap_or("");
                    Ok(Some(version_line.to_string()))
                } else {
                    Ok(None)
                }
            }
            Err(_) => Ok(None),
        }
    }
    
    async fn execute(&self, context: &ToolContext) -> Result<ToolResult> {
        let mut args = self.config.default_args.clone();
        
        // Add domain argument
        args.push("-d".to_string());
        args.push(context.target.domain.clone());
        
        // Add any custom arguments
        args.extend(context.args.clone());
        
        execute_command(
            "amass",
            &args,
            self.config.working_dir.as_ref(),
            self.config.timeout,
            &context.env,
        ).await
    }
    
    async fn parse_output(&self, result: &ToolResult) -> Result<serde_json::Value> {
        if !result.success {
            return Err(anyhow!("Amass execution failed: {}", result.stderr));
        }
        
        let subdomains: Vec<String> = result.stdout
            .lines()
            .map(|line| line.trim())
            .filter(|line| !line.is_empty())
            .map(|line| line.to_string())
            .collect();
        
        Ok(serde_json::json!({
            "tool": "amass",
            "target": result.command,
            "subdomains": subdomains,
            "count": subdomains.len(),
            "execution_time_ms": result.execution_time_ms,
            "mode": "passive"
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
                "mode": "passive"
            })),
        })
    }
    
    fn supports_target(&self, _target: &Target) -> bool {
        true
    }
    
    fn estimated_duration(&self, _target: &Target) -> Duration {
        // Amass passive can take longer due to comprehensive enumeration
        Duration::from_secs(120)
    }
}

#[async_trait]
impl PassiveReconTool for AmassPassiveTool {}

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
    async fn test_amass_creation() {
        let tool = AmassPassiveTool::new().await.unwrap();
        assert_eq!(tool.name(), "amass");
        assert_eq!(tool.tool_type(), ToolType::Passive);
        assert!(tool.capabilities().contains(&ToolCapability::SubdomainEnumeration));
        assert!(tool.capabilities().contains(&ToolCapability::CertificateAnalysis));
    }
    
    #[tokio::test]
    async fn test_amass_supports_target() {
        let tool = AmassPassiveTool::new().await.unwrap();
        let target = create_test_target();
        assert!(tool.supports_target(&target));
    }
    
    #[test]
    fn test_estimated_duration() {
        let tool = AmassPassiveTool {
            config: ToolConfig {
                name: "amass".to_string(),
                version: None,
                executable: PathBuf::from("amass"),
                default_args: vec![],
                timeout: Duration::from_secs(300),
                max_retries: 2,
                working_dir: None,
                environment: HashMap::new(),
                available: true,
            },
        };
        
        let target = create_test_target();
        let duration = tool.estimated_duration(&target);
        assert_eq!(duration, Duration::from_secs(120));
    }
}
