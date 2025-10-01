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

/// crt.sh tool for certificate transparency log analysis (curl-based implementation)
pub struct CrtshTool {
    config: ToolConfig,
}

impl CrtshTool {
    /// Create a new crt.sh tool instance
    pub async fn new() -> Result<Self> {
        let config = ToolConfig {
            name: "crtsh".to_string(),
            version: None,
            executable: PathBuf::from("curl"),
            default_args: vec![
                "-s".to_string(), // Silent mode
                "--connect-timeout".to_string(),
                "10".to_string(),
                "--max-time".to_string(),
                "30".to_string(),
            ],
            timeout: Duration::from_secs(45),
            max_retries: 3, // Higher retries for network requests
            working_dir: None,
            environment: HashMap::new(),
            available: false, // Will be set by is_available check
        };
        
        let mut tool = Self { config };
        
        // Check availability (curl is required for crt.sh queries)
        tool.config.available = tool.is_available().await.unwrap_or(false);
        if tool.config.available {
            tool.config.version = tool.get_version().await.unwrap_or(None);
        }
        
        Ok(tool)
    }
}

#[async_trait]
impl ReconTool for CrtshTool {
    fn name(&self) -> &str {
        &self.config.name
    }
    
    fn tool_type(&self) -> ToolType {
        ToolType::Passive
    }
    
    fn capabilities(&self) -> Vec<ToolCapability> {
        vec![
            ToolCapability::SubdomainEnumeration,
            ToolCapability::CertificateAnalysis,
        ]
    }
    
    fn config(&self) -> &ToolConfig {
        &self.config
    }
    
    async fn is_available(&self) -> Result<bool> {
        match execute_command(
            "curl",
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
            "curl",
            &["--version".to_string()],
            None,
            Duration::from_secs(5),
            &HashMap::new(),
        ).await {
            Ok(result) => {
                if result.exit_code == 0 {
                    // Parse curl version from first line
                    let version_line = result.stdout.lines().next().unwrap_or("");
                    if let Some(version) = version_line.split_whitespace().nth(1) {
                        Ok(Some(format!("curl {}", version)))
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
        
        // Add crt.sh URL with domain parameter
        let url = format!(
            "https://crt.sh/?q=%.{}&output=json",
            context.target.domain
        );
        args.push(url);
        
        // Add any custom arguments
        args.extend(context.args.clone());
        
        execute_command(
            "curl",
            &args,
            self.config.working_dir.as_ref(),
            self.config.timeout,
            &context.env,
        ).await
    }
    
    async fn parse_output(&self, result: &ToolResult) -> Result<serde_json::Value> {
        if !result.success {
            return Err(anyhow!("crt.sh query failed: {}", result.stderr));
        }
        
        // Parse JSON response from crt.sh API
        let certificates: Result<Vec<serde_json::Value>, _> = serde_json::from_str(&result.stdout);
        
        let mut unique_subdomains = std::collections::HashSet::new();
        
        match certificates {
            Ok(certs) => {
                for cert in certs {
                    // Extract common_name and name_value fields
                    if let Some(common_name) = cert.get("common_name").and_then(|v| v.as_str()) {
                        if !common_name.is_empty() && common_name.contains('.') {
                            unique_subdomains.insert(common_name.to_string());
                        }
                    }
                    
                    if let Some(name_value) = cert.get("name_value").and_then(|v| v.as_str()) {
                        // name_value can contain multiple domains separated by newlines
                        for domain in name_value.lines() {
                            let domain = domain.trim();
                            if !domain.is_empty() && domain.contains('.') && !domain.starts_with('*') {
                                unique_subdomains.insert(domain.to_string());
                            }
                        }
                    }
                }
            }
            Err(e) => {
                return Err(anyhow!("Failed to parse crt.sh JSON response: {}", e));
            }
        }
        
        let subdomains: Vec<String> = unique_subdomains.into_iter().collect();
        
        Ok(serde_json::json!({
            "tool": "crtsh",
            "target": result.command,
            "subdomains": subdomains,
            "count": subdomains.len(),
            "execution_time_ms": result.execution_time_ms,
            "source": "certificate_transparency_logs"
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
                "data_source": "certificate_transparency_logs",
                "url": "https://crt.sh"
            })),
        })
    }
    
    fn supports_target(&self, _target: &Target) -> bool {
        // crt.sh works with any domain
        true
    }
    
    fn estimated_duration(&self, _target: &Target) -> Duration {
        // Network API call, can vary but usually reasonable
        Duration::from_secs(30)
    }
}

#[async_trait]
impl PassiveReconTool for CrtshTool {}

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
    async fn test_crtsh_creation() {
        let tool = CrtshTool::new().await.unwrap();
        assert_eq!(tool.name(), "crtsh");
        assert_eq!(tool.tool_type(), ToolType::Passive);
        assert!(tool.capabilities().contains(&ToolCapability::SubdomainEnumeration));
        assert!(tool.capabilities().contains(&ToolCapability::CertificateAnalysis));
    }
    
    #[tokio::test]
    async fn test_crtsh_supports_target() {
        let tool = CrtshTool::new().await.unwrap();
        let target = create_test_target();
        assert!(tool.supports_target(&target));
    }
    
    #[test]
    fn test_parse_output() {
        let tool = CrtshTool {
            config: ToolConfig {
                name: "crtsh".to_string(),
                version: Some("curl 7.68.0".to_string()),
                executable: PathBuf::from("curl"),
                default_args: vec![],
                timeout: Duration::from_secs(45),
                max_retries: 3,
                working_dir: None,
                environment: HashMap::new(),
                available: true,
            },
        };
        
        // Mock crt.sh JSON response
        let mock_json = r#"[
            {"common_name": "example.com", "name_value": "example.com"},
            {"common_name": "api.example.com", "name_value": "api.example.com\nwww.example.com"},
            {"common_name": "*.example.com", "name_value": "test.example.com"}
        ]"#;
        
        let mock_result = ToolResult {
            tool_name: "crtsh".to_string(),
            tool_version: Some("curl 7.68.0".to_string()),
            exit_code: 0,
            stdout: mock_json.to_string(),
            stderr: "".to_string(),
            execution_time_ms: 2500,
            success: true,
            command: "curl -s https://crt.sh/?q=%.example.com&output=json".to_string(),
            working_dir: PathBuf::from("."),
            environment: HashMap::new(),
        };
        
        let rt = tokio::runtime::Runtime::new().unwrap();
        let parsed = rt.block_on(tool.parse_output(&mock_result)).unwrap();
        
        assert_eq!(parsed["tool"], "crtsh");
        assert_eq!(parsed["source"], "certificate_transparency_logs");
        assert!(parsed["count"].as_u64().unwrap() >= 3); // Should have at least 3 unique domains
        let subdomains = parsed["subdomains"].as_array().unwrap();
        
        // Should contain various domains from the mock response
        let subdomain_strings: Vec<String> = subdomains.iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert!(subdomain_strings.contains(&"example.com".to_string()));
        assert!(subdomain_strings.contains(&"api.example.com".to_string()));
    }
}
