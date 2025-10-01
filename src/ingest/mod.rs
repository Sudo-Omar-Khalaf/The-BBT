use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use uuid::Uuid;

pub mod passive;
pub mod active;

use crate::models::{Target, Snapshot};

/// Tool execution result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolResult {
    /// Tool name
    pub tool_name: String,
    /// Tool version
    pub tool_version: Option<String>,
    /// Exit code
    pub exit_code: i32,
    /// Standard output
    pub stdout: String,
    /// Standard error
    pub stderr: String,
    /// Execution time in milliseconds
    pub execution_time_ms: u64,
    /// Whether execution was successful
    pub success: bool,
    /// Raw command that was executed
    pub command: String,
    /// Working directory
    pub working_dir: PathBuf,
    /// Environment variables used
    pub environment: HashMap<String, String>,
}

/// Tool configuration and metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolConfig {
    /// Tool name
    pub name: String,
    /// Tool version (if available)
    pub version: Option<String>,
    /// Executable path
    pub executable: PathBuf,
    /// Default arguments
    pub default_args: Vec<String>,
    /// Timeout for execution
    pub timeout: Duration,
    /// Maximum retries on failure
    pub max_retries: u32,
    /// Working directory
    pub working_dir: Option<PathBuf>,
    /// Environment variables
    pub environment: HashMap<String, String>,
    /// Whether tool is available
    pub available: bool,
}

/// Tool execution context
#[derive(Debug, Clone)]
pub struct ToolContext {
    /// Target being scanned
    pub target: Target,
    /// Execution ID for grouping related runs
    pub execution_id: Uuid,
    /// Custom arguments for this execution
    pub args: Vec<String>,
    /// Custom environment variables
    pub env: HashMap<String, String>,
    /// Output directory for artifacts
    pub output_dir: PathBuf,
}

/// Tool capability categories
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ToolCapability {
    /// Subdomain enumeration
    SubdomainEnumeration,
    /// Port scanning
    PortScanning,
    /// Service detection
    ServiceDetection,
    /// HTTP probing
    HttpProbing,
    /// Directory/content discovery
    ContentDiscovery,
    /// Certificate analysis
    CertificateAnalysis,
    /// DNS analysis
    DnsAnalysis,
    /// Technology detection
    TechnologyDetection,
    /// Screenshot capture
    Screenshot,
    /// Vulnerability scanning
    VulnerabilityScanning,
    /// Custom capability
    Custom(String),
}

/// Tool type classification
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolType {
    /// Passive reconnaissance (no direct contact with target)
    Passive,
    /// Active reconnaissance (direct contact with target)
    Active,
}

/// Base trait for all reconnaissance tools
#[async_trait]
pub trait ReconTool: Send + Sync {
    /// Get tool name
    fn name(&self) -> &str;
    
    /// Get tool type (passive/active)
    fn tool_type(&self) -> ToolType;
    
    /// Get tool capabilities
    fn capabilities(&self) -> Vec<ToolCapability>;
    
    /// Get tool configuration
    fn config(&self) -> &ToolConfig;
    
    /// Check if tool is available and working
    async fn is_available(&self) -> Result<bool>;
    
    /// Get tool version
    async fn get_version(&self) -> Result<Option<String>>;
    
    /// Execute tool with given context
    async fn execute(&self, context: &ToolContext) -> Result<ToolResult>;
    
    /// Parse tool output into structured data
    async fn parse_output(&self, result: &ToolResult) -> Result<serde_json::Value>;
    
    /// Convert parsed output to snapshot
    async fn to_snapshot(&self, context: &ToolContext, parsed_data: serde_json::Value) -> Result<Snapshot>;
    
    /// Validate target compatibility
    fn supports_target(&self, target: &Target) -> bool;
    
    /// Get estimated execution time
    fn estimated_duration(&self, target: &Target) -> Duration;
}

/// Trait for passive reconnaissance tools
#[async_trait]
pub trait PassiveReconTool: ReconTool {
    /// Execute passive reconnaissance
    async fn passive_scan(&self, context: &ToolContext) -> Result<ToolResult> {
        self.execute(context).await
    }
}

/// Trait for active reconnaissance tools
#[async_trait]
pub trait ActiveReconTool: ReconTool {
    /// Execute active reconnaissance
    async fn active_scan(&self, context: &ToolContext) -> Result<ToolResult> {
        self.execute(context).await
    }
    
    /// Check if scan is within allowed rate limits
    fn check_rate_limits(&self, target: &Target) -> Result<bool>;
    
    /// Get minimum delay between scans for this target
    fn get_scan_delay(&self, target: &Target) -> Duration;
}

/// Tool manager for orchestrating multiple tools
pub struct ToolManager {
    passive_tools: HashMap<String, Box<dyn PassiveReconTool>>,
    active_tools: HashMap<String, Box<dyn ActiveReconTool>>,
    tool_configs: HashMap<String, ToolConfig>,
}

impl ToolManager {
    /// Create a new tool manager
    pub fn new() -> Self {
        Self {
            passive_tools: HashMap::new(),
            active_tools: HashMap::new(),
            tool_configs: HashMap::new(),
        }
    }
    
    /// Register a passive tool
    pub fn register_passive_tool(&mut self, tool: Box<dyn PassiveReconTool>) {
        let name = tool.name().to_string();
        self.tool_configs.insert(name.clone(), tool.config().clone());
        self.passive_tools.insert(name, tool);
    }
    
    /// Register an active tool
    pub fn register_active_tool(&mut self, tool: Box<dyn ActiveReconTool>) {
        let name = tool.name().to_string();
        self.tool_configs.insert(name.clone(), tool.config().clone());
        self.active_tools.insert(name, tool);
    }
    
    /// Get available passive tools
    pub async fn get_available_passive_tools(&self) -> Result<Vec<String>> {
        let mut available = Vec::new();
        
        for (name, tool) in &self.passive_tools {
            if tool.is_available().await? {
                available.push(name.clone());
            }
        }
        
        Ok(available)
    }
    
    /// Get available active tools
    pub async fn get_available_active_tools(&self) -> Result<Vec<String>> {
        let mut available = Vec::new();
        
        for (name, tool) in &self.active_tools {
            if tool.is_available().await? {
                available.push(name.clone());
            }
        }
        
        Ok(available)
    }
    
    /// Execute passive reconnaissance for a target
    pub async fn run_passive_scan(
        &self,
        target: &Target,
        tool_names: Option<Vec<String>>,
    ) -> Result<Vec<(String, ToolResult)>> {
        let tools_to_run = if let Some(names) = tool_names {
            names
        } else {
            self.get_available_passive_tools().await?
        };
        
        let execution_id = Uuid::new_v4();
        let mut results = Vec::new();
        
        for tool_name in tools_to_run {
            if let Some(tool) = self.passive_tools.get(&tool_name) {
                if tool.supports_target(target) {
                    let context = ToolContext {
                        target: target.clone(),
                        execution_id,
                        args: vec![],
                        env: HashMap::new(),
                        output_dir: PathBuf::from("/tmp/recon"), // TODO: Configure properly
                    };
                    
                    match tool.execute(&context).await {
                        Ok(result) => results.push((tool_name, result)),
                        Err(e) => tracing::error!("Tool {} failed: {}", tool_name, e),
                    }
                }
            }
        }
        
        Ok(results)
    }
    
    /// Execute active reconnaissance for a target
    pub async fn run_active_scan(
        &self,
        target: &Target,
        tool_names: Option<Vec<String>>,
    ) -> Result<Vec<(String, ToolResult)>> {
        let tools_to_run = if let Some(names) = tool_names {
            names
        } else {
            self.get_available_active_tools().await?
        };
        
        let execution_id = Uuid::new_v4();
        let mut results = Vec::new();
        
        for tool_name in tools_to_run {
            if let Some(tool) = self.active_tools.get(&tool_name) {
                if tool.supports_target(target) && tool.check_rate_limits(target)? {
                    let context = ToolContext {
                        target: target.clone(),
                        execution_id,
                        args: vec![],
                        env: HashMap::new(),
                        output_dir: PathBuf::from("/tmp/recon"), // TODO: Configure properly
                    };
                    
                    match tool.execute(&context).await {
                        Ok(result) => results.push((tool_name, result)),
                        Err(e) => tracing::error!("Tool {} failed: {}", tool_name, e),
                    }
                    
                    // Respect rate limiting
                    let delay = tool.get_scan_delay(target);
                    if delay > Duration::from_secs(0) {
                        tokio::time::sleep(delay).await;
                    }
                }
            }
        }
        
        Ok(results)
    }
    
    /// Get tools by capability
    pub fn get_tools_by_capability(&self, capability: ToolCapability) -> Vec<String> {
        let mut matching_tools = Vec::new();
        
        for (name, tool) in &self.passive_tools {
            if tool.capabilities().contains(&capability) {
                matching_tools.push(name.clone());
            }
        }
        
        for (name, tool) in &self.active_tools {
            if tool.capabilities().contains(&capability) {
                matching_tools.push(name.clone());
            }
        }
        
        matching_tools
    }
    
    /// Get all tool configurations
    pub fn get_all_configs(&self) -> &HashMap<String, ToolConfig> {
        &self.tool_configs
    }
    
    /// Check tool health
    pub async fn check_tool_health(&self) -> Result<ToolHealthReport> {
        let mut report = ToolHealthReport {
            total_tools: 0,
            available_tools: 0,
            unavailable_tools: Vec::new(),
            tool_details: HashMap::new(),
        };
        
        // Check passive tools
        for (name, tool) in &self.passive_tools {
            report.total_tools += 1;
            
            let is_available = tool.is_available().await.unwrap_or(false);
            let version = tool.get_version().await.unwrap_or(None);
            
            if is_available {
                report.available_tools += 1;
            } else {
                report.unavailable_tools.push(name.clone());
            }
            
            report.tool_details.insert(name.clone(), ToolHealthDetail {
                available: is_available,
                version,
                tool_type: tool.tool_type(),
                capabilities: tool.capabilities(),
                last_check: Utc::now(),
            });
        }
        
        // Check active tools
        for (name, tool) in &self.active_tools {
            report.total_tools += 1;
            
            let is_available = tool.is_available().await.unwrap_or(false);
            let version = tool.get_version().await.unwrap_or(None);
            
            if is_available {
                report.available_tools += 1;
            } else {
                report.unavailable_tools.push(name.clone());
            }
            
            report.tool_details.insert(name.clone(), ToolHealthDetail {
                available: is_available,
                version,
                tool_type: tool.tool_type(),
                capabilities: tool.capabilities(),
                last_check: Utc::now(),
            });
        }
        
        Ok(report)
    }
}

impl Default for ToolManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Tool health report
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolHealthReport {
    pub total_tools: u32,
    pub available_tools: u32,
    pub unavailable_tools: Vec<String>,
    pub tool_details: HashMap<String, ToolHealthDetail>,
}

/// Individual tool health details
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolHealthDetail {
    pub available: bool,
    pub version: Option<String>,
    pub tool_type: ToolType,
    pub capabilities: Vec<ToolCapability>,
    pub last_check: DateTime<Utc>,
}

/// Execute a shell command with timeout and capture output
pub async fn execute_command(
    command: &str,
    args: &[String],
    working_dir: Option<&PathBuf>,
    timeout: Duration,
    env: &HashMap<String, String>,
) -> Result<ToolResult> {
    use tokio::process::Command;
    use std::process::Stdio;
    
    let start_time = std::time::Instant::now();
    
    let mut cmd = Command::new(command);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    
    if let Some(dir) = working_dir {
        cmd.current_dir(dir);
    }
    
    for (key, value) in env {
        cmd.env(key, value);
    }
    
    let child = cmd.spawn()?;
    
    let output = tokio::time::timeout(timeout, child.wait_with_output()).await??;
    
    let execution_time_ms = start_time.elapsed().as_millis() as u64;
    
    Ok(ToolResult {
        tool_name: command.to_string(),
        tool_version: None,
        exit_code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        execution_time_ms,
        success: output.status.success(),
        command: format!("{} {}", command, args.join(" ")),
        working_dir: working_dir.cloned().unwrap_or_else(|| PathBuf::from(".")),
        environment: env.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Priority, TargetStatus, ConsentScope};
    
    // Mock tool for testing
    struct MockTool {
        name: String,
        config: ToolConfig,
        available: bool,
    }
    
    impl MockTool {
        fn new(name: &str, available: bool) -> Self {
            Self {
                name: name.to_string(),
                config: ToolConfig {
                    name: name.to_string(),
                    version: Some("1.0.0".to_string()),
                    executable: PathBuf::from(name),
                    default_args: vec![],
                    timeout: Duration::from_secs(30),
                    max_retries: 3,
                    working_dir: None,
                    environment: HashMap::new(),
                    available,
                },
                available,
            }
        }
    }
    
    #[async_trait]
    impl ReconTool for MockTool {
        fn name(&self) -> &str {
            &self.name
        }
        
        fn tool_type(&self) -> ToolType {
            ToolType::Passive
        }
        
        fn capabilities(&self) -> Vec<ToolCapability> {
            vec![ToolCapability::SubdomainEnumeration]
        }
        
        fn config(&self) -> &ToolConfig {
            &self.config
        }
        
        async fn is_available(&self) -> Result<bool> {
            Ok(self.available)
        }
        
        async fn get_version(&self) -> Result<Option<String>> {
            Ok(Some("1.0.0".to_string()))
        }
        
        async fn execute(&self, _context: &ToolContext) -> Result<ToolResult> {
            Ok(ToolResult {
                tool_name: self.name.clone(),
                tool_version: Some("1.0.0".to_string()),
                exit_code: 0,
                stdout: "mock output".to_string(),
                stderr: "".to_string(),
                execution_time_ms: 100,
                success: true,
                command: self.name.clone(),
                working_dir: PathBuf::from("."),
                environment: HashMap::new(),
            })
        }
        
        async fn parse_output(&self, _result: &ToolResult) -> Result<serde_json::Value> {
            Ok(serde_json::json!({"mock": "data"}))
        }
        
        async fn to_snapshot(&self, context: &ToolContext, parsed_data: serde_json::Value) -> Result<Snapshot> {
            Ok(Snapshot {
                id: Uuid::new_v4(),
                target_id: context.target.id,
                tool_name: self.name.clone(),
                tool_version: Some("1.0.0".to_string()),
                execution_id: context.execution_id,
                content_hash: "mock_hash".to_string(),
                raw_output_path: None,
                parsed_data: Some(parsed_data.clone()),
                data: parsed_data,
                exit_code: Some(0),
                execution_time_ms: 100,
                created_at: Utc::now(),
                metadata: Some(serde_json::json!({})),
            })
        }
        
        fn supports_target(&self, _target: &Target) -> bool {
            true
        }
        
        fn estimated_duration(&self, _target: &Target) -> Duration {
            Duration::from_secs(30)
        }
    }
    
    #[async_trait]
    impl PassiveReconTool for MockTool {}
    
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
    async fn test_tool_manager_registration() {
        let mut manager = ToolManager::new();
        let mock_tool = MockTool::new("subfinder", true);
        
        manager.register_passive_tool(Box::new(mock_tool));
        
        let available_tools = manager.get_available_passive_tools().await.unwrap();
        assert_eq!(available_tools.len(), 1);
        assert_eq!(available_tools[0], "subfinder");
    }
    
    #[tokio::test]
    async fn test_tool_execution() {
        let mut manager = ToolManager::new();
        let mock_tool = MockTool::new("subfinder", true);
        
        manager.register_passive_tool(Box::new(mock_tool));
        
        let target = create_test_target();
        let results = manager.run_passive_scan(&target, None).await.unwrap();
        
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, "subfinder");
        assert!(results[0].1.success);
    }
    
    #[tokio::test]
    async fn test_tool_health_check() {
        let mut manager = ToolManager::new();
        let available_tool = MockTool::new("subfinder", true);
        let unavailable_tool = MockTool::new("amass", false);
        
        manager.register_passive_tool(Box::new(available_tool));
        manager.register_passive_tool(Box::new(unavailable_tool));
        
        let health_report = manager.check_tool_health().await.unwrap();
        
        assert_eq!(health_report.total_tools, 2);
        assert_eq!(health_report.available_tools, 1);
        assert_eq!(health_report.unavailable_tools.len(), 1);
        assert_eq!(health_report.unavailable_tools[0], "amass");
    }
    
    #[tokio::test]
    async fn test_capability_filtering() {
        let mut manager = ToolManager::new();
        let mock_tool = MockTool::new("subfinder", true);
        
        manager.register_passive_tool(Box::new(mock_tool));
        
        let tools = manager.get_tools_by_capability(ToolCapability::SubdomainEnumeration);
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0], "subfinder");
        
        let empty_tools = manager.get_tools_by_capability(ToolCapability::PortScanning);
        assert_eq!(empty_tools.len(), 0);
    }
}
