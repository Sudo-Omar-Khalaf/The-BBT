use anyhow::Result;
use async_trait::async_trait;
use std::time::Duration;

pub mod nmap;
pub mod masscan;
pub mod httpx;
pub mod nuclei;
pub mod nikto;

use crate::ingest::{ActiveReconTool, ReconTool, ToolCapability, ToolType};
use crate::models::Target;

/// Re-export active tools for easy access
pub use nmap::NmapTool;
pub use masscan::MasscanTool;
pub use httpx::HttpxTool;
pub use nuclei::NucleiTool;
pub use nikto::NiktoTool;

/// Create all available active tools
pub async fn create_active_tools() -> Result<Vec<Box<dyn ActiveReconTool>>> {
    let mut tools: Vec<Box<dyn ActiveReconTool>> = Vec::new();
    
    // Add tools that are available
    if let Ok(tool) = NmapTool::new().await {
        tools.push(Box::new(tool));
    }
    
    if let Ok(tool) = MasscanTool::new().await {
        tools.push(Box::new(tool));
    }
    
    if let Ok(tool) = HttpxTool::new().await {
        tools.push(Box::new(tool));
    }
    
    if let Ok(tool) = NucleiTool::new().await {
        tools.push(Box::new(tool));
    }
    
    if let Ok(tool) = NiktoTool::new().await {
        tools.push(Box::new(tool));
    }
    
    Ok(tools)
}

/// Get the default set of active tools for port scanning
pub async fn get_port_scanning_tools() -> Result<Vec<Box<dyn ActiveReconTool>>> {
    let all_tools = create_active_tools().await?;
    let port_tools = all_tools.into_iter()
        .filter(|tool| tool.capabilities().contains(&ToolCapability::PortScanning))
        .collect();
    
    Ok(port_tools)
}

/// Get active tools by capability
pub async fn get_tools_by_capability(capability: ToolCapability) -> Result<Vec<Box<dyn ActiveReconTool>>> {
    let all_tools = create_active_tools().await?;
    let filtered_tools = all_tools.into_iter()
        .filter(|tool| tool.capabilities().contains(&capability))
        .collect();
    
    Ok(filtered_tools)
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[tokio::test]
    async fn test_create_active_tools() {
        let tools = create_active_tools().await.unwrap();
        
        // Should have at least some tools (even if they're not actually installed)
        assert!(!tools.is_empty());
        
        // All tools should be active type
        for tool in &tools {
            assert_eq!(tool.tool_type(), ToolType::Active);
        }
    }
    
    #[tokio::test]
    async fn test_get_port_scanning_tools() {
        let tools = get_port_scanning_tools().await.unwrap();
        
        // All returned tools should support port scanning
        for tool in &tools {
            assert!(tool.capabilities().contains(&ToolCapability::PortScanning));
        }
    }
    
    #[tokio::test]
    async fn test_get_tools_by_capability() {
        let vuln_tools = get_tools_by_capability(ToolCapability::VulnerabilityScanning).await.unwrap();
        
        // All returned tools should support vulnerability scanning
        for tool in &vuln_tools {
            assert!(tool.capabilities().contains(&ToolCapability::VulnerabilityScanning));
        }
    }
}
