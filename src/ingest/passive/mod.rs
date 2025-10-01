use anyhow::Result;
use async_trait::async_trait;
use std::time::Duration;

pub mod subfinder;
pub mod amass;
pub mod assetfinder;
pub mod chaos;
pub mod crtsh;

use crate::ingest::{PassiveReconTool, ReconTool, ToolCapability, ToolType};

/// Re-export passive tools for easy access
pub use subfinder::SubfinderTool;
pub use amass::AmassPassiveTool;
pub use assetfinder::AssetfinderTool;
pub use chaos::ChaosTool;
pub use crtsh::CrtshTool;

/// Create all available passive tools
pub async fn create_passive_tools() -> Result<Vec<Box<dyn PassiveReconTool>>> {
    let mut tools: Vec<Box<dyn PassiveReconTool>> = Vec::new();
    
    // Add tools that are available
    if let Ok(tool) = SubfinderTool::new().await {
        tools.push(Box::new(tool));
    }
    
    if let Ok(tool) = AmassPassiveTool::new().await {
        tools.push(Box::new(tool));
    }
    
    if let Ok(tool) = AssetfinderTool::new().await {
        tools.push(Box::new(tool));
    }
    
    if let Ok(tool) = ChaosTool::new().await {
        tools.push(Box::new(tool));
    }
    
    if let Ok(tool) = CrtshTool::new().await {
        tools.push(Box::new(tool));
    }
    
    Ok(tools)
}

/// Get the default set of passive tools for subdomain enumeration
pub async fn get_subdomain_tools() -> Result<Vec<Box<dyn PassiveReconTool>>> {
    let all_tools = create_passive_tools().await?;
    let subdomain_tools = all_tools.into_iter()
        .filter(|tool| tool.capabilities().contains(&ToolCapability::SubdomainEnumeration))
        .collect();
    
    Ok(subdomain_tools)
}

/// Get passive tools by capability
pub async fn get_tools_by_capability(capability: ToolCapability) -> Result<Vec<Box<dyn PassiveReconTool>>> {
    let all_tools = create_passive_tools().await?;
    let filtered_tools = all_tools.into_iter()
        .filter(|tool| tool.capabilities().contains(&capability))
        .collect();
    
    Ok(filtered_tools)
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[tokio::test]
    async fn test_create_passive_tools() {
        let tools = create_passive_tools().await.unwrap();
        
        // Should have at least some tools (even if they're not actually installed)
        assert!(!tools.is_empty());
        
        // All tools should be passive type
        for tool in &tools {
            assert_eq!(tool.tool_type(), ToolType::Passive);
        }
    }
    
    #[tokio::test]
    async fn test_get_subdomain_tools() {
        let tools = get_subdomain_tools().await.unwrap();
        
        // All returned tools should support subdomain enumeration
        for tool in &tools {
            assert!(tool.capabilities().contains(&ToolCapability::SubdomainEnumeration));
        }
    }
    
    #[tokio::test]
    async fn test_get_tools_by_capability() {
        let dns_tools = get_tools_by_capability(ToolCapability::DnsAnalysis).await.unwrap();
        
        // All returned tools should support DNS analysis
        for tool in &dns_tools {
            assert!(tool.capabilities().contains(&ToolCapability::DnsAnalysis));
        }
    }
}
