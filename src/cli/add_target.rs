
use anyhow::{Result, anyhow};
use chrono::Utc;
use std::collections::HashMap;
use uuid::Uuid;

use crate::models::{Target, TargetStatus, Priority, ConsentScope};
use crate::persistence::sqlite::{TargetRepository, RepositoryError};
use crate::config::consent::ConsentGuard;

/// Add a new target for reconnaissance
pub async fn execute_add_target(
    target_domain: &str,
    priority_str: &str,
    scope_str: &str,
    tags: Vec<String>,
    repository: &dyn TargetRepository,
    consent_guard: &ConsentGuard,
) -> Result<()> {
    // Parse priority
    let priority = match priority_str.to_lowercase().as_str() {
        "low" => Priority::Low,
        "medium" => Priority::Medium,
        "high" => Priority::High,
        "critical" => Priority::Critical,
        _ => return Err(anyhow!("Invalid priority: {}. Must be one of: low, medium, high, critical", priority_str)),
    };

    // Parse consent scope
    let consent_scope = match scope_str.to_lowercase().as_str() {
        "passive" => ConsentScope::Passive,
        "active" => ConsentScope::Active,
        "full" => ConsentScope::Full,
        _ => return Err(anyhow!("Invalid scope: {}. Must be one of: passive, active, full", scope_str)),
    };

    // Validate target domain format
    if target_domain.is_empty() {
        return Err(anyhow!("Target domain cannot be empty"));
    }

    // Basic domain validation (simple check)
    if !is_valid_domain_or_ip(target_domain) {
        return Err(anyhow!("Invalid domain or IP format: {}", target_domain));
    }

    // Check if target already exists
    if let Ok(Some(_)) = repository.get_by_domain(target_domain).await {
        return Err(anyhow!("Target {} already exists", target_domain));
    }

    // Validate consent (check if we have permission for this scope)
    let target_id = Uuid::new_v4();
    if !consent_guard.validate_target_scope(&target_id, &consent_scope).await {
        return Err(anyhow!("Consent validation failed for scope: {:?}", consent_scope));
    }

    // Create target
    let target = Target {
        id: target_id,
        domain: target_domain.to_string(),
        priority,
        status: TargetStatus::Active,
        consent_scope,
        tags: tags.into_iter().collect::<std::collections::HashSet<_>>(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        last_scan_at: None,
        next_scan_at: Some(Utc::now()), // Schedule for immediate scanning
        scan_interval: chrono::Duration::hours(24), // Default 24-hour interval
        metadata: HashMap::new(),
    };

    // Save to repository
    repository.create(&target).await
        .map_err(|e| match e {
            RepositoryError::ConstraintViolation(msg) => anyhow!("Target already exists: {}", msg),
            _ => anyhow!("Failed to save target: {}", e),
        })?;

    println!("✓ Target '{}' added successfully", target_domain);
    println!("  ID: {}", target.id);
    println!("  Priority: {:?}", priority);
    println!("  Consent Scope: {:?}", consent_scope);
    if !tags.is_empty() {
        println!("  Tags: {}", tags.join(", "));
    }
    println!("  Next scan: {}", target.next_scan_at.unwrap().format("%Y-%m-%d %H:%M:%S UTC"));

    Ok(())
}

/// Basic validation for domain or IP address format
fn is_valid_domain_or_ip(input: &str) -> bool {
    // Very basic validation - in production, use proper regex or parsing libraries
    if input.is_empty() || input.len() > 253 {
        return false;
    }

    // Check for IP address (simple check for 4 numbers separated by dots)
    if input.chars().all(|c| c.is_ascii_digit() || c == '.') {
        let parts: Vec<&str> = input.split('.').collect();
        if parts.len() == 4 {
            return parts.iter().all(|part| {
                part.parse::<u8>().is_ok()
            });
        }
    }

    // Check for domain (basic validation)
    if input.contains("..") || input.starts_with('.') || input.ends_with('.') {
        return false;
    }

    // Must contain at least one dot for domain
    if !input.contains('.') {
        return false;
    }

    // Check characters are valid for domain
    input.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::sqlite::{TargetRepository, RepositoryResult};
    use async_trait::async_trait;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    // Mock repository for testing
    struct MockTargetRepository {
        targets: Arc<Mutex<Vec<Target>>>,
    }

    impl MockTargetRepository {
        fn new() -> Self {
            Self {
                targets: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    #[async_trait]
    impl TargetRepository for MockTargetRepository {
        async fn create(&self, target: &Target) -> RepositoryResult<()> {
            let mut targets = self.targets.lock().await;
            
            // Check for duplicate domain
            if targets.iter().any(|t| t.domain == target.domain) {
                return Err(RepositoryError::ConstraintViolation("Domain already exists".to_string()));
            }
            
            targets.push(target.clone());
            Ok(())
        }

        async fn get_by_id(&self, id: Uuid) -> RepositoryResult<Option<Target>> {
            let targets = self.targets.lock().await;
            Ok(targets.iter().find(|t| t.id == id).cloned())
        }

        async fn get_by_domain(&self, domain: &str) -> RepositoryResult<Option<Target>> {
            let targets = self.targets.lock().await;
            Ok(targets.iter().find(|t| t.domain == domain).cloned())
        }

        async fn list_all(&self) -> RepositoryResult<Vec<Target>> {
            Ok(self.targets.lock().await.clone())
        }

        async fn list_active(&self) -> RepositoryResult<Vec<Target>> {
            let targets = self.targets.lock().await;
            Ok(targets.iter()
                .filter(|t| t.status == TargetStatus::Active)
                .cloned()
                .collect())
        }

        async fn list_due_for_scan(&self) -> RepositoryResult<Vec<Target>> {
            let targets = self.targets.lock().await;
            let now = Utc::now();
            Ok(targets.iter()
                .filter(|t| t.next_scan_at.map_or(false, |next| next <= now))
                .cloned()
                .collect())
        }

        async fn update(&self, target: &Target) -> RepositoryResult<()> {
            let mut targets = self.targets.lock().await;
            if let Some(pos) = targets.iter().position(|t| t.id == target.id) {
                targets[pos] = target.clone();
                Ok(())
            } else {
                Err(RepositoryError::NotFound("Target not found".to_string()))
            }
        }

        async fn delete(&self, id: Uuid) -> RepositoryResult<()> {
            let mut targets = self.targets.lock().await;
            if let Some(pos) = targets.iter().position(|t| t.id == id) {
                targets.remove(pos);
                Ok(())
            } else {
                Err(RepositoryError::NotFound("Target not found".to_string()))
            }
        }

        async fn count(&self) -> RepositoryResult<i64> {
            Ok(self.targets.lock().await.len() as i64)
        }
    }

    #[test]
    fn test_domain_validation() {
        assert!(is_valid_domain_or_ip("example.com"));
        assert!(is_valid_domain_or_ip("subdomain.example.com"));
        assert!(is_valid_domain_or_ip("192.168.1.1"));
        assert!(is_valid_domain_or_ip("10.0.0.1"));
        
        assert!(!is_valid_domain_or_ip(""));
        assert!(!is_valid_domain_or_ip("example"));
        assert!(!is_valid_domain_or_ip(".example.com"));
        assert!(!is_valid_domain_or_ip("example.com."));
        assert!(!is_valid_domain_or_ip("example..com"));
        assert!(!is_valid_domain_or_ip("256.256.256.256"));
    }

    #[tokio::test]
    async fn test_add_target_success() {
        let repo = MockTargetRepository::new();
        let consent_guard = ConsentGuard::new();
        
        let result = execute_add_target(
            "example.com",
            "high",
            "passive",
            vec!["web".to_string(), "api".to_string()],
            &repo,
            &consent_guard,
        ).await;
        
        assert!(result.is_ok());
        
        let targets = repo.list_all().await.unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].domain, "example.com");
        assert_eq!(targets[0].priority, Priority::High);
        assert_eq!(targets[0].consent_scope, ConsentScope::Passive);
    }

    #[tokio::test]
    async fn test_add_target_invalid_priority() {
        let repo = MockTargetRepository::new();
        let consent_guard = ConsentGuard::new();
        
        let result = execute_add_target(
            "example.com",
            "invalid",
            "passive",
            vec![],
            &repo,
            &consent_guard,
        ).await;
        
        assert!(result.is_err());
        assert!(result.err().unwrap().to_string().contains("Invalid priority"));
    }

    #[tokio::test]
    async fn test_add_target_duplicate_domain() {
        let repo = MockTargetRepository::new();
        let consent_guard = ConsentGuard::new();
        
        // Add first target
        let _ = execute_add_target(
            "example.com",
            "medium",
            "passive",
            vec![],
            &repo,
            &consent_guard,
        ).await;
        
        // Try to add duplicate
        let result = execute_add_target(
            "example.com",
            "high",
            "active",
            vec![],
            &repo,
            &consent_guard,
        ).await;
        
        assert!(result.is_err());
        assert!(result.err().unwrap().to_string().contains("already exists"));
    }
}
