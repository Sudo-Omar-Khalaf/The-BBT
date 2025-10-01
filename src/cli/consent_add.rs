
use anyhow::{Result, anyhow};
use chrono::{DateTime, Utc, Duration};
use uuid::Uuid;

use crate::models::{Consent, ConsentScope};
use crate::persistence::sqlite::{ConsentRepository, TargetRepository, RepositoryError};

/// Add consent for a target
pub async fn execute_consent_add(
    target_domain: &str,
    scope_str: &str,
    expires_str: Option<&str>,
    notes: Option<String>,
    target_repository: &dyn TargetRepository,
    consent_repository: &dyn ConsentRepository,
) -> Result<()> {
    // Parse consent scope
    let scope = match scope_str.to_lowercase().as_str() {
        "passive" => ConsentScope::Passive,
        "active" => ConsentScope::Active,
        "full" => ConsentScope::Full,
        _ => return Err(anyhow!("Invalid scope: {}. Must be one of: passive, active, full", scope_str)),
    };

    // Find target by domain
    let target = target_repository.get_by_domain(target_domain).await
        .map_err(|e| anyhow!("Failed to lookup target: {}", e))?
        .ok_or_else(|| anyhow!("Target '{}' not found. Add the target first with 'add-target' command.", target_domain))?;

    // Parse expiration date
    let expires_at = if let Some(expires_str) = expires_str {
        Some(parse_expiration_date(expires_str)?)
    } else {
        None
    };

    // Validate expiration is in the future
    if let Some(expires_at) = expires_at {
        if expires_at <= Utc::now() {
            return Err(anyhow!("Expiration date must be in the future"));
        }
    }

    // Check if consent with same scope already exists for this target
    let existing_consents = consent_repository.get_for_target(target.id).await
        .map_err(|e| anyhow!("Failed to check existing consents: {}", e))?;

    for existing in &existing_consents {
        if existing.scope == scope && existing.expires_at.map_or(true, |exp| exp > Utc::now()) {
            return Err(anyhow!(
                "Active consent with scope '{:?}' already exists for target '{}'. Use a different scope or wait for expiration.",
                scope, target_domain
            ));
        }
    }

    // Create consent
    let consent = Consent {
        id: Uuid::new_v4(),
        target_id: target.id,
        scope,
        granted_at: Utc::now(),
        expires_at,
        notes,
        revoked: false,
    };

    // Save consent
    consent_repository.create(&consent).await
        .map_err(|e| match e {
            RepositoryError::ConstraintViolation(msg) => anyhow!("Consent validation failed: {}", msg),
            _ => anyhow!("Failed to save consent: {}", e),
        })?;

    // Print success message
    println!("✓ Consent granted successfully");
    println!("  Consent ID: {}", consent.id);
    println!("  Target: {} ({})", target_domain, target.id);
    println!("  Scope: {:?}", scope);
    println!("  Granted: {}", consent.granted_at.format("%Y-%m-%d %H:%M:%S UTC"));
    
    if let Some(expires_at) = expires_at {
        println!("  Expires: {}", expires_at.format("%Y-%m-%d %H:%M:%S UTC"));
        let duration_until_expiry = expires_at.signed_duration_since(Utc::now());
        println!("  Valid for: {} days", duration_until_expiry.num_days());
    } else {
        println!("  Expires: Never");
    }
    
    if let Some(notes) = &consent.notes {
        println!("  Notes: {}", notes);
    }

    // Print scope explanation
    print_scope_explanation(&scope);

    Ok(())
}

/// Parse expiration date from string
fn parse_expiration_date(expires_str: &str) -> Result<DateTime<Utc>> {
    // Try different formats
    
    // Format: YYYY-MM-DD
    if let Ok(date) = chrono::NaiveDate::parse_from_str(expires_str, "%Y-%m-%d") {
        return Ok(date.and_hms_opt(23, 59, 59).unwrap().and_utc());
    }
    
    // Format: YYYY-MM-DD HH:MM:SS
    if let Ok(datetime) = chrono::NaiveDateTime::parse_from_str(expires_str, "%Y-%m-%d %H:%M:%S") {
        return Ok(datetime.and_utc());
    }
    
    // Format: YYYY-MM-DDTHH:MM:SSZ (ISO 8601)
    if let Ok(datetime) = DateTime::parse_from_rfc3339(expires_str) {
        return Ok(datetime.with_timezone(&Utc));
    }
    
    // Relative formats
    if expires_str.ends_with('d') {
        let days_str = &expires_str[..expires_str.len()-1];
        if let Ok(days) = days_str.parse::<i64>() {
            return Ok(Utc::now() + Duration::days(days));
        }
    }
    
    if expires_str.ends_with('h') {
        let hours_str = &expires_str[..expires_str.len()-1];
        if let Ok(hours) = hours_str.parse::<i64>() {
            return Ok(Utc::now() + Duration::hours(hours));
        }
    }
    
    if expires_str.ends_with('m') {
        let minutes_str = &expires_str[..expires_str.len()-1];
        if let Ok(minutes) = minutes_str.parse::<i64>() {
            return Ok(Utc::now() + Duration::minutes(minutes));
        }
    }

    Err(anyhow!("Invalid expiration format: {}. Supported formats: YYYY-MM-DD, YYYY-MM-DD HH:MM:SS, RFC3339, or relative (30d, 24h, 60m)", expires_str))
}

/// Print explanation of what each consent scope allows
fn print_scope_explanation(scope: &ConsentScope) {
    println!("\nScope permissions:");
    match scope {
        ConsentScope::Passive => {
            println!("  • PASSIVE: DNS enumeration, certificate transparency, public data collection");
            println!("  • No direct connections to target infrastructure");
            println!("  • Safe for reconnaissance without detection");
        }
        ConsentScope::Active => {
            println!("  • ACTIVE: Port scanning, service enumeration, light probing");
            println!("  • Direct connections to target infrastructure");
            println!("  • May be detectable by monitoring systems");
        }
        ConsentScope::Full => {
            println!("  • FULL: Vulnerability scanning, exploitation attempts, comprehensive testing");
            println!("  • Aggressive testing that may impact services");
            println!("  • HIGH RISK: Use only with explicit authorization");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Target, TargetStatus, Priority};
    use crate::persistence::sqlite::{ConsentRepository, TargetRepository, RepositoryResult};
    use async_trait::async_trait;
    use std::collections::{HashMap, HashSet};
    use std::sync::Arc;
    use tokio::sync::Mutex;

    // Mock repositories for testing
    struct MockTargetRepository {
        targets: Arc<Mutex<Vec<Target>>>,
    }

    impl MockTargetRepository {
        fn new_with_targets(targets: Vec<Target>) -> Self {
            Self {
                targets: Arc::new(Mutex::new(targets)),
            }
        }
    }

    #[async_trait]
    impl TargetRepository for MockTargetRepository {
        async fn create(&self, target: &Target) -> RepositoryResult<()> {
            self.targets.lock().await.push(target.clone());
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

    struct MockConsentRepository {
        consents: Arc<Mutex<Vec<Consent>>>,
    }

    impl MockConsentRepository {
        fn new() -> Self {
            Self {
                consents: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    #[async_trait]
    impl ConsentRepository for MockConsentRepository {
        async fn create(&self, consent: &Consent) -> RepositoryResult<()> {
            self.consents.lock().await.push(consent.clone());
            Ok(())
        }

        async fn get_by_id(&self, id: Uuid) -> RepositoryResult<Option<Consent>> {
            let consents = self.consents.lock().await;
            Ok(consents.iter().find(|c| c.id == id).cloned())
        }

        async fn get_for_target(&self, target_id: Uuid) -> RepositoryResult<Vec<Consent>> {
            let consents = self.consents.lock().await;
            Ok(consents.iter()
                .filter(|c| c.target_id == target_id)
                .cloned()
                .collect())
        }

        async fn list_valid(&self) -> RepositoryResult<Vec<Consent>> {
            let consents = self.consents.lock().await;
            let now = Utc::now();
            Ok(consents.iter()
                .filter(|c| !c.revoked && c.expires_at.map_or(true, |exp| exp > now))
                .cloned()
                .collect())
        }

        async fn update(&self, consent: &Consent) -> RepositoryResult<()> {
            let mut consents = self.consents.lock().await;
            if let Some(pos) = consents.iter().position(|c| c.id == consent.id) {
                consents[pos] = consent.clone();
                Ok(())
            } else {
                Err(RepositoryError::NotFound("Consent not found".to_string()))
            }
        }

        async fn revoke(&self, id: Uuid) -> RepositoryResult<()> {
            let mut consents = self.consents.lock().await;
            if let Some(consent) = consents.iter_mut().find(|c| c.id == id) {
                consent.revoked = true;
                Ok(())
            } else {
                Err(RepositoryError::NotFound("Consent not found".to_string()))
            }
        }

        async fn delete(&self, id: Uuid) -> RepositoryResult<()> {
            let mut consents = self.consents.lock().await;
            if let Some(pos) = consents.iter().position(|c| c.id == id) {
                consents.remove(pos);
                Ok(())
            } else {
                Err(RepositoryError::NotFound("Consent not found".to_string()))
            }
        }

        async fn count(&self) -> RepositoryResult<i64> {
            Ok(self.consents.lock().await.len() as i64)
        }
    }

    fn create_test_target(domain: &str) -> Target {
        let now = Utc::now();
        Target {
            id: Uuid::new_v4(),
            domain: domain.to_string(),
            priority: Priority::Medium,
            status: TargetStatus::Active,
            consent_scope: ConsentScope::Passive,
            tags: HashSet::new(),
            created_at: now,
            updated_at: now,
            last_scan_at: None,
            next_scan_at: Some(now),
            scan_interval: Duration::hours(24),
            metadata: HashMap::new(),
        }
    }

    #[test]
    fn test_parse_expiration_date() {
        // Test date format
        let result = parse_expiration_date("2024-12-31").unwrap();
        assert_eq!(result.format("%Y-%m-%d").to_string(), "2024-12-31");

        // Test datetime format
        let result = parse_expiration_date("2024-12-31 14:30:00").unwrap();
        assert_eq!(result.format("%Y-%m-%d %H:%M:%S").to_string(), "2024-12-31 14:30:00");

        // Test relative formats
        let now = Utc::now();
        let result = parse_expiration_date("7d").unwrap();
        assert!((result - (now + Duration::days(7))).num_seconds().abs() < 60);

        let result = parse_expiration_date("24h").unwrap();
        assert!((result - (now + Duration::hours(24))).num_seconds().abs() < 60);

        // Test invalid format
        assert!(parse_expiration_date("invalid").is_err());
    }

    #[tokio::test]
    async fn test_consent_add_success() {
        let target = create_test_target("example.com");
        let target_repo = MockTargetRepository::new_with_targets(vec![target]);
        let consent_repo = MockConsentRepository::new();

        let result = execute_consent_add(
            "example.com",
            "active",
            Some("7d"),
            Some("Test consent".to_string()),
            &target_repo,
            &consent_repo,
        ).await;

        assert!(result.is_ok());

        let consents = consent_repo.consents.lock().await;
        assert_eq!(consents.len(), 1);
        assert_eq!(consents[0].scope, ConsentScope::Active);
        assert!(consents[0].expires_at.is_some());
        assert_eq!(consents[0].notes, Some("Test consent".to_string()));
    }

    #[tokio::test]
    async fn test_consent_add_target_not_found() {
        let target_repo = MockTargetRepository::new_with_targets(vec![]);
        let consent_repo = MockConsentRepository::new();

        let result = execute_consent_add(
            "nonexistent.com",
            "passive",
            None,
            None,
            &target_repo,
            &consent_repo,
        ).await;

        assert!(result.is_err());
        assert!(result.err().unwrap().to_string().contains("not found"));
    }

    #[tokio::test]
    async fn test_consent_add_invalid_scope() {
        let target = create_test_target("example.com");
        let target_repo = MockTargetRepository::new_with_targets(vec![target]);
        let consent_repo = MockConsentRepository::new();

        let result = execute_consent_add(
            "example.com",
            "invalid_scope",
            None,
            None,
            &target_repo,
            &consent_repo,
        ).await;

        assert!(result.is_err());
        assert!(result.err().unwrap().to_string().contains("Invalid scope"));
    }

    #[tokio::test]
    async fn test_consent_add_duplicate_scope() {
        let target = create_test_target("example.com");
        let target_repo = MockTargetRepository::new_with_targets(vec![target.clone()]);
        let consent_repo = MockConsentRepository::new();

        // Add first consent
        let _ = execute_consent_add(
            "example.com",
            "passive",
            None,
            None,
            &target_repo,
            &consent_repo,
        ).await;

        // Try to add duplicate
        let result = execute_consent_add(
            "example.com",
            "passive",
            None,
            None,
            &target_repo,
            &consent_repo,
        ).await;

        assert!(result.is_err());
        assert!(result.err().unwrap().to_string().contains("already exists"));
    }
}
