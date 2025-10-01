use crate::models::{Consent, ConsentScope, Target, TargetId};
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Serialize, Deserialize};
use std::collections::HashMap;

/// Configuration for consent validation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsentConfig {
    /// Require explicit consent for all targets
    pub require_explicit_consent: bool,
    /// Allow passive scanning without consent (safe mode)
    pub allow_passive_without_consent: bool,
    /// Automatically expire consent after this duration (in days)
    pub consent_expiry_days: Option<u32>,
    /// Require consent refresh before expiry (in days)
    pub consent_refresh_warning_days: u32,
    /// Maximum number of targets per consent
    pub max_targets_per_consent: Option<usize>,
    /// Enable safe mode by default
    pub safe_mode_default: bool,
}

impl Default for ConsentConfig {
    fn default() -> Self {
        Self {
            require_explicit_consent: true,
            allow_passive_without_consent: false,
            consent_expiry_days: Some(365), // 1 year
            consent_refresh_warning_days: 30,
            max_targets_per_consent: Some(1000),
            safe_mode_default: true,
        }
    }
}

/// Result of consent validation
#[derive(Debug, Clone, PartialEq)]
pub enum ConsentValidationResult {
    /// Consent is valid for the requested scope
    Valid,
    /// Consent exists but is insufficient for the requested scope
    InsufficientScope {
        current_scope: ConsentScope,
        required_scope: ConsentScope,
    },
    /// Consent has expired
    Expired {
        expired_at: DateTime<Utc>,
    },
    /// Consent is expiring soon and needs refresh
    Expiringsoon {
        expires_at: DateTime<Utc>,
        days_remaining: u32,
    },
    /// No consent found for target
    NotFound,
    /// Consent is revoked
    Revoked {
        revoked_at: DateTime<Utc>,
    },
}

/// Consent guard for ensuring safe operations
#[derive(Debug, Clone)]
pub struct ConsentGuard {
    config: ConsentConfig,
    valid_consents: HashMap<TargetId, Consent>,
}

impl ConsentGuard {
    /// Create a new consent guard
    pub fn new(config: ConsentConfig) -> Self {
        Self {
            config,
            valid_consents: HashMap::new(),
        }
    }

    /// Check if an operation is allowed for the target
    pub async fn check_permission(&self, target: &Target, scope: ConsentScope) -> Result<bool> {
        if let Some(consent) = self.valid_consents.get(&target.id) {
            if consent.is_valid() && self.scope_sufficient(consent.scope, scope) {
                return Ok(true);
            }
        }
        
        // If safe mode and passive scope, allow
        if self.config.safe_mode_default && scope == ConsentScope::Passive {
            return Ok(true);
        }
        
        Ok(false)
    }

    /// Check if consent scope is sufficient for required scope
    fn scope_sufficient(&self, current: ConsentScope, required: ConsentScope) -> bool {
        use ConsentScope::*;
        match (current, required) {
            (Full, _) => true,
            (Active, Active) => true,
            (Active, Passive) => true,
            (Passive, Passive) => true,
            _ => false,
        }
    }

    /// Add a valid consent to the guard
    pub fn add_consent(&mut self, consent: Consent) {
        if consent.is_valid() {
            self.valid_consents.insert(consent.target_id, consent);
        }
    }

    /// Check if target operations are allowed in safe mode
    pub fn is_safe_mode(&self) -> bool {
        self.config.safe_mode_default
    }
}

/// Safe mode guard that prevents unauthorized or risky operations
#[derive(Debug, Clone)]
pub struct SafeModeGuard {
    config: ConsentConfig,
    /// Cache of consent validations to avoid repeated lookups
    validation_cache: HashMap<(TargetId, ConsentScope), (ConsentValidationResult, DateTime<Utc>)>,
    /// Safe mode state
    safe_mode_enabled: bool,
}

impl SafeModeGuard {
    pub fn new(config: ConsentConfig) -> Self {
        Self {
            safe_mode_enabled: config.safe_mode_default,
            config,
            validation_cache: HashMap::new(),
        }
    }

    pub fn with_default_config() -> Self {
        Self::new(ConsentConfig::default())
    }

    /// Enable or disable safe mode
    pub fn set_safe_mode(&mut self, enabled: bool) {
        self.safe_mode_enabled = enabled;
        // Clear cache when safe mode changes
        self.validation_cache.clear();
    }

    /// Check if safe mode is enabled
    pub fn is_safe_mode_enabled(&self) -> bool {
        self.safe_mode_enabled
    }

    /// Validate consent for a target and requested scope
    pub async fn validate_consent(
        &mut self,
        target_id: TargetId,
        requested_scope: ConsentScope,
        consents: &[Consent],
    ) -> Result<ConsentValidationResult> {
        // Check cache first (with 5-minute TTL)
        let cache_key = (target_id, requested_scope.clone());
        if let Some((result, cached_at)) = self.validation_cache.get(&cache_key) {
            let cache_age = Utc::now().signed_duration_since(*cached_at);
            if cache_age.num_minutes() < 5 {
                return Ok(result.clone());
            }
        }

        let result = self.validate_consent_internal(target_id, requested_scope.clone(), consents)?;
        
        // Cache the result
        self.validation_cache.insert(cache_key, (result.clone(), Utc::now()));
        
        Ok(result)
    }

    fn validate_consent_internal(
        &self,
        target_id: TargetId,
        requested_scope: ConsentScope,
        consents: &[Consent],
    ) -> Result<ConsentValidationResult> {
        // In safe mode, only allow passive scanning
        if self.safe_mode_enabled && requested_scope != ConsentScope::Passive {
            if !self.config.allow_passive_without_consent {
                return Ok(ConsentValidationResult::InsufficientScope {
                    current_scope: ConsentScope::Passive,
                    required_scope: requested_scope,
                });
            }
        }

        // Find consents for this target
        let target_consents: Vec<&Consent> = consents
            .iter()
            .filter(|c| c.target_id == target_id)
            .collect();

        if target_consents.is_empty() {
            // No consent found
            if self.config.allow_passive_without_consent && requested_scope == ConsentScope::Passive {
                return Ok(ConsentValidationResult::Valid);
            }
            return Ok(ConsentValidationResult::NotFound);
        }

        // Find the most permissive valid consent
        let mut best_consent: Option<&Consent> = None;
        let now = Utc::now();

        for consent in &target_consents {
            // Check if consent is revoked
            if let Some(_revoked_at) = consent.revoked_at {
                continue; // Skip revoked consents
            }

            // Check if consent has expired
            if let Some(expires_at) = consent.expires_at {
                if now > expires_at {
                    continue; // Skip expired consents
                }
            }

            // Check if this consent has sufficient scope
            if self.consent_scope_covers(&consent.scope, &requested_scope) {
                match best_consent {
                    None => best_consent = Some(consent),
                    Some(current_best) => {
                        // Choose the consent with the highest scope
                        if self.scope_level(&consent.scope) > self.scope_level(&current_best.scope) {
                            best_consent = Some(consent);
                        }
                    }
                }
            }
        }

        match best_consent {
            Some(consent) => {
                // Check if consent is expiring soon
                if let Some(expires_at) = consent.expires_at {
                    let days_until_expiry = (expires_at - now).num_days();
                    if days_until_expiry <= self.config.consent_refresh_warning_days as i64 {
                        return Ok(ConsentValidationResult::Expiringsoon {
                            expires_at,
                            days_remaining: days_until_expiry.max(0) as u32,
                        });
                    }
                }
                Ok(ConsentValidationResult::Valid)
            }
            None => {
                // Check if we have any consent but insufficient scope
                for consent in target_consents {
                    if consent.revoked_at.is_none() {
                        if let Some(expires_at) = consent.expires_at {
                            if now > expires_at {
                                return Ok(ConsentValidationResult::Expired { expired_at: expires_at });
                            }
                        }
                        return Ok(ConsentValidationResult::InsufficientScope {
                            current_scope: consent.scope.clone(),
                            required_scope: requested_scope,
                        });
                    } else {
                        return Ok(ConsentValidationResult::Revoked {
                            revoked_at: consent.revoked_at.unwrap(),
                        });
                    }
                }
                Ok(ConsentValidationResult::NotFound)
            }
        }
    }

    /// Check if a consent scope covers the requested scope
    fn consent_scope_covers(&self, consent_scope: &ConsentScope, requested_scope: &ConsentScope) -> bool {
        use ConsentScope::*;
        
        match (consent_scope, requested_scope) {
            (Full, _) => true, // Full consent covers everything
            (Active, Active) => true,
            (Active, Passive) => true, // Active includes passive
            (Passive, Passive) => true,
            (Passive, Active) => false, // Passive doesn't cover active
            (Passive, Full) => false,
            (Active, Full) => false,
        }
    }

    /// Get numerical level for scope comparison
    fn scope_level(&self, scope: &ConsentScope) -> u8 {
        match scope {
            ConsentScope::Passive => 1,
            ConsentScope::Active => 2,
            ConsentScope::Full => 3,
        }
    }

    /// Check if a target can be scanned with the given scope
    pub async fn can_scan_target(
        &mut self,
        target: &Target,
        requested_scope: ConsentScope,
        consents: &[Consent],
    ) -> Result<bool> {
        // Always allow if target's consent scope matches or is higher
        if self.consent_scope_covers(&target.consent_scope, &requested_scope) {
            let validation = self.validate_consent(target.id, requested_scope, consents).await?;
            return Ok(matches!(validation, ConsentValidationResult::Valid));
        }

        // In safe mode, be more restrictive
        if self.safe_mode_enabled {
            match requested_scope {
                ConsentScope::Passive => {
                    // Allow passive scanning if configured
                    if self.config.allow_passive_without_consent {
                        return Ok(true);
                    }
                }
                ConsentScope::Active | ConsentScope::Full => {
                    // Never allow active/full scanning in safe mode without explicit consent
                    let validation = self.validate_consent(target.id, requested_scope, consents).await?;
                    return Ok(matches!(validation, ConsentValidationResult::Valid));
                }
            }
        }

        let validation = self.validate_consent(target.id, requested_scope, consents).await?;
        Ok(matches!(validation, ConsentValidationResult::Valid))
    }

    /// Get detailed consent status for a target
    pub async fn get_consent_status(
        &mut self,
        target_id: TargetId,
        consents: &[Consent],
    ) -> Result<ConsentStatus> {
        let now = Utc::now();
        let target_consents: Vec<&Consent> = consents
            .iter()
            .filter(|c| c.target_id == target_id)
            .collect();

        if target_consents.is_empty() {
            return Ok(ConsentStatus {
                has_consent: false,
                highest_scope: None,
                is_expired: false,
                is_expiring_soon: false,
                expires_at: None,
                days_until_expiry: None,
                is_revoked: false,
                can_passive: self.config.allow_passive_without_consent,
                can_active: false,
                can_full: false,
            });
        }

        let mut highest_scope = ConsentScope::Passive;
        let mut has_valid_consent = false;
        let mut is_expired = false;
        let mut is_expiring_soon = false;
        let mut expires_at = None;
        let mut is_revoked = false;

        for consent in &target_consents {
            if consent.revoked_at.is_some() {
                is_revoked = true;
                continue;
            }

            if let Some(exp_at) = consent.expires_at {
                if now > exp_at {
                    is_expired = true;
                    continue;
                }
                
                let days_until = (exp_at - now).num_days();
                if days_until <= self.config.consent_refresh_warning_days as i64 {
                    is_expiring_soon = true;
                }
                
                expires_at = Some(exp_at);
            }

            has_valid_consent = true;
            if self.scope_level(&consent.scope) > self.scope_level(&highest_scope) {
                highest_scope = consent.scope.clone();
            }
        }

        let days_until_expiry = expires_at.map(|exp| (exp - now).num_days().max(0) as u32);

        Ok(ConsentStatus {
            has_consent: has_valid_consent,
            highest_scope: if has_valid_consent { Some(highest_scope.clone()) } else { None },
            is_expired,
            is_expiring_soon,
            expires_at,
            days_until_expiry,
            is_revoked,
            can_passive: has_valid_consent && self.consent_scope_covers(&highest_scope, &ConsentScope::Passive) 
                || self.config.allow_passive_without_consent,
            can_active: has_valid_consent && self.consent_scope_covers(&highest_scope, &ConsentScope::Active),
            can_full: has_valid_consent && self.consent_scope_covers(&highest_scope, &ConsentScope::Full),
        })
    }

    /// Clear the validation cache
    pub fn clear_cache(&mut self) {
        self.validation_cache.clear();
    }

    /// Get cache statistics
    pub fn get_cache_stats(&self) -> CacheStats {
        CacheStats {
            entries: self.validation_cache.len(),
            hit_ratio: 0.0, // Would need to track hits/misses to calculate
        }
    }
}

/// Detailed consent status for a target
#[derive(Debug, Clone, Serialize)]
pub struct ConsentStatus {
    pub has_consent: bool,
    pub highest_scope: Option<ConsentScope>,
    pub is_expired: bool,
    pub is_expiring_soon: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub days_until_expiry: Option<u32>,
    pub is_revoked: bool,
    pub can_passive: bool,
    pub can_active: bool,
    pub can_full: bool,
}

/// Cache statistics
#[derive(Debug, Clone, Serialize)]
pub struct CacheStats {
    pub entries: usize,
    pub hit_ratio: f64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn create_test_target(consent_scope: ConsentScope) -> Target {
        Target {
            id: Uuid::new_v4(),
            domain: "example.com".to_string(),
            ip_address: None,
            priority: crate::models::Priority::Medium,
            status: crate::models::TargetStatus::Active,
            consent_scope,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_scan_at: None,
            scan_interval_hours: 24,
            metadata: None,
        }
    }

    fn create_test_consent(target_id: TargetId, scope: ConsentScope, expires_at: Option<DateTime<Utc>>) -> Consent {
        Consent {
            id: Uuid::new_v4(),
            target_id,
            scope,
            granted_by: "test@example.com".to_string(),
            granted_at: Utc::now(),
            expires_at,
            revoked_at: None,
            evidence: Some("Test consent".to_string()),
            metadata: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[tokio::test]
    async fn test_safe_mode_guard_creation() {
        let guard = SafeModeGuard::with_default_config();
        assert!(guard.is_safe_mode_enabled());
    }

    #[tokio::test]
    async fn test_consent_validation_valid() {
        let mut guard = SafeModeGuard::with_default_config();
        let target = create_test_target(ConsentScope::Active);
        let consent = create_test_consent(target.id, ConsentScope::Active, None);

        let result = guard.validate_consent(target.id, ConsentScope::Passive, &[consent]).await.unwrap();
        assert_eq!(result, ConsentValidationResult::Valid);
    }

    #[tokio::test]
    async fn test_consent_validation_insufficient_scope() {
        let mut guard = SafeModeGuard::with_default_config();
        let target = create_test_target(ConsentScope::Passive);
        let consent = create_test_consent(target.id, ConsentScope::Passive, None);

        let result = guard.validate_consent(target.id, ConsentScope::Active, &[consent]).await.unwrap();
        assert!(matches!(result, ConsentValidationResult::InsufficientScope { .. }));
    }

    #[tokio::test]
    async fn test_consent_validation_expired() {
        let mut guard = SafeModeGuard::with_default_config();
        let target = create_test_target(ConsentScope::Active);
        let expired_time = Utc::now() - Duration::days(1);
        let consent = create_test_consent(target.id, ConsentScope::Active, Some(expired_time));

        let result = guard.validate_consent(target.id, ConsentScope::Active, &[consent]).await.unwrap();
        assert!(matches!(result, ConsentValidationResult::Expired { .. }));
    }

    #[tokio::test]
    async fn test_consent_validation_expiring_soon() {
        let mut guard = SafeModeGuard::with_default_config();
        let target = create_test_target(ConsentScope::Active);
        let expiring_time = Utc::now() + Duration::days(15); // Within 30-day warning
        let consent = create_test_consent(target.id, ConsentScope::Active, Some(expiring_time));

        let result = guard.validate_consent(target.id, ConsentScope::Active, &[consent]).await.unwrap();
        assert!(matches!(result, ConsentValidationResult::ExpiringSoon { .. }));
    }

    #[tokio::test]
    async fn test_consent_validation_not_found() {
        let mut guard = SafeModeGuard::with_default_config();
        let target = create_test_target(ConsentScope::Active);

        let result = guard.validate_consent(target.id, ConsentScope::Active, &[]).await.unwrap();
        assert_eq!(result, ConsentValidationResult::NotFound);
    }

    #[tokio::test]
    async fn test_can_scan_target_with_consent() {
        let mut guard = SafeModeGuard::with_default_config();
        let target = create_test_target(ConsentScope::Active);
        let consent = create_test_consent(target.id, ConsentScope::Active, None);

        let can_scan = guard.can_scan_target(&target, ConsentScope::Passive, &[consent]).await.unwrap();
        assert!(can_scan);
    }

    #[tokio::test]
    async fn test_can_scan_target_without_consent_safe_mode() {
        let mut config = ConsentConfig::default();
        config.allow_passive_without_consent = true;
        let mut guard = SafeModeGuard::new(config);
        let target = create_test_target(ConsentScope::Passive);

        let can_scan = guard.can_scan_target(&target, ConsentScope::Passive, &[]).await.unwrap();
        assert!(can_scan);

        let can_scan_active = guard.can_scan_target(&target, ConsentScope::Active, &[]).await.unwrap();
        assert!(!can_scan_active);
    }

    #[tokio::test]
    async fn test_consent_status() {
        let mut guard = SafeModeGuard::with_default_config();
        let target = create_test_target(ConsentScope::Active);
        let consent = create_test_consent(target.id, ConsentScope::Active, None);

        let status = guard.get_consent_status(target.id, &[consent]).await.unwrap();
        assert!(status.has_consent);
        assert_eq!(status.highest_scope, Some(ConsentScope::Active));
        assert!(status.can_active);
        assert!(status.can_passive);
        assert!(!status.can_full);
    }

    #[tokio::test]
    async fn test_scope_hierarchy() {
        let guard = SafeModeGuard::with_default_config();
        
        assert!(guard.consent_scope_covers(&ConsentScope::Full, &ConsentScope::Active));
        assert!(guard.consent_scope_covers(&ConsentScope::Full, &ConsentScope::Passive));
        assert!(guard.consent_scope_covers(&ConsentScope::Active, &ConsentScope::Passive));
        assert!(!guard.consent_scope_covers(&ConsentScope::Passive, &ConsentScope::Active));
        assert!(!guard.consent_scope_covers(&ConsentScope::Active, &ConsentScope::Full));
    }

    #[tokio::test]
    async fn test_validation_cache() {
        let mut guard = SafeModeGuard::with_default_config();
        let target = create_test_target(ConsentScope::Active);
        let consent = create_test_consent(target.id, ConsentScope::Active, None);

        // First call should cache the result
        let result1 = guard.validate_consent(target.id, ConsentScope::Passive, &[consent.clone()]).await.unwrap();
        
        // Second call should use cached result
        let result2 = guard.validate_consent(target.id, ConsentScope::Passive, &[consent]).await.unwrap();
        
        assert_eq!(result1, result2);
        assert!(guard.validation_cache.len() > 0);
        
        // Clear cache
        guard.clear_cache();
        assert_eq!(guard.validation_cache.len(), 0);
    }
}
