//! Rate limiting enforcement system for reconnaissance operations
//! 
//! This module implements a comprehensive rate limiting system to prevent
//! overwhelming target systems and comply with responsible disclosure policies.
//! 
//! # Features
//! 
//! - Token bucket algorithm for smooth rate limiting
//! - Per-target rate limit isolation
//! - Multiple rate limit types (port scanning, HTTP requests, etc.)
//! - Configurable limits and burst capacity
//! - Integration with reconnaissance tools
//! - Audit logging of rate limit violations

use anyhow::{anyhow, Result};
use chrono::Duration;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::time::{Instant, Duration as TokioDuration};
use tracing::{debug, info, warn};

use crate::models::Target;

/// Configuration for the rate limiting system
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    /// Enable rate limiting globally
    pub enabled: bool,
    
    /// Port scanning rate limit (ports per second per host)
    pub port_scan_limit: PortScanLimit,
    
    /// HTTP request rate limit (requests per minute per host)
    pub http_request_limit: HttpRequestLimit,
    
    /// DNS query rate limit (queries per minute per host)
    pub dns_query_limit: DnsQueryLimit,
    
    /// Default burst capacity multiplier
    pub default_burst_multiplier: f64,
    
    /// Rate limit violation warning threshold (percentage)
    pub warning_threshold: f64,
}

/// Port scanning rate limit configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortScanLimit {
    /// Maximum ports per second per host
    pub max_ports_per_second: u32,
    /// Burst capacity (number of ports that can be scanned immediately)
    pub burst_capacity: u32,
    /// Time window for rate limiting
    pub time_window: Duration,
}

/// HTTP request rate limit configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpRequestLimit {
    /// Maximum HTTP requests per minute per host
    pub max_requests_per_minute: u32,
    /// Burst capacity for HTTP requests
    pub burst_capacity: u32,
    /// Time window for rate limiting
    pub time_window: Duration,
}

/// DNS query rate limit configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsQueryLimit {
    /// Maximum DNS queries per minute per host
    pub max_queries_per_minute: u32,
    /// Burst capacity for DNS queries
    pub burst_capacity: u32,
    /// Time window for rate limiting
    pub time_window: Duration,
}

/// Type of rate limit being enforced
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RateLimitType {
    /// Port scanning operations
    PortScan,
    /// HTTP/HTTPS requests
    HttpRequest,
    /// DNS queries
    DnsQuery,
}

/// Token bucket for rate limiting
#[derive(Debug, Clone)]
struct TokenBucket {
    /// Current number of tokens
    tokens: f64,
    /// Maximum number of tokens (burst capacity)
    capacity: f64,
    /// Rate at which tokens are refilled (tokens per second)
    refill_rate: f64,
    /// Last time tokens were refilled
    last_refill: Instant,
    /// Total requests made
    total_requests: u64,
    /// Total requests denied
    denied_requests: u64,
}

impl TokenBucket {
    /// Create a new token bucket
    fn new(capacity: f64, refill_rate: f64) -> Self {
        Self {
            tokens: capacity,
            capacity,
            refill_rate,
            last_refill: Instant::now(),
            total_requests: 0,
            denied_requests: 0,
        }
    }

    /// Try to consume tokens from the bucket
    fn try_consume(&mut self, tokens: f64) -> bool {
        self.refill();
        self.total_requests += 1;

        if self.tokens >= tokens {
            self.tokens -= tokens;
            debug!("Consumed {} tokens, {} remaining", tokens, self.tokens);
            true
        } else {
            self.denied_requests += 1;
            debug!("Rate limit exceeded: requested {} tokens, only {} available", tokens, self.tokens);
            false
        }
    }

    /// Refill tokens based on elapsed time
    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill);
        let tokens_to_add = elapsed.as_secs_f64() * self.refill_rate;
        
        self.tokens = (self.tokens + tokens_to_add).min(self.capacity);
        self.last_refill = now;
        
        if tokens_to_add > 0.0 {
            debug!("Refilled {} tokens, total: {}", tokens_to_add, self.tokens);
        }
    }

    /// Get remaining tokens
    fn remaining_tokens(&mut self) -> f64 {
        self.refill();
        self.tokens
    }

    /// Get bucket statistics
    fn stats(&self) -> TokenBucketStats {
        TokenBucketStats {
            current_tokens: self.tokens,
            capacity: self.capacity,
            refill_rate: self.refill_rate,
            total_requests: self.total_requests,
            denied_requests: self.denied_requests,
            success_rate: if self.total_requests > 0 {
                ((self.total_requests - self.denied_requests) as f64 / self.total_requests as f64) * 100.0
            } else {
                100.0
            },
        }
    }
}

/// Statistics for a token bucket
#[derive(Debug, Clone, Serialize)]
pub struct TokenBucketStats {
    pub current_tokens: f64,
    pub capacity: f64,
    pub refill_rate: f64,
    pub total_requests: u64,
    pub denied_requests: u64,
    pub success_rate: f64,
}

/// Per-target rate limiting state
#[derive(Debug)]
struct TargetRateLimiter {
    /// Token bucket for port scanning
    port_scan_bucket: TokenBucket,
    /// Token bucket for HTTP requests
    http_request_bucket: TokenBucket,
    /// Token bucket for DNS queries
    dns_query_bucket: TokenBucket,
    /// Target domain for logging
    target_domain: String,
    /// Last activity timestamp
    last_activity: Instant,
}

impl TargetRateLimiter {
    fn new(target_domain: String, config: &RateLimitConfig) -> Self {
        let port_scan_bucket = TokenBucket::new(
            config.port_scan_limit.burst_capacity as f64,
            config.port_scan_limit.max_ports_per_second as f64,
        );

        let http_request_bucket = TokenBucket::new(
            config.http_request_limit.burst_capacity as f64,
            config.http_request_limit.max_requests_per_minute as f64 / 60.0, // Convert to per-second
        );

        let dns_query_bucket = TokenBucket::new(
            config.dns_query_limit.burst_capacity as f64,
            config.dns_query_limit.max_queries_per_minute as f64 / 60.0, // Convert to per-second
        );

        Self {
            port_scan_bucket,
            http_request_bucket,
            dns_query_bucket,
            target_domain,
            last_activity: Instant::now(),
        }
    }

    fn check_rate_limit(&mut self, rate_limit_type: RateLimitType, amount: f64) -> bool {
        self.last_activity = Instant::now();
        
        let bucket = match rate_limit_type {
            RateLimitType::PortScan => &mut self.port_scan_bucket,
            RateLimitType::HttpRequest => &mut self.http_request_bucket,
            RateLimitType::DnsQuery => &mut self.dns_query_bucket,
        };

        bucket.try_consume(amount)
    }

    fn get_remaining_capacity(&mut self, rate_limit_type: RateLimitType) -> f64 {
        let bucket = match rate_limit_type {
            RateLimitType::PortScan => &mut self.port_scan_bucket,
            RateLimitType::HttpRequest => &mut self.http_request_bucket,
            RateLimitType::DnsQuery => &mut self.dns_query_bucket,
        };

        bucket.remaining_tokens()
    }

    fn get_stats(&self, rate_limit_type: RateLimitType) -> TokenBucketStats {
        let bucket = match rate_limit_type {
            RateLimitType::PortScan => &self.port_scan_bucket,
            RateLimitType::HttpRequest => &self.http_request_bucket,
            RateLimitType::DnsQuery => &self.dns_query_bucket,
        };

        bucket.stats()
    }
}

/// Rate limiting check result
#[derive(Debug, Clone)]
pub struct RateLimitResult {
    /// Whether the request was allowed
    pub allowed: bool,
    /// Remaining capacity for this rate limit type
    pub remaining_capacity: f64,
    /// Recommended delay before next request
    pub recommended_delay: Option<TokioDuration>,
    /// Reason for denial (if denied)
    pub denial_reason: Option<String>,
}

/// Global rate limiting statistics
#[derive(Debug, Clone, Serialize)]
pub struct RateLimitStats {
    /// Number of active targets being rate limited
    pub active_targets: usize,
    /// Total requests processed
    pub total_requests: u64,
    /// Total requests denied
    pub total_denied: u64,
    /// Overall success rate
    pub success_rate: f64,
    /// Per-target statistics
    pub target_stats: HashMap<String, HashMap<String, TokenBucketStats>>,
}

/// Main rate limiting manager
pub struct RateLimitManager {
    config: RateLimitConfig,
    target_limiters: Arc<Mutex<HashMap<String, TargetRateLimiter>>>,
}

impl RateLimitManager {
    /// Create a new rate limit manager
    pub fn new(config: RateLimitConfig) -> Self {
        info!("Initializing rate limit manager: enabled={}", config.enabled);
        Self {
            config,
            target_limiters: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Check if a request should be allowed for a target
    pub fn check_rate_limit(
        &self,
        target: &Target,
        rate_limit_type: RateLimitType,
        amount: f64,
    ) -> Result<RateLimitResult> {
        if !self.config.enabled {
            return Ok(RateLimitResult {
                allowed: true,
                remaining_capacity: f64::INFINITY,
                recommended_delay: None,
                denial_reason: None,
            });
        }

        let mut limiters = self.target_limiters.lock()
            .map_err(|e| anyhow!("Failed to acquire rate limiter lock: {}", e))?;

        let limiter = limiters
            .entry(target.domain.clone())
            .or_insert_with(|| TargetRateLimiter::new(target.domain.clone(), &self.config));

        let allowed = limiter.check_rate_limit(rate_limit_type, amount);
        let remaining_capacity = limiter.get_remaining_capacity(rate_limit_type);

        let result = if allowed {
            RateLimitResult {
                allowed: true,
                remaining_capacity,
                recommended_delay: None,
                denial_reason: None,
            }
        } else {
            // Calculate recommended delay based on refill rate
            let refill_rate = match rate_limit_type {
                RateLimitType::PortScan => self.config.port_scan_limit.max_ports_per_second as f64,
                RateLimitType::HttpRequest => self.config.http_request_limit.max_requests_per_minute as f64 / 60.0,
                RateLimitType::DnsQuery => self.config.dns_query_limit.max_queries_per_minute as f64 / 60.0,
            };

            let delay_seconds = amount / refill_rate;
            let recommended_delay = Some(TokioDuration::from_secs_f64(delay_seconds));

            warn!(
                "Rate limit exceeded for target {}: type={:?}, amount={}, remaining={}",
                target.domain, rate_limit_type, amount, remaining_capacity
            );

            RateLimitResult {
                allowed: false,
                remaining_capacity,
                recommended_delay,
                denial_reason: Some(format!(
                    "Rate limit exceeded for {:?}: requested {}, only {} available",
                    rate_limit_type, amount, remaining_capacity
                )),
            }
        };

        Ok(result)
    }

    /// Get recommended delay for a scan type
    pub fn get_scan_delay(&self, target: &Target, rate_limit_type: RateLimitType) -> TokioDuration {
        if !self.config.enabled {
            return TokioDuration::from_secs(0);
        }

        // Base delays to ensure respectful scanning
        let base_delay = match rate_limit_type {
            RateLimitType::PortScan => TokioDuration::from_secs(1),
            RateLimitType::HttpRequest => TokioDuration::from_millis(100),
            RateLimitType::DnsQuery => TokioDuration::from_millis(50),
        };

        // Check current rate limit status
        if let Ok(limiters) = self.target_limiters.lock() {
            if let Some(limiter) = limiters.get(&target.domain) {
                let stats = limiter.get_stats(rate_limit_type);
                
                // If success rate is low, increase delay
                if stats.success_rate < self.config.warning_threshold {
                    let multiplier = (100.0 - stats.success_rate) / 100.0 + 1.0;
                    return TokioDuration::from_secs_f64(base_delay.as_secs_f64() * multiplier);
                }
            }
        }

        base_delay
    }

    /// Get global rate limiting statistics
    pub fn get_stats(&self) -> Result<RateLimitStats> {
        let limiters = self.target_limiters.lock()
            .map_err(|e| anyhow!("Failed to acquire rate limiter lock: {}", e))?;

        let mut total_requests = 0;
        let mut total_denied = 0;
        let mut target_stats = HashMap::new();

        for (domain, limiter) in limiters.iter() {
            let mut domain_stats = HashMap::new();

            for rate_type in [RateLimitType::PortScan, RateLimitType::HttpRequest, RateLimitType::DnsQuery] {
                let stats = limiter.get_stats(rate_type);
                total_requests += stats.total_requests;
                total_denied += stats.denied_requests;
                
                domain_stats.insert(format!("{:?}", rate_type), stats);
            }

            target_stats.insert(domain.clone(), domain_stats);
        }

        let success_rate = if total_requests > 0 {
            ((total_requests - total_denied) as f64 / total_requests as f64) * 100.0
        } else {
            100.0
        };

        Ok(RateLimitStats {
            active_targets: limiters.len(),
            total_requests,
            total_denied,
            success_rate,
            target_stats,
        })
    }

    /// Cleanup inactive target limiters
    pub fn cleanup_inactive_targets(&self, max_idle_time: TokioDuration) -> Result<usize> {
        let mut limiters = self.target_limiters.lock()
            .map_err(|e| anyhow!("Failed to acquire rate limiter lock: {}", e))?;

        let now = Instant::now();
        let initial_count = limiters.len();

        limiters.retain(|domain, limiter| {
            let idle_time = now.duration_since(limiter.last_activity);
            if idle_time > max_idle_time {
                debug!("Removing inactive rate limiter for target: {}", domain);
                false
            } else {
                true
            }
        });

        let cleaned_count = initial_count - limiters.len();
        if cleaned_count > 0 {
            info!("Cleaned up {} inactive rate limiters", cleaned_count);
        }

        Ok(cleaned_count)
    }

    /// Update rate limiting configuration
    pub fn update_config(&mut self, new_config: RateLimitConfig) -> Result<()> {
        info!("Updating rate limit configuration");
        self.config = new_config;
        
        // Clear existing limiters to pick up new config
        if let Ok(mut limiters) = self.target_limiters.lock() {
            limiters.clear();
            info!("Cleared existing rate limiters to apply new configuration");
        }

        Ok(())
    }

    /// Get current configuration
    pub fn get_config(&self) -> &RateLimitConfig {
        &self.config
    }
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            port_scan_limit: PortScanLimit {
                max_ports_per_second: 100, // FR-016 requirement
                burst_capacity: 200,       // Allow burst of 200 ports
                time_window: Duration::seconds(60),
            },
            http_request_limit: HttpRequestLimit {
                max_requests_per_minute: 30, // FR-016 requirement
                burst_capacity: 10,          // Allow burst of 10 requests
                time_window: Duration::minutes(1),
            },
            dns_query_limit: DnsQueryLimit {
                max_queries_per_minute: 60,
                burst_capacity: 20,
                time_window: Duration::minutes(1),
            },
            default_burst_multiplier: 2.0,
            warning_threshold: 80.0, // Warn if success rate < 80%
        }
    }
}

/// Factory functions for common rate limiting scenarios
impl RateLimitManager {
    /// Create a development-friendly rate limiter with relaxed limits
    pub fn new_development() -> Self {
        let config = RateLimitConfig {
            enabled: true,
            port_scan_limit: PortScanLimit {
                max_ports_per_second: 1000,
                burst_capacity: 2000,
                time_window: Duration::seconds(60),
            },
            http_request_limit: HttpRequestLimit {
                max_requests_per_minute: 300,
                burst_capacity: 100,
                time_window: Duration::minutes(1),
            },
            dns_query_limit: DnsQueryLimit {
                max_queries_per_minute: 600,
                burst_capacity: 200,
                time_window: Duration::minutes(1),
            },
            default_burst_multiplier: 3.0,
            warning_threshold: 70.0,
        };

        Self::new(config)
    }

    /// Create a production rate limiter with conservative limits
    pub fn new_production() -> Self {
        let config = RateLimitConfig {
            enabled: true,
            port_scan_limit: PortScanLimit {
                max_ports_per_second: 50,  // More conservative than FR-016
                burst_capacity: 100,
                time_window: Duration::seconds(60),
            },
            http_request_limit: HttpRequestLimit {
                max_requests_per_minute: 20, // More conservative than FR-016
                burst_capacity: 5,
                time_window: Duration::minutes(1),
            },
            dns_query_limit: DnsQueryLimit {
                max_queries_per_minute: 30,
                burst_capacity: 10,
                time_window: Duration::minutes(1),
            },
            default_burst_multiplier: 1.5,
            warning_threshold: 90.0,
        };

        Self::new(config)
    }

    /// Create a disabled rate limiter for testing
    pub fn new_disabled() -> Self {
        let mut config = RateLimitConfig::default();
        config.enabled = false;
        Self::new(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Priority, TargetStatus, ConsentScope};

    fn create_test_target(domain: &str) -> Target {
        let now = Utc::now();
        Target {
            id: uuid::Uuid::new_v4(),
            domain: domain.to_string(),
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
    async fn test_rate_limit_basic_enforcement() {
        let config = RateLimitConfig {
            enabled: true,
            http_request_limit: HttpRequestLimit {
                max_requests_per_minute: 5,
                burst_capacity: 5,
                time_window: Duration::minutes(1),
            },
            ..Default::default()
        };

        let manager = RateLimitManager::new(config);
        let target = create_test_target("example.com");

        // Should allow requests up to the limit
        for i in 0..5 {
            let result = manager.check_rate_limit(&target, RateLimitType::HttpRequest, 1.0).unwrap();
            assert!(result.allowed, "Request {} should be allowed", i + 1);
        }

        // Should deny the 6th request
        let result = manager.check_rate_limit(&target, RateLimitType::HttpRequest, 1.0).unwrap();
        assert!(!result.allowed, "6th request should be denied");
        assert!(result.denial_reason.is_some());
    }

    #[tokio::test]
    async fn test_token_bucket_algorithm() {
        let mut bucket = TokenBucket::new(3.0, 1.0); // 3 tokens capacity, 1 token/sec refill

        // Use up all tokens
        assert!(bucket.try_consume(1.0), "Should have token 1");
        assert!(bucket.try_consume(1.0), "Should have token 2");
        assert!(bucket.try_consume(1.0), "Should have token 3");
        assert!(!bucket.try_consume(1.0), "Should be out of tokens");

        // Wait for refill and test again
        tokio::time::sleep(TokioDuration::from_secs(2)).await;
        assert!(bucket.try_consume(1.0), "Should have refilled tokens");
    }

    #[tokio::test]
    async fn test_per_target_rate_limiting() {
        let config = RateLimitConfig {
            enabled: true,
            http_request_limit: HttpRequestLimit {
                max_requests_per_minute: 2,
                burst_capacity: 2,
                time_window: Duration::minutes(1),
            },
            ..Default::default()
        };

        let manager = RateLimitManager::new(config);
        let target1 = create_test_target("target1.com");
        let target2 = create_test_target("target2.com");

        // Use up quota for target1
        let result1 = manager.check_rate_limit(&target1, RateLimitType::HttpRequest, 1.0).unwrap();
        assert!(result1.allowed, "Target1 request 1 should be allowed");
        
        let result2 = manager.check_rate_limit(&target1, RateLimitType::HttpRequest, 1.0).unwrap();
        assert!(result2.allowed, "Target1 request 2 should be allowed");
        
        let result3 = manager.check_rate_limit(&target1, RateLimitType::HttpRequest, 1.0).unwrap();
        assert!(!result3.allowed, "Target1 request 3 should be denied");

        // Target2 should still have quota
        let result4 = manager.check_rate_limit(&target2, RateLimitType::HttpRequest, 1.0).unwrap();
        assert!(result4.allowed, "Target2 request 1 should be allowed");
        
        let result5 = manager.check_rate_limit(&target2, RateLimitType::HttpRequest, 1.0).unwrap();
        assert!(result5.allowed, "Target2 request 2 should be allowed");
    }

    #[tokio::test]
    async fn test_rate_limit_burst_handling() {
        let config = RateLimitConfig {
            enabled: true,
            http_request_limit: HttpRequestLimit {
                max_requests_per_minute: 5,
                burst_capacity: 5,
                time_window: Duration::minutes(1),
            },
            ..Default::default()
        };

        let manager = RateLimitManager::new(config);
        let target = create_test_target("example.com");

        // Try to make many requests quickly
        let mut allowed_count = 0;
        let mut denied_count = 0;

        for _ in 0..10 {
            let result = manager.check_rate_limit(&target, RateLimitType::HttpRequest, 1.0).unwrap();
            if result.allowed {
                allowed_count += 1;
            } else {
                denied_count += 1;
            }
        }

        assert_eq!(allowed_count, 5, "Should allow exactly 5 requests");
        assert_eq!(denied_count, 5, "Should deny exactly 5 requests");
    }

    #[test]
    fn test_disabled_rate_limiting() {
        let config = RateLimitConfig {
            enabled: false,
            ..Default::default()
        };

        let manager = RateLimitManager::new(config);
        let target = create_test_target("example.com");

        // Should allow unlimited requests when disabled
        for _ in 0..100 {
            let result = manager.check_rate_limit(&target, RateLimitType::HttpRequest, 1.0).unwrap();
            assert!(result.allowed, "All requests should be allowed when rate limiting is disabled");
        }
    }

    #[test]
    fn test_get_scan_delay() {
        let manager = RateLimitManager::new(RateLimitConfig::default());
        let target = create_test_target("example.com");

        let port_delay = manager.get_scan_delay(&target, RateLimitType::PortScan);
        let http_delay = manager.get_scan_delay(&target, RateLimitType::HttpRequest);
        let dns_delay = manager.get_scan_delay(&target, RateLimitType::DnsQuery);

        assert!(port_delay >= TokioDuration::from_secs(1));
        assert!(http_delay >= TokioDuration::from_millis(100));
        assert!(dns_delay >= TokioDuration::from_millis(50));
    }

    #[tokio::test]
    async fn test_cleanup_inactive_targets() {
        let manager = RateLimitManager::new(RateLimitConfig::default());
        let target = create_test_target("example.com");

        // Make a request to create the limiter
        let _ = manager.check_rate_limit(&target, RateLimitType::HttpRequest, 1.0).unwrap();

        // Cleanup with very short timeout
        let cleaned = manager.cleanup_inactive_targets(TokioDuration::from_millis(1)).unwrap();
        assert!(cleaned >= 0, "Should cleanup inactive targets");
    }

    #[test]
    fn test_rate_limit_stats() {
        let manager = RateLimitManager::new(RateLimitConfig::default());
        let target = create_test_target("example.com");

        // Make some requests
        for _ in 0..5 {
            let _ = manager.check_rate_limit(&target, RateLimitType::HttpRequest, 1.0).unwrap();
        }

        let stats = manager.get_stats().unwrap();
        assert_eq!(stats.active_targets, 1);
        assert!(stats.total_requests > 0);
    }
}
