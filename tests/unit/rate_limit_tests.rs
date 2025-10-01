/// Unit tests for rate limit enforcement functionality
/// These tests verify the rate limiting system implementation

#[cfg(test)]
mod rate_limit_tests {
    use std::time::{Duration, Instant};
    use std::collections::HashMap;
    use reconbot::core::rate_limit::{RateLimitManager, RateLimitConfig, RateLimitType, HttpRequestLimit, PortScanLimit, DnsQueryLimit};
    use reconbot::models::{Target, Priority, TargetStatus, ConsentScope};
    use chrono::Utc;
    use uuid::Uuid;

    fn create_test_target(domain: &str) -> Target {
        let now = Utc::now();
        Target {
            id: Uuid::new_v4(),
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
        // Test basic rate limiting functionality
        let config = RateLimitConfig {
            enabled: true,
            http_request_limit: HttpRequestLimit {
                max_requests_per_minute: 5,
                burst_capacity: 5,
                time_window: chrono::Duration::minutes(1),
            },
            port_scan_limit: PortScanLimit {
                max_ports_per_second: 100,
                burst_capacity: 200,
                time_window: chrono::Duration::seconds(60),
            },
            dns_query_limit: DnsQueryLimit {
                max_queries_per_minute: 60,
                burst_capacity: 20,
                time_window: chrono::Duration::minutes(1),
            },
            default_burst_multiplier: 2.0,
            warning_threshold: 80.0,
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
        assert!(result.denial_reason.is_some(), "Should have denial reason");
    }
    
    #[tokio::test]
    async fn test_token_bucket_algorithm() {
        // Test token bucket style rate limiting with real manager
        let config = RateLimitConfig {
            enabled: true,
            http_request_limit: HttpRequestLimit {
                max_requests_per_minute: 3,
                burst_capacity: 3,
                time_window: chrono::Duration::minutes(1),
            },
            port_scan_limit: PortScanLimit {
                max_ports_per_second: 100,
                burst_capacity: 200,
                time_window: chrono::Duration::seconds(60),
            },
            dns_query_limit: DnsQueryLimit {
                max_queries_per_minute: 60,
                burst_capacity: 20,
                time_window: chrono::Duration::minutes(1),
            },
            default_burst_multiplier: 2.0,
            warning_threshold: 80.0,
        };

        let manager = RateLimitManager::new(config);
        let target = create_test_target("example.com");

        // Use up all tokens
        let result1 = manager.check_rate_limit(&target, RateLimitType::HttpRequest, 1.0).unwrap();
        assert!(result1.allowed, "Should have token 1");
        
        let result2 = manager.check_rate_limit(&target, RateLimitType::HttpRequest, 1.0).unwrap();
        assert!(result2.allowed, "Should have token 2");
        
        let result3 = manager.check_rate_limit(&target, RateLimitType::HttpRequest, 1.0).unwrap();
        assert!(result3.allowed, "Should have token 3");
        
        let result4 = manager.check_rate_limit(&target, RateLimitType::HttpRequest, 1.0).unwrap();
        assert!(!result4.allowed, "Should be out of tokens");

        // Should have tokens again after refill (requires time passing in real implementation)
        // For now, just verify the token bucket is working
        assert!(result4.recommended_delay.is_some(), "Should have recommended delay when rate limited");
    }
    
    #[tokio::test]
    async fn test_per_target_rate_limiting() {
        // Test that rate limits are isolated per target
        let config = RateLimitConfig {
            enabled: true,
            http_request_limit: HttpRequestLimit {
                max_requests_per_minute: 2,
                burst_capacity: 2,
                time_window: chrono::Duration::minutes(1),
            },
            port_scan_limit: PortScanLimit {
                max_ports_per_second: 100,
                burst_capacity: 200,
                time_window: chrono::Duration::seconds(60),
            },
            dns_query_limit: DnsQueryLimit {
                max_queries_per_minute: 60,
                burst_capacity: 20,
                time_window: chrono::Duration::minutes(1),
            },
            default_burst_multiplier: 2.0,
            warning_threshold: 80.0,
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
        // Test burst protection
        let config = RateLimitConfig {
            enabled: true,
            http_request_limit: HttpRequestLimit {
                max_requests_per_minute: 5,
                burst_capacity: 5,
                time_window: chrono::Duration::minutes(1),
            },
            port_scan_limit: PortScanLimit {
                max_ports_per_second: 100,
                burst_capacity: 200,
                time_window: chrono::Duration::seconds(60),
            },
            dns_query_limit: DnsQueryLimit {
                max_queries_per_minute: 60,
                burst_capacity: 20,
                time_window: chrono::Duration::minutes(1),
            },
            default_burst_multiplier: 2.0,
            warning_threshold: 80.0,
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
}
