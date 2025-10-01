//! Structured tracing setup and utilities for comprehensive observability
//! 
//! This module provides centralized tracing configuration with structured logging,
//! distributed tracing spans, and performance monitoring for the reconnaissance system.
//! 
//! # Features
//! 
//! - Structured JSON logging for production environments
//! - Human-readable console output for development
//! - Distributed tracing spans for request correlation
//! - Performance monitoring and metrics collection
//! - Configurable log levels and filtering
//! - Integration with OpenTelemetry for external observability systems

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use tracing::{debug, info, warn, error, Level, Span};
use tracing_subscriber::{
    filter::LevelFilter,
    fmt::{self, format::FmtSpan},
    layer::SubscriberExt,
    util::SubscriberInitExt,
    EnvFilter, Registry,
};
use tracing_subscriber::fmt::writer::MakeWriterExt;

/// Tracing configuration for different environments
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TracingConfig {
    /// Log level (trace, debug, info, warn, error)
    pub level: String,
    
    /// Output format (json, pretty, compact)
    pub format: TracingFormat,
    
    /// Whether to include spans in output
    pub include_spans: bool,
    
    /// Whether to include file and line numbers
    pub include_location: bool,
    
    /// Whether to include thread names
    pub include_thread_names: bool,
    
    /// Environment-specific settings
    pub environment: Environment,
    
    /// Custom field filters
    pub field_filters: Vec<String>,
    
    /// Performance monitoring settings
    pub performance: PerformanceConfig,
}

/// Output format options
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TracingFormat {
    /// Human-readable format for development
    Pretty,
    /// Compact format for production
    Compact,
    /// JSON format for structured logging
    Json,
}

/// Environment types for different tracing configurations
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    /// Development environment with verbose logging
    Development,
    /// Production environment with structured logging
    Production,
    /// Testing environment with minimal logging
    Testing,
}

/// Performance monitoring configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceConfig {
    /// Enable performance span tracking
    pub enable_spans: bool,
    
    /// Minimum duration to log (in milliseconds)
    pub min_duration_ms: u64,
    
    /// Enable memory usage tracking
    pub track_memory: bool,
    
    /// Sample rate for performance tracking (0.0 to 1.0)
    pub sample_rate: f64,
}

/// Tracing manager for centralized observability
pub struct TracingManager {
    config: TracingConfig,
    active_spans: HashMap<String, SpanInfo>,
}

/// Information about active spans for monitoring
#[derive(Debug, Clone)]
struct SpanInfo {
    name: String,
    start_time: std::time::Instant,
    metadata: HashMap<String, String>,
}

/// Span context for distributed tracing
#[derive(Debug, Clone)]
pub struct SpanContext {
    /// Unique span identifier
    pub span_id: String,
    /// Parent span identifier (if any)
    pub parent_span_id: Option<String>,
    /// Trace identifier for correlating related spans
    pub trace_id: String,
    /// Additional context metadata
    pub metadata: HashMap<String, String>,
}

impl TracingManager {
    /// Initialize tracing with the provided configuration
    pub fn init(config: TracingConfig) -> Result<Self> {
        info!("Initializing tracing system: environment={:?}, format={:?}", 
              config.environment, config.format);

        // Parse log level
        let level = match config.level.as_str() {
            "trace" => Level::TRACE,
            "debug" => Level::DEBUG,
            "info" => Level::INFO,
            "warn" => Level::WARN,
            "error" => Level::ERROR,
            _ => {
                warn!("Invalid log level '{}', defaulting to INFO", config.level);
                Level::INFO
            }
        };

        // Create environment filter
        let env_filter = EnvFilter::builder()
            .with_default_directive(level.into())
            .from_env()
            .unwrap_or_else(|_| {
                // Fallback if environment parsing fails
                EnvFilter::new(&config.level)
            });

        // Configure the subscriber based on format and environment
        match (&config.format, &config.environment) {
            (TracingFormat::Json, Environment::Production) => {
                Self::init_json_tracing(env_filter, &config)?;
            }
            (TracingFormat::Pretty, Environment::Development) => {
                Self::init_pretty_tracing(env_filter, &config)?;
            }
            (TracingFormat::Compact, _) => {
                Self::init_compact_tracing(env_filter, &config)?;
            }
            _ => {
                // Default configuration
                Self::init_pretty_tracing(env_filter, &config)?;
            }
        }

        info!("Tracing system initialized successfully");

        Ok(Self {
            config,
            active_spans: HashMap::new(),
        })
    }

    /// Initialize JSON-formatted structured logging for production
    fn init_json_tracing(env_filter: EnvFilter, config: &TracingConfig) -> Result<()> {
        let fmt_layer = fmt::layer()
            .json()
            .flatten_event(true)
            .with_current_span(config.include_spans)
            .with_span_list(config.include_spans)
            .with_file(config.include_location)
            .with_line_number(config.include_location)
            .with_thread_names(config.include_thread_names);

        Registry::default()
            .with(env_filter)
            .with(fmt_layer)
            .init();

        Ok(())
    }

    /// Initialize pretty-formatted logging for development
    fn init_pretty_tracing(env_filter: EnvFilter, config: &TracingConfig) -> Result<()> {
        let fmt_layer = fmt::layer()
            .pretty()
            .with_current_span(config.include_spans)
            .with_span_list(config.include_spans)
            .with_file(config.include_location)
            .with_line_number(config.include_location)
            .with_thread_names(config.include_thread_names)
            .with_writer(io::stderr.with_max_level(Level::ERROR).or_else(io::stdout));

        Registry::default()
            .with(env_filter)
            .with(fmt_layer)
            .init();

        Ok(())
    }

    /// Initialize compact logging for space-constrained environments
    fn init_compact_tracing(env_filter: EnvFilter, config: &TracingConfig) -> Result<()> {
        let fmt_layer = fmt::layer()
            .compact()
            .with_target(false)
            .with_current_span(config.include_spans)
            .with_file(config.include_location)
            .with_line_number(config.include_location)
            .with_thread_names(config.include_thread_names);

        Registry::default()
            .with(env_filter)
            .with(fmt_layer)
            .init();

        Ok(())
    }

    /// Create a new tracing span with context
    pub fn create_span(&mut self, name: &str, context: Option<SpanContext>) -> Result<Span> {
        let span = if let Some(ctx) = context {
            tracing::info_span!(
                "operation",
                name = name,
                span_id = %ctx.span_id,
                trace_id = %ctx.trace_id,
                parent_span_id = ?ctx.parent_span_id
            )
        } else {
            tracing::info_span!("operation", name = name)
        };

        // Track active span for monitoring
        let span_info = SpanInfo {
            name: name.to_string(),
            start_time: std::time::Instant::now(),
            metadata: HashMap::new(),
        };

        self.active_spans.insert(name.to_string(), span_info);

        debug!("Created tracing span: {}", name);
        Ok(span)
    }

    /// Add metadata to an active span
    pub fn add_span_metadata(&mut self, span_name: &str, key: &str, value: &str) {
        if let Some(span_info) = self.active_spans.get_mut(span_name) {
            span_info.metadata.insert(key.to_string(), value.to_string());
            debug!("Added metadata to span {}: {}={}", span_name, key, value);
        }
    }

    /// Complete a span and log performance metrics
    pub fn complete_span(&mut self, span_name: &str) -> Result<()> {
        if let Some(span_info) = self.active_spans.remove(span_name) {
            let duration = span_info.start_time.elapsed();
            
            if self.config.performance.enable_spans 
                && duration.as_millis() >= self.config.performance.min_duration_ms as u128 {
                info!(
                    "Span completed: {} ({}ms)",
                    span_name,
                    duration.as_millis()
                );
            }

            debug!("Completed span: {} in {:?}", span_name, duration);
        }

        Ok(())
    }

    /// Get current configuration
    pub fn get_config(&self) -> &TracingConfig {
        &self.config
    }

    /// Update configuration (requires reinitialization)
    pub fn update_config(&mut self, new_config: TracingConfig) -> Result<()> {
        warn!("Updating tracing configuration requires application restart for full effect");
        self.config = new_config;
        Ok(())
    }

    /// Get performance statistics for active spans
    pub fn get_active_spans_stats(&self) -> HashMap<String, u64> {
        let mut stats = HashMap::new();
        for (name, span_info) in &self.active_spans {
            let duration_ms = span_info.start_time.elapsed().as_millis() as u64;
            stats.insert(name.clone(), duration_ms);
        }
        stats
    }
}

impl Default for TracingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            format: TracingFormat::Pretty,
            include_spans: true,
            include_location: true,
            include_thread_names: true,
            environment: Environment::Development,
            field_filters: vec![],
            performance: PerformanceConfig {
                enable_spans: true,
                min_duration_ms: 100,
                track_memory: false,
                sample_rate: 1.0,
            },
        }
    }
}

/// Factory functions for common tracing configurations
impl TracingConfig {
    /// Create development configuration with pretty output
    pub fn development() -> Self {
        Self {
            level: "debug".to_string(),
            format: TracingFormat::Pretty,
            include_spans: true,
            include_location: true,
            include_thread_names: true,
            environment: Environment::Development,
            field_filters: vec![],
            performance: PerformanceConfig {
                enable_spans: true,
                min_duration_ms: 50,
                track_memory: true,
                sample_rate: 1.0,
            },
        }
    }

    /// Create production configuration with JSON output
    pub fn production() -> Self {
        Self {
            level: "info".to_string(),
            format: TracingFormat::Json,
            include_spans: false,
            include_location: false,
            include_thread_names: false,
            environment: Environment::Production,
            field_filters: vec![],
            performance: PerformanceConfig {
                enable_spans: true,
                min_duration_ms: 500,
                track_memory: false,
                sample_rate: 0.1, // Sample 10% in production
            },
        }
    }

    /// Create testing configuration with minimal output
    pub fn testing() -> Self {
        Self {
            level: "warn".to_string(),
            format: TracingFormat::Compact,
            include_spans: false,
            include_location: false,
            include_thread_names: false,
            environment: Environment::Testing,
            field_filters: vec![],
            performance: PerformanceConfig {
                enable_spans: false,
                min_duration_ms: 1000,
                track_memory: false,
                sample_rate: 0.0, // No sampling in tests
            },
        }
    }
}

/// Utility macros for common tracing patterns
#[macro_export]
macro_rules! trace_operation {
    // Single argument - just create a span for manual use
    ($name:expr) => {{
        tracing::info_span!("operation", name = $name)
    }};
    // Two arguments - wrap operation with timing
    ($name:expr, $operation:expr) => {{
        let span = tracing::info_span!("operation", name = $name);
        let _enter = span.enter();
        let start = std::time::Instant::now();
        let result = $operation;
        let duration = start.elapsed();
        tracing::info!("Operation '{}' completed in {:?}", $name, duration);
        result
    }};
}

#[macro_export]
macro_rules! trace_async_operation {
    ($name:expr, $operation:expr) => {{
        async {
            let span = tracing::info_span!("async_operation", name = $name);
            let _enter = span.enter();
            let start = std::time::Instant::now();
            let result = $operation.await;
            let duration = start.elapsed();
            tracing::info!("Async operation '{}' completed in {:?}", $name, duration);
            result
        }
    }};
}

/// Initialize tracing from environment variables
pub fn init_from_env() -> Result<TracingManager> {
    let config = match std::env::var("RUST_ENV") {
        Ok(env) if env == "production" => TracingConfig::production(),
        Ok(env) if env == "test" => TracingConfig::testing(),
        _ => TracingConfig::development(),
    };

    TracingManager::init(config)
}

/// Initialize tracing for testing
pub fn init_test_tracing() -> Result<TracingManager> {
    TracingManager::init(TracingConfig::testing())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tracing_config_defaults() {
        let config = TracingConfig::default();
        assert_eq!(config.level, "info");
        assert!(matches!(config.format, TracingFormat::Pretty));
        assert!(config.include_spans);
        assert!(config.include_location);
    }

    #[test]
    fn test_development_config() {
        let config = TracingConfig::development();
        assert_eq!(config.level, "debug");
        assert!(matches!(config.format, TracingFormat::Pretty));
        assert!(matches!(config.environment, Environment::Development));
        assert!(config.performance.enable_spans);
        assert!(config.performance.track_memory);
    }

    #[test]
    fn test_production_config() {
        let config = TracingConfig::production();
        assert_eq!(config.level, "info");
        assert!(matches!(config.format, TracingFormat::Json));
        assert!(matches!(config.environment, Environment::Production));
        assert!(!config.include_spans);
        assert!(!config.include_location);
        assert_eq!(config.performance.sample_rate, 0.1);
    }

    #[test]
    fn test_testing_config() {
        let config = TracingConfig::testing();
        assert_eq!(config.level, "warn");
        assert!(matches!(config.format, TracingFormat::Compact));
        assert!(matches!(config.environment, Environment::Testing));
        assert!(!config.performance.enable_spans);
        assert_eq!(config.performance.sample_rate, 0.0);
    }

    #[tokio::test]
    async fn test_span_creation_and_completion() {
        let mut manager = TracingManager::init(TracingConfig::testing()).unwrap();
        
        let span = manager.create_span("test_operation", None).unwrap();
        assert!(manager.active_spans.contains_key("test_operation"));
        
        manager.add_span_metadata("test_operation", "test_key", "test_value");
        
        drop(span); // Simulate span completion
        manager.complete_span("test_operation").unwrap();
        
        assert!(!manager.active_spans.contains_key("test_operation"));
    }

    #[test]
    fn test_span_context() {
        let context = SpanContext {
            span_id: "span-123".to_string(),
            parent_span_id: Some("parent-456".to_string()),
            trace_id: "trace-789".to_string(),
            metadata: HashMap::new(),
        };

        assert_eq!(context.span_id, "span-123");
        assert_eq!(context.parent_span_id, Some("parent-456".to_string()));
        assert_eq!(context.trace_id, "trace-789");
    }

    #[test]
    fn test_active_spans_stats() {
        let mut manager = TracingManager::init(TracingConfig::testing()).unwrap();
        
        let _span1 = manager.create_span("operation1", None).unwrap();
        let _span2 = manager.create_span("operation2", None).unwrap();
        
        let stats = manager.get_active_spans_stats();
        assert_eq!(stats.len(), 2);
        assert!(stats.contains_key("operation1"));
        assert!(stats.contains_key("operation2"));
    }

    #[test]
    fn test_performance_config() {
        let config = PerformanceConfig {
            enable_spans: true,
            min_duration_ms: 250,
            track_memory: true,
            sample_rate: 0.5,
        };

        assert!(config.enable_spans);
        assert_eq!(config.min_duration_ms, 250);
        assert!(config.track_memory);
        assert_eq!(config.sample_rate, 0.5);
    }
}
