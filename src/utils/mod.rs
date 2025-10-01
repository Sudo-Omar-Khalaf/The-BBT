//! Utility modules for the reconbot application
//!
//! This module contains shared utility functionality:
//! - Tracing and observability
//! - Common helpers and utilities

pub mod tracing;

// Re-export commonly used types
pub use tracing::{TracingManager, SpanContext};
