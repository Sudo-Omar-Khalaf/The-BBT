// Common utilities for integration tests
use std::process::Command;

/// Helper function to get the path to the reconbot binary
pub fn get_reconbot_binary() -> String {
    let output = Command::new("cargo")
        .args(&["build", "--message-format=json"])
        .output()
        .expect("Failed to build reconbot");
    
    // For now, just return the expected path
    // In real implementation, we'd parse the cargo output
    "./target/debug/reconbot".to_string()
}
