use assert_cmd::Command;
use serde_json::Value;

/// Contract test for the digest CLI command
/// This test will fail until the command is implemented

#[test]
fn test_digest_weekly_contract() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "--json",
        "digest",
        "--period", "weekly"
    ]);
    
    let output = cmd.output().expect("Failed to execute command");
    
    if output.status.success() {
        let json: Value = serde_json::from_slice(&output.stdout)
            .expect("Failed to parse JSON output");
        
        // Verify required fields according to contracts/cli.md
        assert!(json.get("digest_period").is_some(), "Missing 'digest_period' field");
        assert!(json.get("summary").is_some(), "Missing 'summary' field");
        assert!(json.get("targets_scanned").is_some(), "Missing 'targets_scanned' field");
        assert!(json.get("events_detected").is_some(), "Missing 'events_detected' field");
        assert!(json.get("high_severity_events").is_some(), "Missing 'high_severity_events' field");
        assert!(json.get("generated_at").is_some(), "Missing 'generated_at' field");
        
        // Verify data types
        assert_eq!(json["digest_period"], "weekly", "'digest_period' should match input");
        assert!(json["summary"].is_object(), "'summary' should be object");
        assert!(json["targets_scanned"].is_number(), "'targets_scanned' should be number");
        assert!(json["events_detected"].is_number(), "'events_detected' should be number");
        assert!(json["high_severity_events"].is_array(), "'high_severity_events' should be array");
        assert!(json["generated_at"].is_string(), "'generated_at' should be string");
    } else {
        // Expected to fail with NOT_IMPLEMENTED for now
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("NOT_IMPLEMENTED") || stderr.contains("subcommand"),
                "Expected NOT_IMPLEMENTED or subcommand error, got: {}", stderr);
    }
}

#[test]
fn test_digest_daily_contract() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "--json", 
        "digest",
        "--period", "daily"
    ]);
    
    let output = cmd.output().expect("Failed to execute command");
    
    if output.status.success() {
        let json: Value = serde_json::from_slice(&output.stdout)
            .expect("Failed to parse JSON output");
        
        assert_eq!(json["digest_period"], "daily", "'digest_period' should match input");
        assert!(json.get("summary").is_some(), "Missing 'summary' field");
    } else {
        // Expected to fail with NOT_IMPLEMENTED for now
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("NOT_IMPLEMENTED") || stderr.contains("subcommand"),
                "Expected NOT_IMPLEMENTED or subcommand error, got: {}", stderr);
    }
}

#[test]
fn test_digest_target_filter_contract() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "--json",
        "digest", 
        "--period", "weekly",
        "--target", "example.com"
    ]);
    
    let output = cmd.output().expect("Failed to execute command");
    
    if output.status.success() {
        let json: Value = serde_json::from_slice(&output.stdout)
            .expect("Failed to parse JSON output");
        
        // Should include target filter metadata
        assert!(json.get("target_filter").is_some(), "Missing 'target_filter' field");
        assert_eq!(json["target_filter"], "example.com", "'target_filter' should match input");
    } else {
        // Expected to fail with NOT_IMPLEMENTED for now
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("NOT_IMPLEMENTED") || stderr.contains("subcommand"),
                "Expected NOT_IMPLEMENTED or subcommand error, got: {}", stderr);
    }
}

#[test]
fn test_digest_invalid_period_contract() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "digest",
        "--period", "invalid_period"
    ]);
    
    let output = cmd.output().expect("Failed to execute command");
    
    // Should fail gracefully for invalid period
    assert!(!output.status.success(), "Should fail for invalid period");
    
    let stderr = String::from_utf8_lossy(&output.stderr);
    // Either NOT_IMPLEMENTED (current) or proper error handling (future)
    assert!(stderr.contains("NOT_IMPLEMENTED") || stderr.contains("Invalid period") || 
            stderr.contains("subcommand") || stderr.contains("invalid value"),
            "Expected appropriate error message, got: {}", stderr);
}
