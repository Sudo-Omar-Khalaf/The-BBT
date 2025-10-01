use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;
use tempfile::TempDir;

/// Contract test for the add-target CLI command
/// 
/// This test verifies that the add-target command:
/// 1. Accepts correct arguments and flags
/// 2. Produces JSON output conforming to the schema
/// 3. Returns appropriate exit codes
/// 4. Handles error cases properly
/// 
/// Based on CLI contract specification in contracts/cli.md

#[test]
fn test_add_target_success_with_required_args() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "add-target",
        "--domain", "example.com",
        "--json"
    ]);
    
    // This test will fail until the command is implemented
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("\"success\":true"))
        .stdout(predicate::str::contains("\"domain\":\"example.com\""))
        .stdout(predicate::str::contains("\"priority\":\"medium\""))  // default
        .stdout(predicate::str::contains("\"status\":\"active\""));
}

#[test] 
fn test_add_target_with_all_options() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "add-target",
        "--domain", "test.example.com",
        "--ip", "192.168.1.1",
        "--priority", "high",
        "--scan-interval", "6",
        "--metadata", r#"{"source":"manual","tags":["important"]}"#,
        "--json"
    ]);
    
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("\"domain\":\"test.example.com\""))
        .stdout(predicate::str::contains("\"ip_address\":\"192.168.1.1\""))
        .stdout(predicate::str::contains("\"priority\":\"high\""))
        .stdout(predicate::str::contains("\"scan_interval_hours\":6"));
}

#[test]
fn test_add_target_validates_json_schema() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "add-target", 
        "--domain", "schema-test.com",
        "--json"
    ]);
    
    let output = cmd.assert().success().get_output().stdout.clone();
    let json_str = String::from_utf8(output).unwrap();
    let json: Value = serde_json::from_str(&json_str).unwrap();
    
    // Verify required fields exist
    assert!(json["success"].as_bool().unwrap());
    assert!(json["data"]["id"].as_str().is_some());
    assert_eq!(json["data"]["domain"].as_str().unwrap(), "schema-test.com");
    assert_eq!(json["data"]["status"].as_str().unwrap(), "active");
    assert!(json["data"]["created_at"].as_str().is_some());
    assert!(json["message"].as_str().is_some());
}

#[test]
fn test_add_target_missing_required_domain() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&["add-target", "--json"]);
    
    cmd.assert()
        .failure()
        .code(2)  // Command-line argument error
        .stderr(predicate::str::contains("required"));
}

#[test]
fn test_add_target_invalid_domain() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "add-target",
        "--domain", "invalid..domain",
        "--json"
    ]);
    
    cmd.assert()
        .failure()
        .code(2)
        .stdout(predicate::str::contains("\"success\":false"))
        .stdout(predicate::str::contains("\"code\":\"INVALID_DOMAIN\""));
}

#[test]
fn test_add_target_invalid_priority() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "add-target",
        "--domain", "example.com", 
        "--priority", "invalid",
        "--json"
    ]);
    
    cmd.assert()
        .failure()
        .code(2);
}

#[test]
fn test_add_target_duplicate_domain() {
    // First add a target
    let mut cmd1 = Command::cargo_bin("reconbot").unwrap();
    cmd1.args(&[
        "add-target",
        "--domain", "duplicate.com",
        "--json"
    ]);
    cmd1.assert().success();
    
    // Try to add the same domain again
    let mut cmd2 = Command::cargo_bin("reconbot").unwrap(); 
    cmd2.args(&[
        "add-target",
        "--domain", "duplicate.com",
        "--json"
    ]);
    
    cmd2.assert()
        .failure()
        .stdout(predicate::str::contains("\"success\":false"))
        .stdout(predicate::str::contains("\"code\":\"DOMAIN_EXISTS\""));
}

#[test]
fn test_add_target_no_consent() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "add-target",
        "--domain", "unauthorized.com",
        "--json"
    ]);
    
    cmd.assert()
        .failure() 
        .code(5)  // Permission/consent error
        .stdout(predicate::str::contains("\"code\":\"NO_CONSENT\""));
}

#[test]
fn test_add_target_text_output_format() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "add-target",
        "--domain", "text-format.com"
        // No --json flag
    ]);
    
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("Target added successfully"))
        .stdout(predicate::str::contains("text-format.com"))
        .stdout(predicate::function(|output: &str| {
            // Text output should NOT be JSON
            serde_json::from_str::<Value>(output).is_err()
        }));
}

#[test]
fn test_add_target_quiet_mode() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "add-target",
        "--domain", "quiet-test.com",
        "--quiet"
    ]);
    
    cmd.assert()
        .success()
        .stdout(predicate::str::is_empty());
}

#[test]
fn test_add_target_global_flags() {
    let temp_dir = TempDir::new().unwrap();
    let config_path = temp_dir.path().join("test-config.toml");
    
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "--config", config_path.to_str().unwrap(),
        "--verbose",
        "add-target",
        "--domain", "global-flags.com",
        "--json"
    ]);
    
    // Should succeed but will need proper config file handling
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("\"domain\":\"global-flags.com\""));
}

#[test]
fn test_add_target_dry_run() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "add-target",
        "--domain", "dry-run.com",
        "--dry-run",
        "--json"
    ]);
    
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("\"success\":true"))
        .stdout(predicate::str::contains("would add target"));
}
