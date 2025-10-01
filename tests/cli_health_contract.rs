use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;

/// Contract test for the health CLI command
/// 
/// This test verifies that the health command:
/// 1. Accepts correct arguments and flags
/// 2. Produces JSON output conforming to the schema
/// 3. Returns appropriate exit codes based on health status
/// 4. Validates individual health checks
/// 
/// Based on CLI contract specification in contracts/cli.md

#[test]
fn test_health_basic_check() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "health",
        "--json"
    ]);
    
    // This test will fail until the command is implemented
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("\"success\":true"))
        .stdout(predicate::str::contains("\"status\""))
        .stdout(predicate::str::contains("\"checks\""))
        .stdout(predicate::str::contains("\"version\""))
        .stdout(predicate::str::contains("\"checked_at\""));
}

#[test]
fn test_health_with_all_checks() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "health",
        "--check-tools",
        "--check-db",
        "--check-notify",
        "--json"
    ]);
    
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("\"database\""))
        .stdout(predicate::str::contains("\"tools\""))
        .stdout(predicate::str::contains("\"notifications\""))
        .stdout(predicate::str::contains("\"consent\""));
}

#[test]
fn test_health_validates_json_schema() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "health",
        "--json"
    ]);
    
    let output = cmd.assert().success().get_output().stdout.clone();
    let json_str = String::from_utf8(output).unwrap();
    let json: Value = serde_json::from_str(&json_str).unwrap();
    
    // Verify required fields exist
    assert!(json["success"].as_bool().unwrap());
    assert!(json["data"]["status"].as_str().is_some());
    assert!(json["data"]["checks"].as_object().is_some());
    assert!(json["data"]["version"].as_str().is_some());
    assert!(json["data"]["uptime_seconds"].as_u64().is_some());
    assert!(json["data"]["checked_at"].as_str().is_some());
    
    // Verify status is valid enum value
    let status = json["data"]["status"].as_str().unwrap();
    assert!(["healthy", "degraded", "unhealthy"].contains(&status));
}

#[test]
fn test_health_database_check() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "health",
        "--check-db",
        "--json"
    ]);
    
    let output = cmd.assert().success().get_output().stdout.clone();
    let json_str = String::from_utf8(output).unwrap();
    let json: Value = serde_json::from_str(&json_str).unwrap();
    
    // Database check should be present
    assert!(json["data"]["checks"]["database"].as_object().is_some());
    assert!(json["data"]["checks"]["database"]["status"].as_str().is_some());
    assert!(json["data"]["checks"]["database"]["message"].as_str().is_some());
}

#[test]
fn test_health_tools_check() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "health",
        "--check-tools",
        "--json"
    ]);
    
    let output = cmd.assert().success().get_output().stdout.clone();
    let json_str = String::from_utf8(output).unwrap();
    let json: Value = serde_json::from_str(&json_str).unwrap();
    
    // Tools check should be present
    let tools_check = &json["data"]["checks"]["tools"];
    assert!(tools_check["status"].as_str().is_some());
    assert!(tools_check["available"].as_array().is_some());
    assert!(tools_check["missing"].as_array().is_some());
    assert!(tools_check["details"].as_object().is_some());
}

#[test] 
fn test_health_notifications_check() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "health",
        "--check-notify",
        "--json"
    ]);
    
    let output = cmd.assert().success().get_output().stdout.clone();
    let json_str = String::from_utf8(output).unwrap();
    let json: Value = serde_json::from_str(&json_str).unwrap();
    
    // Notifications check should be present
    let notify_check = &json["data"]["checks"]["notifications"];
    assert!(notify_check["status"].as_str().is_some());
    assert!(notify_check["channels"].as_object().is_some());
    
    // Telegram channel should be checked
    let telegram = &notify_check["channels"]["telegram"];
    assert!(telegram["status"].as_str().is_some());
    assert!(telegram["message"].as_str().is_some());
}

#[test]
fn test_health_consent_check() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "health",
        "--json"
    ]);
    
    let output = cmd.assert().success().get_output().stdout.clone();
    let json_str = String::from_utf8(output).unwrap();
    let json: Value = serde_json::from_str(&json_str).unwrap();
    
    // Consent check should always be present
    let consent_check = &json["data"]["checks"]["consent"];
    assert!(consent_check["status"].as_str().is_some());
    assert!(consent_check["total_consents"].as_u64().is_some());
    assert!(consent_check["active_consents"].as_u64().is_some());
    assert!(consent_check["expiring_soon"].as_u64().is_some());
}

#[test]
fn test_health_text_output_format() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "health"
        // No --json flag
    ]);
    
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("System Health"))
        .stdout(predicate::function(|output: &str| {
            // Text output should NOT be JSON
            serde_json::from_str::<Value>(output).is_err()
        }));
}

#[test]
fn test_health_unhealthy_exit_code() {
    // This test simulates a scenario where health checks fail
    // In practice, the exit code should reflect the overall health status
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "health",
        "--check-db",
        "--json"
    ]);
    
    // For now, assuming it succeeds, but in real implementation
    // it should return non-zero exit code when unhealthy
    let assert = cmd.assert();
    
    // This logic will need to be updated based on actual implementation
    // For now, just verify the command runs
    assert.stdout(predicate::str::contains("\"status\""));
}

#[test]
fn test_health_verbose_output() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "health",
        "--verbose",
        "--json"
    ]);
    
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("\"checks\""));
}

#[test]
fn test_health_quiet_mode() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "health",
        "--quiet"
    ]);
    
    // In quiet mode, only output if there's an error
    // If healthy, should be silent
    cmd.assert()
        .success()
        .stdout(predicate::str::is_empty());
}

#[test]
fn test_health_partial_checks() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "health",
        "--check-db",
        "--json"
    ]);
    
    let output = cmd.assert().success().get_output().stdout.clone();
    let json_str = String::from_utf8(output).unwrap();
    let json: Value = serde_json::from_str(&json_str).unwrap();
    
    // Only database check should be detailed, others minimal
    assert!(json["data"]["checks"]["database"]["latency_ms"].is_number());
}

#[test]
fn test_health_version_information() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "health",
        "--json"
    ]);
    
    let output = cmd.assert().success().get_output().stdout.clone();
    let json_str = String::from_utf8(output).unwrap();
    let json: Value = serde_json::from_str(&json_str).unwrap();
    
    // Version should be present and follow semver format
    let version = json["data"]["version"].as_str().unwrap();
    assert!(version.len() > 0);
    assert!(version.contains('.'));  // Basic semver check
}
