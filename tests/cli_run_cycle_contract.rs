use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;

/// Contract test for the run-cycle CLI command
/// 
/// This test verifies that the run-cycle command:
/// 1. Accepts correct arguments and flags
/// 2. Produces JSON output conforming to the schema
/// 3. Returns appropriate exit codes
/// 4. Handles mode restrictions and consent properly
/// 
/// Based on CLI contract specification in contracts/cli.md

#[test]
fn test_run_cycle_default_passive_mode() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "run-cycle",
        "--json"
    ]);
    
    // This test will fail until the command is implemented
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("\"success\":true"))
        .stdout(predicate::str::contains("\"execution_id\""))
        .stdout(predicate::str::contains("\"targets_scanned\""))
        .stdout(predicate::str::contains("\"snapshots_created\""))
        .stdout(predicate::str::contains("\"events_generated\""));
}

#[test]
fn test_run_cycle_with_all_options() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "run-cycle",
        "--mode", "passive",
        "--targets", "*.example.com",
        "--tools", "subfinder,httpx",
        "--max-concurrent", "3",
        "--timeout", "180",
        "--json"
    ]);
    
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("\"execution_id\""))
        .stdout(predicate::str::contains("\"duration_ms\""))
        .stdout(predicate::str::contains("\"started_at\""))
        .stdout(predicate::str::contains("\"completed_at\""));
}

#[test]
fn test_run_cycle_validates_json_schema() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "run-cycle",
        "--mode", "passive",
        "--json"
    ]);
    
    let output = cmd.assert().success().get_output().stdout.clone();
    let json_str = String::from_utf8(output).unwrap();
    let json: Value = serde_json::from_str(&json_str).unwrap();
    
    // Verify required fields exist
    assert!(json["success"].as_bool().unwrap());
    assert!(json["data"]["execution_id"].as_str().is_some());
    assert!(json["data"]["targets_scanned"].as_u64().is_some());
    assert!(json["data"]["snapshots_created"].as_u64().is_some());
    assert!(json["data"]["events_generated"].as_u64().is_some());
    assert!(json["data"]["duration_ms"].as_u64().is_some());
    assert!(json["data"]["started_at"].as_str().is_some());
    assert!(json["data"]["completed_at"].as_str().is_some());
    assert!(json["data"]["summary"].as_object().is_some());
}

#[test]
fn test_run_cycle_invalid_mode() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "run-cycle",
        "--mode", "invalid_mode",
        "--json"
    ]);
    
    cmd.assert()
        .failure()
        .code(2);  // Command-line argument error
}

#[test]
fn test_run_cycle_active_mode_requires_consent() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "run-cycle",
        "--mode", "active",
        "--json"
    ]);
    
    cmd.assert()
        .failure()
        .code(5)  // Permission/consent error
        .stdout(predicate::str::contains("\"success\":false"))
        .stdout(predicate::str::contains("\"code\":\"NO_CONSENT\""));
}

#[test]
fn test_run_cycle_no_targets_available() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "run-cycle", 
        "--targets", "nonexistent.domain",
        "--json"
    ]);
    
    cmd.assert()
        .success()  // Not an error, just no work to do
        .stdout(predicate::str::contains("\"targets_scanned\":0"));
}

#[test]
fn test_run_cycle_invalid_max_concurrent() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "run-cycle",
        "--max-concurrent", "0",
        "--json"
    ]);
    
    cmd.assert()
        .failure()
        .code(2);
}

#[test]
fn test_run_cycle_timeout_validation() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "run-cycle",
        "--timeout", "-1",
        "--json"
    ]);
    
    cmd.assert()
        .failure()
        .code(2);
}

#[test]
fn test_run_cycle_text_output_format() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "run-cycle",
        "--mode", "passive"
        // No --json flag
    ]);
    
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("Reconnaissance cycle"))
        .stdout(predicate::function(|output: &str| {
            // Text output should NOT be JSON
            serde_json::from_str::<Value>(output).is_err()
        }));
}

#[test]
fn test_run_cycle_verbose_mode() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "run-cycle",
        "--verbose",
        "--json"
    ]);
    
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("\"execution_id\""));
}

#[test]
fn test_run_cycle_dry_run() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "run-cycle",
        "--mode", "passive",
        "--dry-run",
        "--json"
    ]);
    
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("\"success\":true"))
        .stdout(predicate::str::contains("would execute"));
}

#[test]
fn test_run_cycle_tool_filtering() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "run-cycle",
        "--tools", "subfinder",
        "--json"
    ]);
    
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("\"execution_id\""));
}

#[test]
fn test_run_cycle_concurrent_execution_limit() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "run-cycle",
        "--max-concurrent", "10",
        "--json"
    ]);
    
    cmd.assert()
        .success()
        .stdout(predicate::str::contains("\"execution_id\""));
}
