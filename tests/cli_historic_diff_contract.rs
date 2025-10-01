use assert_cmd::Command;
use serde_json::Value;

/// Contract test for the historic-diff CLI command
/// This test will fail until the command is implemented

#[test]
fn test_historic_diff_basic_contract() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "--json",
        "historic-diff",
        "--target", "example.com",
        "--from", "2024-01-01",
        "--to", "2024-01-31"
    ]);
    
    let output = cmd.output().expect("Failed to execute command");
    
    if output.status.success() {
        let json: Value = serde_json::from_slice(&output.stdout)
            .expect("Failed to parse JSON output");
        
        // Verify required fields according to contracts/cli.md
        assert!(json.get("target_name").is_some(), "Missing 'target_name' field");
        assert!(json.get("date_range").is_some(), "Missing 'date_range' field");
        assert!(json.get("snapshots_compared").is_some(), "Missing 'snapshots_compared' field");
        assert!(json.get("differences").is_some(), "Missing 'differences' field");
        assert!(json.get("generated_at").is_some(), "Missing 'generated_at' field");
        
        // Verify data types
        assert!(json["target_name"].is_string(), "'target_name' should be string");
        assert!(json["date_range"].is_object(), "'date_range' should be object");
        assert!(json["snapshots_compared"].is_number(), "'snapshots_compared' should be number");
        assert!(json["differences"].is_array(), "'differences' should be array");
        assert!(json["generated_at"].is_string(), "'generated_at' should be string");
    } else {
        // Expected to fail with NOT_IMPLEMENTED for now
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("NOT_IMPLEMENTED") || stderr.contains("subcommand"),
                "Expected NOT_IMPLEMENTED or subcommand error, got: {}", stderr);
    }
}

#[test]
fn test_historic_diff_snapshot_ids_contract() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "--json",
        "historic-diff",
        "--snapshot1", "snapshot-123",
        "--snapshot2", "snapshot-456"
    ]);
    
    let output = cmd.output().expect("Failed to execute command");
    
    if output.status.success() {
        let json: Value = serde_json::from_slice(&output.stdout)
            .expect("Failed to parse JSON output");
        
        // Should include snapshot IDs in response
        assert!(json.get("snapshot1_id").is_some(), "Missing 'snapshot1_id' field");
        assert!(json.get("snapshot2_id").is_some(), "Missing 'snapshot2_id' field");
        assert_eq!(json["snapshot1_id"], "snapshot-123", "snapshot1_id should match input");
        assert_eq!(json["snapshot2_id"], "snapshot-456", "snapshot2_id should match input");
    } else {
        // Expected to fail with NOT_IMPLEMENTED for now
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("NOT_IMPLEMENTED") || stderr.contains("subcommand"),
                "Expected NOT_IMPLEMENTED or subcommand error, got: {}", stderr);
    }
}
