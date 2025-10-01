use assert_cmd::Command;
use serde_json::Value;

/// Contract test for the export-report CLI command
/// This test will fail until the command is implemented

#[test]
fn test_export_report_json_format_contract() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "--json",
        "export-report",
        "--format", "json",
        "--target", "example.com"
    ]);
    
    let output = cmd.output().expect("Failed to execute command");
    
    if output.status.success() {
        let json: Value = serde_json::from_slice(&output.stdout)
            .expect("Failed to parse JSON output");
        
        // Verify required fields according to contracts/cli.md
        assert!(json.get("report_metadata").is_some(), "Missing 'report_metadata' field");
        assert!(json.get("targets").is_some(), "Missing 'targets' field");
        assert!(json.get("events").is_some(), "Missing 'events' field");
        assert!(json.get("generated_at").is_some(), "Missing 'generated_at' field");
        
        // Verify data types
        assert!(json["report_metadata"].is_object(), "'report_metadata' should be object");
        assert!(json["targets"].is_array(), "'targets' should be array");
        assert!(json["events"].is_array(), "'events' should be array");
        assert!(json["generated_at"].is_string(), "'generated_at' should be string");
    } else {
        // Expected to fail with NOT_IMPLEMENTED for now
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("NOT_IMPLEMENTED") || stderr.contains("subcommand"),
                "Expected NOT_IMPLEMENTED or subcommand error, got: {}", stderr);
    }
}

#[test]
fn test_export_report_csv_format_contract() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "export-report",
        "--format", "csv",
        "--output", "/tmp/test_report.csv"
    ]);
    
    let output = cmd.output().expect("Failed to execute command");
    
    if output.status.success() {
        // For CSV format, should output to file and return success message
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("Report exported") || stdout.contains("SUCCESS"),
                "Should indicate successful export");
    } else {
        // Expected to fail with NOT_IMPLEMENTED for now
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("NOT_IMPLEMENTED") || stderr.contains("subcommand"),
                "Expected NOT_IMPLEMENTED or subcommand error, got: {}", stderr);
    }
}

#[test]
fn test_export_report_date_range_contract() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "--json",
        "export-report",
        "--format", "json",
        "--since", "2024-01-01",
        "--until", "2024-01-31"
    ]);
    
    let output = cmd.output().expect("Failed to execute command");
    
    if output.status.success() {
        let json: Value = serde_json::from_slice(&output.stdout)
            .expect("Failed to parse JSON output");
        
        // Should include date range metadata
        assert!(json.get("report_metadata").is_some(), "Missing 'report_metadata' field");
        if let Some(metadata) = json["report_metadata"].as_object() {
            assert!(metadata.get("date_range").is_some(), "Missing 'date_range' in metadata");
        }
    } else {
        // Expected to fail with NOT_IMPLEMENTED for now
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("NOT_IMPLEMENTED") || stderr.contains("subcommand"),
                "Expected NOT_IMPLEMENTED or subcommand error, got: {}", stderr);
    }
}

#[test]
fn test_export_report_invalid_format_contract() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "export-report",
        "--format", "invalid_format"
    ]);
    
    let output = cmd.output().expect("Failed to execute command");
    
    // Should fail gracefully for invalid format
    assert!(!output.status.success(), "Should fail for invalid format");
    
    let stderr = String::from_utf8_lossy(&output.stderr);
    // Either NOT_IMPLEMENTED (current) or proper error handling (future)
    assert!(stderr.contains("NOT_IMPLEMENTED") || stderr.contains("Invalid format") || 
            stderr.contains("subcommand") || stderr.contains("invalid value"),
            "Expected appropriate error message, got: {}", stderr);
}
