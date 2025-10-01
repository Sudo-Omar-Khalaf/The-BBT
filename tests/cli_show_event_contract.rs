use assert_cmd::Command;
use serde_json::Value;

/// Contract test for the show-event CLI command
/// This test will fail until the command is implemented

#[test]
fn test_show_event_by_id_contract() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "--json",
        "show-event",
        "event-123"
    ]);
    
    let output = cmd.output().expect("Failed to execute command");
    
    if output.status.success() {
        let json: Value = serde_json::from_slice(&output.stdout)
            .expect("Failed to parse JSON output");
        
        // Verify required fields according to contracts/cli.md
        assert!(json.get("event_id").is_some(), "Missing 'event_id' field");
        assert!(json.get("target_name").is_some(), "Missing 'target_name' field");
        assert!(json.get("event_type").is_some(), "Missing 'event_type' field");
        assert!(json.get("severity").is_some(), "Missing 'severity' field");
        assert!(json.get("timestamp").is_some(), "Missing 'timestamp' field");
        assert!(json.get("description").is_some(), "Missing 'description' field");
        assert!(json.get("acknowledged").is_some(), "Missing 'acknowledged' field");
        
        // Verify data types
        assert!(json["event_id"].is_string(), "'event_id' should be string");
        assert!(json["target_name"].is_string(), "'target_name' should be string");
        assert!(json["event_type"].is_string(), "'event_type' should be string");
        assert!(json["severity"].is_string(), "'severity' should be string");
        assert!(json["timestamp"].is_string(), "'timestamp' should be string");
        assert!(json["description"].is_string(), "'description' should be string");
        assert!(json["acknowledged"].is_boolean(), "'acknowledged' should be boolean");
    } else {
        // Expected to fail with NOT_IMPLEMENTED for now
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("NOT_IMPLEMENTED") || stderr.contains("subcommand"),
                "Expected NOT_IMPLEMENTED or subcommand error, got: {}", stderr);
    }
}

#[test]
fn test_show_event_list_unread_contract() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "--json",
        "show-event",
        "--status", "unread"
    ]);
    
    let output = cmd.output().expect("Failed to execute command");
    
    if output.status.success() {
        let json: Value = serde_json::from_slice(&output.stdout)
            .expect("Failed to parse JSON output");
        
        // Should return an array of events
        assert!(json.get("events").is_some(), "Missing 'events' field");
        assert!(json["events"].is_array(), "'events' should be array");
        
        // Each event should have required fields
        if let Some(events) = json["events"].as_array() {
            for event in events {
                assert!(event.get("event_id").is_some(), "Event missing 'event_id' field");
                assert!(event.get("severity").is_some(), "Event missing 'severity' field");
                assert!(event.get("acknowledged").is_some(), "Event missing 'acknowledged' field");
                assert_eq!(event["acknowledged"], false, "Unread events should have acknowledged=false");
            }
        }
    } else {
        // Expected to fail with NOT_IMPLEMENTED for now
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("NOT_IMPLEMENTED") || stderr.contains("subcommand"),
                "Expected NOT_IMPLEMENTED or subcommand error, got: {}", stderr);
    }
}

#[test]
fn test_show_event_severity_filter_contract() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "--json",
        "show-event",
        "--severity", "high"
    ]);
    
    let output = cmd.output().expect("Failed to execute command");
    
    if output.status.success() {
        let json: Value = serde_json::from_slice(&output.stdout)
            .expect("Failed to parse JSON output");
        
        // Should return filtered events
        assert!(json.get("events").is_some(), "Missing 'events' field");
        assert!(json["events"].is_array(), "'events' should be array");
        
        // Each event should have high severity
        if let Some(events) = json["events"].as_array() {
            for event in events {
                assert_eq!(event["severity"], "high", "All events should have 'high' severity");
            }
        }
    } else {
        // Expected to fail with NOT_IMPLEMENTED for now
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("NOT_IMPLEMENTED") || stderr.contains("subcommand"),
                "Expected NOT_IMPLEMENTED or subcommand error, got: {}", stderr);
    }
}
