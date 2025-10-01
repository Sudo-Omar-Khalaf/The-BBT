use assert_cmd::Command;

/// Contract test for the consent-add CLI command
/// This test will fail until the command is implemented

#[test]
fn test_consent_add_not_implemented() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    
    cmd.args(&[
        "--json",
        "consent-add",
        "--scope", "passive",
        "--targets", "*.example.com",
        "--granted-by", "Test User"
    ]);
    
    // Should fail with NOT_IMPLEMENTED since command exists but not implemented yet
    cmd.assert()
        .failure()
        .code(1);  // NOT_IMPLEMENTED error
}
