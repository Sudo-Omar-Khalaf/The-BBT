use assert_cmd::Command;

#[test]
fn test_cli_responds() {
    let mut cmd = Command::cargo_bin("reconbot").unwrap();
    cmd.args(&["--json", "health"]);
    cmd.assert().failure().code(1);
}
