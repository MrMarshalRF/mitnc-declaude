use std::process::{Command, Output};

fn wrapper(args: &[&str], claude: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mitnc-exec"));
    command.env(
        "ANTHROPIC_API_KEY",
        "mitnc-synthetic-placeholder-not-a-secret",
    );
    for name in [
        "CLAUDECODE",
        "CLAUDE_CODE_CHILD_SESSION",
        "CLAUDE_CODE_ENTRYPOINT",
        "CLAUDE_CODE_BRIDGE_SESSION_ID",
        "CLAUDE_CODE_REMOTE_SESSION_ID",
    ] {
        command.env_remove(name);
    }
    if let Some(value) = claude {
        command.env("CLAUDECODE", value);
    }
    command.args(args).output().expect("execute built wrapper")
}

#[test]
fn explicit_marker_denies_before_missing_target_is_started() {
    let output = wrapper(&["--", "mitnc-test-target-that-does-not-exist"], Some("1"));
    assert_eq!(output.status.code(), Some(77));
    assert!(String::from_utf8_lossy(&output.stderr).contains("MITNC: execution refused"));
}

#[test]
fn audit_allows_and_preserves_execution_error() {
    let output = wrapper(
        &[
            "--mode",
            "audit",
            "--",
            "mitnc-test-target-that-does-not-exist",
        ],
        Some("1"),
    );
    assert_eq!(output.status.code(), Some(127));
}

#[test]
fn invalid_cli_is_distinct_from_policy_denial() {
    assert_eq!(
        wrapper(&["--mode", "unknown", "--check"], None)
            .status
            .code(),
        Some(64)
    );
    assert_eq!(
        wrapper(&["--check", "--", "anything"], None).status.code(),
        Some(64)
    );
    assert_eq!(
        wrapper(&["--config", "mitnc-missing-config", "--check"], None)
            .status
            .code(),
        Some(64)
    );
}

#[test]
fn audit_check_reports_safe_json() {
    let output = wrapper(&["--check", "--json", "--mode", "audit"], Some("1"));
    assert_eq!(output.status.code(), Some(0));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["allowed"], true);
    assert!(value["total_score"].as_u64().unwrap() >= 100);
}

#[test]
fn allowed_child_receives_separate_arguments_and_exit_status() {
    let exe = std::env::current_exe().unwrap();
    let output = wrapper(
        &[
            "--",
            exe.to_str().unwrap(),
            "--exact",
            "child_target",
            "--ignored",
            "--nocapture",
        ],
        None,
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("MITNC_SYNTHETIC_CHILD"));
}

#[test]
#[ignore = "explicitly launched as a synthetic CLI target by the integration test"]
fn child_target() {
    println!("MITNC_SYNTHETIC_CHILD");
}
