//! Offline local signals with deliberately bounded process inspection.
//!
//! API configuration checks query only known names, never key values. Nonsecret
//! session flags require `1`; other session markers require nonempty presence.
//! Ancestors must have the same OS user as
//! this process. Only executable names and paths are inspected, never command
//! arguments, process environments, transcripts, sockets, or session files.
//! Signals can be spoofed and are policy evidence, not model authentication.

use mitnc_core::{Guard, MatchedRule, MitncDecision, RuleTier};
#[cfg(any(windows, target_os = "linux", test))]
use std::collections::HashSet;
#[cfg(any(windows, target_os = "linux", test))]
use sysinfo::Pid;

#[cfg(any(windows, target_os = "linux", test))]
const MAX_ANCESTORS: usize = 64;
#[cfg(any(windows, target_os = "linux", test))]
const MAX_NAME_BYTES: usize = 4096;

const HARD_ENV: &[&str] = &[
    "CLAUDECODE",
    "CLAUDE_CODE_CHILD_SESSION",
    "CLAUDE_CODE_ENTRYPOINT",
    "CLAUDE_CODE_BRIDGE_SESSION_ID",
    "CLAUDE_CODE_REMOTE_SESSION_ID",
];

/// Inspect known local markers without network traffic or persistent state.
///
/// An inaccessible process or unknown owner terminates the ancestry scan; an
/// empty result means no supported signal was observed, not proof of absence.
/// Arbitrary `CLAUDE_CODE_*` names and interpreter package arguments are not
/// supported. Ancestry is supported on Windows/Linux with a 64-ancestor limit;
/// macOS and other platforms currently perform environment checks only.
pub fn inspect_local() -> Vec<MatchedRule> {
    let mut rules = inspect_environment(env_matches);
    rules.extend(inspect_ancestors());
    rules
}

/// Apply the guard's policy to observed local signals.
pub fn check_local(guard: &Guard) -> MitncDecision {
    let detectors = &guard.config().detectors;
    let mut rules = if detectors.env_vars {
        inspect_environment(env_matches)
    } else {
        Vec::new()
    };
    if detectors.process_ancestry {
        rules.extend(inspect_ancestors());
    }
    guard.decide(rules)
}

fn rule(id: &str, tier: RuleTier, weight: u32, evidence: &str) -> MatchedRule {
    MatchedRule {
        id: id.into(),
        tier,
        weight,
        evidence: evidence.into(),
    }
}

#[derive(Clone, Copy)]
enum EnvRequirement {
    Present,
    Nonempty,
    One,
}

fn inspect_environment(mut present: impl FnMut(&str, EnvRequirement) -> bool) -> Vec<MatchedRule> {
    let mut rules = Vec::new();
    for name in HARD_ENV {
        let requirement = if matches!(*name, "CLAUDECODE" | "CLAUDE_CODE_CHILD_SESSION") {
            EnvRequirement::One
        } else {
            EnvRequirement::Nonempty
        };
        if present(name, requirement) {
            // Only a compile-time known key name enters evidence.
            rules.push(rule(
                &format!("ENV_{name}"),
                RuleTier::Hard,
                100,
                "Known nonsecret Claude session marker matches; private details omitted",
            ));
        }
    }
    if present("ANTHROPIC_API_KEY", EnvRequirement::Present)
        || present("ANTHROPIC_BASE_URL", EnvRequirement::Present)
    {
        rules.push(rule(
            "ENV_ANTHROPIC_CONFIGURATION",
            RuleTier::Soft,
            20,
            "Anthropic configuration name is present; values not read",
        ));
    }
    rules
}

#[cfg(windows)]
fn env_matches(name: &str, requirement: EnvRequirement) -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetEnvironmentVariableW(name: *const u16, buffer: *mut u16, size: u32) -> u32;
        fn SetLastError(code: u32);
        fn GetLastError() -> u32;
    }
    let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    // SAFETY: name is NUL-terminated. Null-buffer queries never copy values.
    // Only nonsecret boolean flags use a two-character destination. A concurrent
    // change to a longer value fails the exact-length comparison safely.
    unsafe {
        SetLastError(0);
        let size = GetEnvironmentVariableW(name.as_ptr(), std::ptr::null_mut(), 0);
        match requirement {
            EnvRequirement::Present => size > 0 || GetLastError() == 0,
            // The zero-size query counts the terminating NUL, so an existing
            // empty value needs one UTF-16 code unit and must not match.
            EnvRequirement::Nonempty => size > 1,
            EnvRequirement::One => {
                if size != 2 {
                    return false;
                }
                let mut value = [0_u16; 2];
                GetEnvironmentVariableW(name.as_ptr(), value.as_mut_ptr(), 2) == 1
                    && value == [u16::from(b'1'), 0]
            }
        }
    }
}

#[cfg(unix)]
fn env_matches(name: &str, requirement: EnvRequirement) -> bool {
    unsafe extern "C" {
        fn getenv(name: *const std::ffi::c_char) -> *mut std::ffi::c_char;
    }
    let Ok(name) = std::ffi::CString::new(name) else {
        return false;
    };
    // SAFETY: getenv returns null or a NUL-terminated string. API keys use
    // pointer-nullness only. Other cases inspect at most two bytes of explicitly
    // nonsecret session markers. Environment mutation must obey Rust's
    // process-wide safety contract.
    unsafe {
        let value = getenv(name.as_ptr());
        if value.is_null() {
            return false;
        }
        match requirement {
            EnvRequirement::Present => true,
            EnvRequirement::Nonempty => *value != 0,
            EnvRequirement::One => *value == b'1' as std::ffi::c_char && *value.add(1) == 0,
        }
    }
}

#[cfg(not(any(windows, unix)))]
fn env_matches(_name: &str, _requirement: EnvRequirement) -> bool {
    false
}

#[cfg(any(windows, target_os = "linux", test))]
fn process_name_matches(name: &str) -> bool {
    if name.len() > MAX_NAME_BYTES {
        return false;
    }
    matches!(
        name.to_ascii_lowercase().as_str(),
        "claude"
            | "claude.exe"
            | "claude-code"
            | "claude-code.exe"
            | "claude helper"
            | "claude helper.exe"
    )
}

#[cfg(any(windows, target_os = "linux", test))]
fn process_path_matches(path: &std::path::Path) -> bool {
    let path = path.as_os_str().to_string_lossy();
    if path.len() > MAX_NAME_BYTES {
        return false;
    }
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    let components: Vec<_> = normalized.split('/').collect();
    components
        .last()
        .is_some_and(|name| process_name_matches(name))
        || components
            .windows(3)
            .any(|parts| parts[0] == "claude.app" && parts[1] == "contents" && parts[2] == "macos")
}

#[cfg(not(any(windows, target_os = "linux")))]
fn inspect_ancestors() -> Vec<MatchedRule> {
    // sysinfo's macOS process refresh reads KERN_PROCARGS2 even with command
    // and environment refresh disabled. Do not fetch possible secret values.
    Vec::new()
}

#[cfg(any(windows, target_os = "linux"))]
fn inspect_ancestors() -> Vec<MatchedRule> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let mut system = System::new();
    let refresh = ProcessRefreshKind::nothing()
        .without_tasks()
        .with_user(UpdateKind::Always)
        .with_exe(UpdateKind::Always);
    let current = Pid::from_u32(std::process::id());
    system.refresh_processes_specifics(ProcessesToUpdate::Some(&[current]), true, refresh);
    let Some(process) = system.process(current) else {
        return Vec::new();
    };
    let Some(user) = process.user_id().cloned() else {
        return Vec::new();
    };
    let parent = process.parent();
    let child_start = process.start_time();
    let matched = scan_ancestors(current, child_start, parent, |pid| {
        system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), true, refresh);
        let process = system.process(pid)?;
        Some(Ancestor {
            same_user: process.user_id() == Some(&user),
            start: process.start_time(),
            parent: process.parent(),
            matched: process_name_matches(&process.name().to_string_lossy())
                || process.exe().is_some_and(process_path_matches),
        })
    });
    if matched {
        vec![rule(
            "LOCAL_CLAUDE_PROCESS_ANCESTOR",
            RuleTier::Hard,
            100,
            "Same-user ancestor executable matches a known Claude name; private details omitted",
        )]
    } else {
        Vec::new()
    }
}

#[cfg(any(windows, target_os = "linux", test))]
struct Ancestor {
    same_user: bool,
    start: u64,
    parent: Option<Pid>,
    matched: bool,
}

#[cfg(any(windows, target_os = "linux", test))]
fn scan_ancestors(
    current: Pid,
    mut child_start: u64,
    mut parent: Option<Pid>,
    mut inspect: impl FnMut(Pid) -> Option<Ancestor>,
) -> bool {
    let mut seen = HashSet::from([current]);
    for _ in 0..MAX_ANCESTORS {
        let Some(pid) = parent else { break };
        if pid.as_u32() == 0 || !seen.insert(pid) {
            break;
        }
        let Some(process) = inspect(pid) else {
            break;
        };
        // Missing ownership, reparenting across a user boundary, or a PID reused
        // since this child began cannot establish a same-user ancestor.
        if !process.same_user
            || process.start == 0
            || child_start == 0
            || process.start > child_start
        {
            break;
        }
        if process.matched {
            return true;
        }
        child_start = process.start;
        parent = process.parent;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_api_key_is_soft_and_enforce_allows() {
        let rules = inspect_environment(|name, _| name == "ANTHROPIC_API_KEY");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].tier, RuleTier::Soft);
        assert!(Guard::default().decide(rules).allowed);
    }

    #[test]
    fn hard_names_are_detected_without_requesting_values() {
        for marker in HARD_ENV {
            let rules = inspect_environment(|name, _| name == *marker);
            assert_eq!(rules.len(), 1);
            assert_eq!(rules[0].tier, RuleTier::Hard);
            assert!(!Guard::default().decide(rules).allowed);
        }
    }

    #[test]
    fn clean_environment_has_no_signal() {
        assert!(inspect_environment(|_, _| false).is_empty());
    }

    #[test]
    fn environment_subprocess_probe() {
        let Ok(case) = std::env::var("MITNC_LOCAL_ENV_TEST_CASE") else {
            return;
        };
        let rules = inspect_environment(env_matches);
        let hard = rules.iter().any(|r| r.tier == RuleTier::Hard);
        assert_eq!(hard, case == "enabled");
        assert!(
            rules
                .iter()
                .all(|r| !r.evidence.contains("synthetic-key-value"))
        );
        assert_eq!(Guard::default().decide(rules).allowed, case != "enabled");
    }

    #[test]
    fn os_flags_reject_zero_empty_and_long_values_but_accept_one() {
        for (marker, value, expected) in [
            ("CLAUDECODE", "", "disabled"),
            ("CLAUDECODE", "0", "disabled"),
            ("CLAUDECODE", "11", "disabled"),
            ("CLAUDECODE", "1", "enabled"),
            ("CLAUDE_CODE_CHILD_SESSION", "1", "enabled"),
            ("CLAUDE_CODE_ENTRYPOINT", "", "disabled"),
            ("CLAUDE_CODE_ENTRYPOINT", "synthetic-session", "enabled"),
        ] {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::environment_subprocess_probe"])
                .env_clear()
                .env("MITNC_LOCAL_ENV_TEST_CASE", expected)
                .env(marker, value)
                .env("ANTHROPIC_API_KEY", "synthetic-key-value")
                .status()
                .unwrap();
            assert!(status.success(), "synthetic marker test failed");
        }
    }

    #[test]
    fn disabled_local_detectors_return_no_signals() {
        let mut config = mitnc_core::Config::default();
        config.detectors.env_vars = false;
        config.detectors.process_ancestry = false;
        let decision = check_local(&Guard::new(config));
        assert!(decision.allowed);
        assert!(decision.matched_rules.is_empty());
    }

    #[test]
    fn names_match_exactly_not_substrings() {
        for name in ["claude", "CLAUDE.EXE", "claude-code", "Claude Helper"] {
            assert!(process_name_matches(name));
        }
        for name in ["my-claude", "claudette", "claude-notes.txt", "node", "bun"] {
            assert!(!process_name_matches(name));
        }
        assert!(!process_name_matches(&"a".repeat(MAX_NAME_BYTES + 1)));
    }

    #[test]
    fn paths_require_executable_or_app_component_boundaries() {
        for path in [
            "/usr/bin/claude",
            "C:\\Tools\\Claude.exe",
            "/Applications/Claude.app/Contents/MacOS/Claude",
        ] {
            assert!(process_path_matches(std::path::Path::new(path)));
        }
        for path in [
            "/home/claude/project/node",
            "/tmp/not-Claude.app/Contents/MacOS/node",
            "/bin/claude-wrapper",
        ] {
            assert!(!process_path_matches(std::path::Path::new(path)));
        }
    }

    #[test]
    fn evidence_contains_no_environment_values() {
        let rules = inspect_environment(|_, _| true);
        assert!(rules.iter().all(|r| !r.evidence.contains("sk-ant-")));
        assert!(rules.iter().all(|r| !r.evidence.contains("/Users/")));
    }

    #[test]
    fn denied_foreign_or_reused_ancestors_cannot_create_detection() {
        let pid = Pid::from_u32(10);
        assert!(!scan_ancestors(pid, 100, Some(Pid::from_u32(9)), |_| None));
        for (same_user, start) in [(false, 90), (true, 0), (true, 101)] {
            assert!(!scan_ancestors(pid, 100, Some(Pid::from_u32(9)), |_| Some(
                Ancestor {
                    same_user,
                    start,
                    parent: None,
                    matched: true,
                }
            )));
        }
        assert!(scan_ancestors(pid, 100, Some(Pid::from_u32(9)), |_| Some(
            Ancestor {
                same_user: true,
                start: 90,
                parent: None,
                matched: true,
            }
        )));
    }

    #[test]
    fn traversal_stops_at_cycles_and_finite_limit() {
        let mut calls = 0;
        assert!(!scan_ancestors(
            Pid::from_u32(1000),
            100,
            Some(Pid::from_u32(999)),
            |pid| {
                calls += 1;
                Some(Ancestor {
                    same_user: true,
                    start: 90,
                    parent: Some(Pid::from_u32(pid.as_u32() - 1)),
                    matched: false,
                })
            }
        ));
        assert_eq!(calls, MAX_ANCESTORS);
        calls = 0;
        assert!(!scan_ancestors(
            Pid::from_u32(10),
            100,
            Some(Pid::from_u32(9)),
            |_| {
                calls += 1;
                Some(Ancestor {
                    same_user: true,
                    start: 90,
                    parent: Some(Pid::from_u32(9)),
                    matched: false,
                })
            }
        ));
        assert_eq!(calls, 1);
    }

    #[test]
    fn live_inspection_is_bounded_and_returns_safe_evidence() {
        let rules = inspect_local();
        assert!(rules.len() <= HARD_ENV.len() + 2);
        assert!(rules.iter().all(|r| r.evidence.len() < 160));
    }
}
