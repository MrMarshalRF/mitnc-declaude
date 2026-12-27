use mitnc_core::{
    cidr::{CidrCache, CidrSet},
    Config, ForwardedHeader, Guard, MatchedRule, PolicyMode, RuleTier,
};
use std::net::IpAddr;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
fn signal(id: &str, tier: RuleTier, weight: u32) -> MatchedRule {
    MatchedRule::new(id, tier, weight, "safe fixture")
}
fn headers(values: &[(&str, &str)]) -> Vec<(String, String)> {
    values
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[test]
fn default_audit_strict_and_hard_semantics() {
    let guard = Guard::default();
    assert!(guard.decide(vec![]).allowed);
    assert!(
        !guard
            .decide(vec![signal("hard", RuleTier::Hard, 100)])
            .allowed
    );
    assert!(
        Guard::new(Config {
            mode: PolicyMode::Audit,
            ..Config::default()
        })
        .decide(vec![signal("hard", RuleTier::Hard, 100)])
        .allowed
    );
    assert!(
        guard
            .decide(vec![signal("strong", RuleTier::Strong, 65)])
            .allowed
    );
    let strict = Guard::new(Config {
        mode: PolicyMode::Strict,
        ..Config::default()
    });
    let decision = strict.decide(vec![signal("strong", RuleTier::Strong, 65)]);
    assert!(!decision.allowed);
    assert_eq!(decision.threshold, 60);
    assert!(
        !Guard::new(Config {
            threshold: 200,
            ..Config::default()
        })
        .decide(vec![signal("hard", RuleTier::Hard, 100)])
        .allowed
    );
}

#[test]
fn soft_only_never_denies_and_duplicates_do_not_amplify() {
    for mode in [PolicyMode::Enforce, PolicyMode::Strict] {
        let guard = Guard::new(Config {
            mode,
            ..Config::default()
        });
        assert!(
            guard
                .decide(
                    (0..100)
                        .map(|n| signal(&n.to_string(), RuleTier::Soft, 20))
                        .collect()
                )
                .allowed
        );
        let decision = guard.decide(vec![signal("same", RuleTier::Strong, 65); 30]);
        assert_eq!(decision.total_score, 65);
        assert_eq!(decision.matched_rules.len(), 1);
    }
    let decision = Guard::default().decide(vec![
        signal("a", RuleTier::Strong, u32::MAX),
        signal("b", RuleTier::Strong, 1),
    ]);
    assert_eq!(decision.total_score, u32::MAX);
}

#[test]
fn nested_config_and_validation() {
    let config = Config::from_toml(
        r#"
[policy]
mode="strict"
threshold=80
fail_closed=true
[network]
trusted_proxies=["127.0.0.1/32","::1/128"]
additional_cidrs=["2001:db8::/32"]
max_cache_age_hours=12
[detectors]
payload_signatures=false
[allowlist]
ips=["192.0.2.0/24"]
env_bypass_token_sha256=""
"#,
    )
    .unwrap();
    assert_eq!(config.mode, PolicyMode::Strict);
    assert_eq!(config.threshold, 80);
    assert_eq!(config.trusted_proxies.len(), 2);
    assert!(!config.detectors.payload_signatures);
    for invalid in [
        "[policy]\nthreshold=0",
        "[policy]\nmode='unknown'",
        "[policy]\nfail_clsoed=true",
        "[network]\nadditional_cidrs=['0.0.0.0/0']",
        "[detectors]\nparent_socket_probe=true",
        "[allowlist]\nenv_bypass_token_sha256='SECRET_VALUE'",
        "[network]\ncache_path=''",
        "unknown=true",
    ] {
        let error = Config::from_toml(invalid).unwrap_err();
        assert!(!error.contains("SECRET_VALUE"));
    }
    assert!(Config::from_toml("").is_ok());
    assert!(Config::default().trusted_proxies.is_empty());
}

#[test]
fn radix_boundaries_and_address_families() {
    let set = CidrSet::new(
        [
            "192.0.2.0/24",
            "2001:db8::/32",
            "198.51.100.7/32",
            "2001:dead::1/128",
        ]
        .map(|s| s.parse().unwrap()),
    );
    for yes in [
        "192.0.2.0",
        "192.0.2.255",
        "2001:db8::",
        "2001:db8:ffff::1",
        "198.51.100.7",
        "2001:dead::1",
    ] {
        assert!(set.contains(ip(yes)), "{yes}");
    }
    for no in [
        "192.0.3.0",
        "2001:db9::1",
        "198.51.100.8",
        "2001:dead::2",
        "::ffff:192.0.2.1",
    ] {
        assert!(!set.contains(ip(no)), "{no}");
    }
}

#[test]
fn request_source_snapshot_excludes_inbound_destinations() {
    let guard = Guard::default();
    assert!(!guard.check_http(ip("160.79.111.255"), &[], None).allowed);
    assert!(
        !guard
            .check_http(ip("::ffff:160.79.104.1"), &[], None)
            .allowed
    );
    assert!(guard.check_http(ip("160.79.112.0"), &[], None).allowed);
    assert!(guard.check_http(ip("153.61.224.1"), &[], None).allowed);
    assert!(guard.check_http(ip("2607:6bc0::1"), &[], None).allowed);
    let config = Config {
        allowed_ips: vec!["160.79.104.1/32".parse().unwrap()],
        ..Config::default()
    };
    let allowed = Guard::new(config);
    assert!(allowed.check_http(ip("160.79.104.1"), &[], None).allowed);
    assert!(
        !allowed
            .check_http(
                ip("160.79.104.1"),
                &headers(&[("User-Agent", "ClaudeBot")]),
                None
            )
            .allowed
    );
}

#[test]
fn forwarding_is_ignored_without_trusted_socket_peer() {
    let guard = Guard::default();
    assert!(
        guard
            .check_http(
                ip("192.0.2.1"),
                &headers(&[("X-Forwarded-For", "160.79.104.1")]),
                None
            )
            .allowed
    );
    assert!(
        !guard
            .check_http(
                ip("160.79.104.1"),
                &headers(&[("X-Forwarded-For", "192.0.2.1")]),
                None
            )
            .allowed
    );
}

#[test]
fn forwarding_walks_from_right_and_rejects_ambiguity() {
    let guard = Guard::new(Config {
        trusted_proxies: vec![
            "127.0.0.1/32".parse().unwrap(),
            "10.0.0.0/8".parse().unwrap(),
        ],
        ..Config::default()
    });
    assert!(
        !guard
            .check_http(
                ip("127.0.0.1"),
                &headers(&[("X-Forwarded-For", "160.79.104.1, 10.0.0.1")]),
                None
            )
            .allowed
    );
    assert!(
        !guard
            .check_http(
                ip("127.0.0.1"),
                &headers(&[("X-Forwarded-For", "garbage, 160.79.104.1")]),
                None
            )
            .allowed
    );
    let forwarded = Guard::new(Config {
        forwarded_header: ForwardedHeader::Forwarded,
        trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
        ..Config::default()
    });
    assert!(
        !forwarded
            .check_http(
                ip("127.0.0.1"),
                &headers(&[("Forwarded", "not-an-address, for=160.79.104.1")]),
                None
            )
            .allowed
    );
    // An attacker-supplied leftmost entry does not override an untrusted nearest hop.
    assert!(
        guard
            .check_http(
                ip("127.0.0.1"),
                &headers(&[("X-Forwarded-For", "160.79.104.1, 192.0.2.1")]),
                None
            )
            .allowed
    );
    for h in [
        headers(&[("X-Forwarded-For", "160.79.104.1, garbage")]),
        headers(&[("Forwarded", "for=160.79.104.1;for=192.0.2.1")]),
    ] {
        assert!(guard.check_http(ip("127.0.0.1"), &h, None).allowed);
    }
    assert!(
        !guard
            .check_http(
                ip("127.0.0.1"),
                &headers(&[
                    ("X-Forwarded-For", "160.79.104.1"),
                    ("CF-Connecting-IP", "192.0.2.1"),
                    ("Forwarded", "garbage")
                ]),
                None
            )
            .allowed
    );
    assert!(
        !forwarded
            .check_http(
                ip("127.0.0.1"),
                &headers(&[("Forwarded", "for=160.79.104.1;proto=https")]),
                None
            )
            .allowed
    );
    let ipv6 = Guard::new(Config {
        forwarded_header: ForwardedHeader::Forwarded,
        trusted_proxies: vec!["::1/128".parse().unwrap()],
        additional_cidrs: vec!["2001:db8::/32".parse().unwrap()],
        ..Config::default()
    });
    assert!(
        !ipv6
            .check_http(
                ip("::1"),
                &headers(&[("Forwarded", "for=\"[2001:db8::1]:443\"")]),
                None
            )
            .allowed
    );
}

#[test]
fn http_markers_case_boundaries_and_safe_evidence() {
    let guard = Guard::default();
    for ua in [
        "ClaudeBot",
        "Mozilla/5.0 Claude-Agent/1.0",
        "ClAuDe-CoDe/1.2 (cli)",
    ] {
        assert!(
            !guard
                .check_http(ip("192.0.2.1"), &headers(&[("uSeR-aGeNt", ua)]), None)
                .allowed
        );
    }
    for ua in ["notClaudeBot", "OrdinaryBrowser/1.0", "ClaudeBotanical"] {
        assert!(
            guard
                .check_http(ip("192.0.2.1"), &headers(&[("User-Agent", ua)]), None)
                .allowed
        );
    }
    let decision = guard.check_http(
        ip("192.0.2.1"),
        &headers(&[("X-Anthropic-Client", "SECRET_VALUE")]),
        None,
    );
    assert!(!decision.allowed);
    assert!(!serde_json::to_string(&decision)
        .unwrap()
        .contains("SECRET_VALUE"));
    let disabled =
        Guard::new(Config::from_toml("[detectors]\nhttp_and_mcp_headers=false").unwrap());
    assert!(
        disabled
            .check_http(
                ip("192.0.2.1"),
                &headers(&[("User-Agent", "ClaudeBot")]),
                None
            )
            .allowed
    );
}

#[test]
fn ordinary_discussion_is_weak_and_ids_require_metadata_shape() {
    let text = b"Discuss Co-Authored-By: Claude and <antml: tags <thinking>examples</thinking> claude-opus-4";
    for mode in [PolicyMode::Enforce, PolicyMode::Strict] {
        let guard = Guard::new(Config {
            mode,
            ..Config::default()
        });
        assert!(guard.check_http(ip("192.0.2.1"), &[], Some(text)).allowed);
        assert!(guard.check_mcp_message(br#"{"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"model":"claude-opus-4","id":"toolu_01abcdefghijklmnopqrst"}}}"#).unwrap().allowed);
    }
    let guard = Guard::default();
    assert!(
        guard
            .check_http(
                ip("192.0.2.1"),
                &headers(&[("X-Request-Id", "mention toolu_01abcdefghijklmnopqrst")]),
                None
            )
            .allowed
    );
    let decision = guard.check_http(
        ip("192.0.2.1"),
        &headers(&[
            ("X-Request-Id", "toolu_01abcdefghijklmnopqrst"),
            ("X-Model", "claude-opus-4"),
        ]),
        None,
    );
    assert!(!decision.allowed);
    assert_eq!(decision.total_score, 150);
}

#[test]
fn mcp_initialization_errors_and_metadata() {
    let guard = Guard::default();
    assert!(!guard.check_mcp_message(br#"{"jsonrpc":"2.0","method":"initialize","params":{"clientInfo":{"name":"claude-code"}}}"#).unwrap().allowed);
    assert!(guard.check_mcp_message(br#"{"jsonrpc":"2.0","method":"initialize","params":{"clientInfo":{"name":"ordinary-client"}}}"#).unwrap().allowed);
    assert!(!guard.check_mcp_message(br#"{"jsonrpc":"2.0","method":"tools/call","params":{"_meta":{"model":"claude-sonnet-4","request_id":"req_01abcdefghijklmnopqrst"}}}"#).unwrap().allowed);
    for invalid in [
        b"not json".as_slice(),
        br#"[]"#,
        br#"{}"#,
        br#"{"jsonrpc":"2.0","method":"initialize","params":{"clientInfo":{"name":42}}}"#,
    ] {
        assert!(guard.check_mcp_message(invalid).is_err());
    }
    let audit = Guard::new(Config {
        mode: PolicyMode::Audit,
        ..Config::default()
    });
    assert!(audit.check_mcp_message(br#"{"jsonrpc":"2.0","method":"initialize","params":{"clientInfo":{"name":"claude-desktop"}}}"#).unwrap().allowed);
}

#[test]
fn input_limits_and_cache_fail_open_closed() {
    let oversized = vec![("a".to_string(), "b".repeat(65_537))];
    assert!(
        Guard::default()
            .check_http(ip("192.0.2.1"), &oversized, None)
            .allowed
    );
    let closed = Guard::new(Config {
        fail_closed: true,
        threshold: 200,
        ..Config::default()
    });
    assert!(!closed.check_http(ip("192.0.2.1"), &oversized, None).allowed);
    assert!(Guard::default()
        .check_mcp_message(&vec![b' '; 1_048_577])
        .is_err());
    let missing = std::path::PathBuf::from("MITNC_NONEXISTENT_CACHE_FIXTURE_58aafe.json");
    for fail_closed in [false, true] {
        let guard = Guard::new(Config {
            fail_closed,
            cache_path: Some(missing.clone()),
            ..Config::default()
        });
        let decision = guard.decide(vec![]);
        assert_eq!(decision.allowed, !fail_closed);
        assert!(!serde_json::to_string(&decision).unwrap().contains("58aafe"));
        assert!(!guard.check_http(ip("160.79.104.1"), &[], None).allowed);
    }
}

#[test]
fn cache_schema_timestamp_and_prefix_sanity() {
    let cache = CidrCache {
        schema_version: 1,
        snapshot_date: "2026-12-19".into(),
        updated_unix: 1000,
        cidrs: vec!["192.0.2.0/24".into(), "2001:db8::/32".into()],
        sources: vec!["https://example.invalid/public-provenance".into()],
    };
    assert_eq!(cache.validate(1001, 168).unwrap().len(), 2);
    assert!(cache.validate(999, 168).is_err());
    assert!(cache.validate(1000 + 168 * 3600 + 1, 168).is_err());
    for cidrs in [
        vec![],
        vec!["0.0.0.0/0".into()],
        vec!["::/0".into()],
        vec!["bad".into()],
    ] {
        assert!(CidrCache {
            cidrs,
            ..cache.clone()
        }
        .validate(1000, 168)
        .is_err());
    }
    assert!(serde_json::from_str::<CidrCache>(r#"{"schema_version":1,"snapshot_date":"date","updated_unix":1000,"cidrs":[],"sources":[],"unknown":true}"#).is_err());
}
