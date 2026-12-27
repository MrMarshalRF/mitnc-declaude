#![cfg(feature = "sync")]
use mitnc_net::sync::{
    parse_source, validate_prefixes, write_cache, CidrCache, Source, BOTS_URL, MAX_BYTES,
};

#[test]
#[ignore = "requires an explicit, task-owned capture of the public official outbound source"]
fn parse_explicit_official_outbound_capture() {
    use std::io::Read;
    let path = std::env::var_os("MITNC_OUTBOUND_CAPTURE").expect("explicit capture path required");
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .unwrap()
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .unwrap();
    let ranges = parse_source(Source::Outbound, &bytes).unwrap();
    assert_eq!(
        ranges,
        vec![
            "153.61.208.0/20",
            "153.61.208.0/21",
            "153.61.216.0/21",
            "160.79.104.0/21"
        ]
    );
}

#[test]
fn outbound_parser_excludes_inbound_destinations() {
    let doc = b"# IP addresses\n## Inbound\n`153.61.224.0/22`\n## Outbound IP addresses\n* `160.79.104.0/21`\n* `153.61.208.0/20`\n## Inbound IP addresses\n`2607:6bc0::/48`\n";
    let cidrs = parse_source(Source::Outbound, doc).unwrap();
    assert_eq!(cidrs, vec!["153.61.208.0/20", "160.79.104.0/21"]);
    assert!(parse_source(Source::Outbound, b"## Inbound\n`153.61.224.0/22`").is_err());
}

#[test]
fn outbound_parser_ignores_mask_prose_and_phased_out_sections() {
    let doc = b"# IP addresses\n## Outbound IP addresses\nThe /20 block combines smaller prefixes; `/20` is a mask.\n```text\n160.79.104.0/21\n153.61.208.0/20\n```\n## Phased-out outbound IP addresses\n192.0.2.0/24\n## Inbound IP addresses\n153.61.224.0/22\n";
    assert_eq!(
        parse_source(Source::Outbound, doc).unwrap(),
        vec!["153.61.208.0/20", "160.79.104.0/21"]
    );
    assert!(parse_source(
        Source::Outbound,
        b"## Phased-out outbound IP addresses\n192.0.2.0/24\n"
    )
    .is_err());
    for malformed in ["160.79.104.0/99", "160.79.104.0/bad", "160.79.104.0/"] {
        let doc = format!("## Outbound IP addresses\n153.61.208.0/20\n{malformed}\n");
        assert!(parse_source(Source::Outbound, doc.as_bytes()).is_err());
    }
}
#[test]
fn outbound_parser_handles_closed_code_span_before_bold_heading_punctuation() {
    let doc =
        b"## Outbound IP addresses\n**From `153.61.216.0/21`:**\n* `::/32`: IPv6 test prefix\n";
    assert_eq!(
        parse_source(Source::Outbound, doc).unwrap(),
        vec!["153.61.216.0/21", "::/32"]
    );
    for malformed in ["160.79.104.0/bad", "160.79.104.0/", "160.79.104.0/21:"] {
        let doc = format!("## Outbound IP addresses\n153.61.208.0/20\n**From `{malformed}`:**\n");
        assert!(parse_source(Source::Outbound, doc.as_bytes()).is_err());
    }
}

#[test]
fn feed_bounds_unknown_schema_and_prefix_validation() {
    let valid =
        br#"{"prefixes":[{"ipv4Prefix":"216.73.216.0/22"},{"ipv6Prefix":"2001:db8::/32"}]}"#;
    assert_eq!(parse_source(Source::Bots, valid).unwrap().len(), 2);
    for invalid in [
        br#"{"prefixes":[]}"#.as_slice(),
        br#"{"prefixes":[{"ipv4Prefix":"0.0.0.0/0"}]}"#,
        br#"{"prefixes":[{"wrong":"192.0.2.0/24"}]}"#,
    ] {
        assert!(parse_source(Source::Bots, invalid).is_err());
    }
    assert!(parse_source(Source::Sail, b"unverified text feed").is_err());
    assert!(parse_source(Source::Bots, &vec![b' '; MAX_BYTES + 1]).is_err());
    assert!(validate_prefixes(vec!["192.0.2.1/24".into()]).is_err());
    assert!(validate_prefixes(vec!["2001:db8::/31".into()]).is_err());
    assert!(Source::from_url("http://claude.com/crawling/bots.json").is_err());
    assert!(Source::from_url("https://claude.com.evil.test/crawling/bots.json").is_err());
}
#[test]
fn atomic_cache_replacement_and_validation_failure_preserve_old_bytes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cidrs.json");
    std::fs::write(&path, b"old snapshot").unwrap();
    let mut cache = CidrCache {
        schema_version: 1,
        snapshot_date: "2026-12-27".into(),
        updated_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        cidrs: vec!["216.73.216.0/22".into()],
        sources: vec![BOTS_URL.into()],
    };
    cache.cidrs = vec!["0.0.0.0/0".into()];
    assert!(write_cache(&path, &cache).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"old snapshot");
    cache.cidrs = (0..4097)
        .map(|i| format!("10.{}.{}.{}/32", i / 65536, i / 256 % 256, i % 256))
        .collect();
    assert!(write_cache(&path, &cache).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"old snapshot");
    let synthetic_peer = "198.51.100.7".parse().unwrap();
    assert!(
        mitnc_core::Guard::default()
            .check_http(synthetic_peer, &[], None)
            .allowed
    );
    cache.cidrs = vec!["198.51.100.0/24".into()];
    write_cache(&path, &cache).unwrap();
    let readback: CidrCache = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(readback.cidrs, cache.cidrs);
    let cached_guard = mitnc_core::Guard::new(mitnc_core::Config {
        cache_path: Some(path.clone()),
        ..mitnc_core::Config::default()
    });
    let cached_decision = cached_guard.check_http(synthetic_peer, &[], None);
    assert!(!cached_decision.allowed);
    assert!(cached_decision
        .matched_rules
        .iter()
        .any(|rule| rule.id == "CIDR_REQUEST_SOURCE"));
    // Existing-directory destination fails at persist without damaging contents.
    let destination_dir = directory.path().join("existing");
    std::fs::create_dir(&destination_dir).unwrap();
    std::fs::write(destination_dir.join("sentinel"), b"keep").unwrap();
    assert!(write_cache(&destination_dir, &cache).is_err());
    assert_eq!(
        std::fs::read(destination_dir.join("sentinel")).unwrap(),
        b"keep"
    );
}
