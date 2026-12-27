use crate::{inspection_error, Guard, MatchedRule, MitncDecision, RuleTier};
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};

const MAX_BODY: usize = 1_048_576;
const MAX_HEADERS: usize = 256;
const MAX_HEADER_BYTES: usize = 65_536;
const MAX_HOPS: usize = 32;

pub(crate) fn check_http(
    guard: &Guard,
    peer: IpAddr,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> MitncDecision {
    let peer = normalize(peer);
    let mut rules = Vec::new();
    let mut count = 0usize;
    let oversized = headers.len() > MAX_HEADERS
        || headers.iter().any(|(k, v)| {
            count = count.saturating_add(k.len()).saturating_add(v.len());
            count > MAX_HEADER_BYTES
        });
    if oversized {
        rules.push(inspection_error(
            guard.config.fail_closed,
            "HTTP_INPUT_LIMIT",
            "HTTP headers exceed inspection limit",
        ));
        // Always evaluate the observed socket peer even when metadata is too large.
        address_rules(guard, peer, &mut rules);
        return guard.decide(rules);
    }
    let client = if guard.trusted.contains(peer) {
        forwarded_client(guard, peer, headers).unwrap_or(peer)
    } else {
        peer
    };
    // An IP allowlist exempts only address matching. It cannot suppress explicit
    // client metadata, parser errors or fail-closed startup diagnostics.
    address_rules(guard, client, &mut rules);
    for (key, value) in headers {
        if guard.config.detectors.http_and_mcp_headers {
            if key.eq_ignore_ascii_case("user-agent") && ua_marker(value) {
                rules.push(rule(
                    "HTTP_USER_AGENT",
                    RuleTier::Hard,
                    100,
                    "User-Agent declares a configured client marker",
                ));
            }
            if key.eq_ignore_ascii_case("x-anthropic-client") {
                rules.push(rule(
                    "HTTP_ANTHROPIC_CLIENT",
                    RuleTier::Hard,
                    100,
                    "vendor client header is present",
                ));
            }
        }
        if guard.config.detectors.anthropic_id_prefixes
            && ["x-request-id", "x-tool-call-id", "x-correlation-id"]
                .iter()
                .any(|k| key.eq_ignore_ascii_case(k))
        {
            id_marker(value, &mut rules);
        }
        if guard.config.detectors.anthropic_id_prefixes
            && ["x-model", "x-model-id", "anthropic-model"]
                .iter()
                .any(|k| key.eq_ignore_ascii_case(k))
            && model_marker(value)
        {
            rules.push(rule(
                "METADATA_MODEL",
                RuleTier::Strong,
                75,
                "metadata declares a configured model marker",
            ));
        }
    }
    if let Some(body) = body {
        if body.len() > MAX_BODY {
            rules.push(inspection_error(
                guard.config.fail_closed,
                "PAYLOAD_INPUT_LIMIT",
                "payload exceeds inspection limit",
            ));
        } else if guard.config.detectors.payload_signatures {
            weak_payload(body, &mut rules);
        }
    }
    guard.decide(rules)
}

fn address_rules(guard: &Guard, address: IpAddr, rules: &mut Vec<MatchedRule>) {
    if guard.config.detectors.cidr_blocklist
        && !guard.allowed.contains(address)
        && guard.blocked.contains(address)
    {
        rules.push(rule(
            "CIDR_REQUEST_SOURCE",
            RuleTier::Hard,
            100,
            "request source matches configured public CIDR snapshot",
        ));
    }
}

fn rule(id: &str, tier: RuleTier, weight: u32, evidence: &str) -> MatchedRule {
    MatchedRule::new(id, tier, weight, evidence)
}

fn ua_marker(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    [
        "claudebot",
        "claude-user",
        "claude-searchbot",
        "claude-web",
        "claude-agent",
        "anthropic-ai",
        "claude-code/",
    ]
    .iter()
    .any(|marker| {
        lower.match_indices(marker).any(|(start, _)| {
            let before = lower.as_bytes().get(start.wrapping_sub(1));
            let end = start + marker.len();
            let after = lower.as_bytes().get(end);
            let boundary = |c: &u8| !c.is_ascii_alphanumeric() && *c != b'-' && *c != b'_';
            before.is_none_or(boundary) && (marker.ends_with('/') || after.is_none_or(boundary))
        })
    })
}

fn model_marker(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    [
        "claude-opus-",
        "claude-sonnet-",
        "claude-haiku-",
        "anthropic.claude-",
    ]
    .iter()
    .any(|p| lower.starts_with(p))
        && lower
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b':'))
        && lower.len() <= 160
}

fn id_marker(value: &str, rules: &mut Vec<MatchedRule>) {
    for (prefix, id, weight) in [
        ("srvtoolu_01", "ID_SERVER_TOOL_PREFIX", 75),
        ("toolu_01", "ID_TOOL_PREFIX", 75),
        ("msg_01", "ID_MESSAGE_PREFIX", 65),
        ("req_01", "ID_REQUEST_PREFIX", 50),
    ] {
        if value.strip_prefix(prefix).is_some_and(|tail| {
            (20..=128).contains(&tail.len()) && tail.bytes().all(|b| b.is_ascii_alphanumeric())
        }) {
            rules.push(rule(
                id,
                RuleTier::Strong,
                weight,
                "metadata matches a public identifier format; attribution is unverified",
            ));
            return;
        }
    }
}

fn weak_payload(bytes: &[u8], rules: &mut Vec<MatchedRule>) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let lower = text.to_ascii_lowercase();
    // Free text can quote documentation, examples or another author's output.
    // It is deliberately weak, even when several signatures appear together.
    if [
        "co-authored-by: claude",
        "noreply@anthropic.com",
        "generated with [claude code]",
    ]
    .iter()
    .any(|s| lower.contains(s))
    {
        rules.push(rule(
            "PAYLOAD_ATTRIBUTION_TEXT",
            RuleTier::Soft,
            25,
            "text includes a quoted or self-declared attribution marker",
        ));
    }
    if ["<antml:", "</antml:", "<antthinking>", "<antartifact"]
        .iter()
        .any(|s| lower.contains(s))
    {
        rules.push(rule(
            "PAYLOAD_MARKUP",
            RuleTier::Soft,
            25,
            "text includes a public markup marker",
        ));
    }
    if lower.contains("<thinking>") && lower.contains("</thinking>") {
        rules.push(rule(
            "PAYLOAD_GENERIC_THINKING",
            RuleTier::Soft,
            15,
            "text includes generic thinking markup",
        ));
    }
}

pub(crate) fn check_mcp(guard: &Guard, bytes: &[u8]) -> Result<MitncDecision, String> {
    if bytes.len() > MAX_BODY {
        return Err("MCP message exceeds inspection limit".into());
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| "invalid MCP JSON".to_string())?;
    let object = value
        .as_object()
        .ok_or_else(|| "MCP message must be a JSON-RPC object".to_string())?;
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err("MCP message must declare JSON-RPC 2.0".into());
    }
    let mut rules = Vec::new();
    if object.get("method").and_then(Value::as_str) == Some("initialize") {
        if let Some(info) = value.pointer("/params/clientInfo") {
            let name = info
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| "MCP initialize clientInfo.name must be a string".to_string())?;
            let lower = name.to_ascii_lowercase();
            if name.len() > 256 {
                return Err("MCP client name exceeds inspection limit".into());
            }
            if guard.config.detectors.http_and_mcp_headers
                && [
                    "claude-code",
                    "claude-ai",
                    "claude-desktop",
                    "claude-",
                    "anthropic-",
                ]
                .iter()
                .any(|p| lower.starts_with(p))
            {
                rules.push(rule(
                    "MCP_CLIENT_INFO",
                    RuleTier::Hard,
                    100,
                    "MCP clientInfo declares a configured client marker",
                ));
            }
        }
    }
    if guard.config.detectors.anthropic_id_prefixes {
        // Only named metadata locations are scanned strongly; arguments and
        // ordinary prose remain weak and cannot prove model identity.
        if let Some(meta) = value.get("_meta") {
            scan_metadata(meta, 0, &mut rules);
        }
        if let Some(meta) = value.pointer("/params/_meta") {
            scan_metadata(meta, 0, &mut rules);
        }
    }
    if guard.config.detectors.payload_signatures {
        weak_payload(bytes, &mut rules);
    }
    Ok(guard.decide(rules))
}

fn scan_metadata(value: &Value, depth: usize, rules: &mut Vec<MatchedRule>) {
    if depth >= 16 {
        return;
    }
    if let Some(object) = value.as_object() {
        for (key, val) in object {
            if let Some(text) = val.as_str() {
                match key.to_ascii_lowercase().as_str() {
                    "tool_use_id" | "tool_call_id" | "request_id" | "message_id"
                    | "correlation_id" => id_marker(text, rules),
                    "model" | "model_id" if model_marker(text) => rules.push(rule(
                        "METADATA_MODEL",
                        RuleTier::Strong,
                        75,
                        "metadata declares a configured model marker",
                    )),
                    _ => {}
                }
            } else {
                scan_metadata(val, depth + 1, rules);
            }
        }
    } else if let Some(items) = value.as_array() {
        for item in items {
            scan_metadata(item, depth + 1, rules);
        }
    }
}

fn forwarded_client(guard: &Guard, peer: IpAddr, headers: &[(String, String)]) -> Option<IpAddr> {
    let mut candidates = Vec::new();
    for format in [guard.config.forwarded_header.name()] {
        let values = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(format))
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>();
        if values.is_empty() {
            continue;
        }
        if format == "cf-connecting-ip" && values.len() != 1 {
            return None;
        }
        let parts = values.iter().flat_map(|v| v.split(',')).collect::<Vec<_>>();
        if parts.is_empty() || (format == "cf-connecting-ip" && parts.len() != 1) {
            return None;
        }
        let mut current = peer;
        for (index, part) in parts.iter().rev().enumerate() {
            if !guard.trusted.contains(current) {
                break;
            }
            if index >= MAX_HOPS {
                return None;
            }
            // Parse only the trusted suffix. Text to the left of the first
            // untrusted hop is attacker-controlled and cannot invalidate it.
            current = if format == "forwarded" {
                let mut found = None;
                for field in part.split(';') {
                    let (key, val) = field.trim().split_once('=')?;
                    if key.eq_ignore_ascii_case("for") {
                        if found.is_some() {
                            return None;
                        }
                        found = Some(parse_address(val.trim())?);
                    }
                }
                found?
            } else {
                parse_address(part.trim())?
            };
        }
        candidates.push(current);
    }
    let first = *candidates.first()?;
    if candidates.iter().all(|c| *c == first) {
        Some(first)
    } else {
        None
    }
}

fn parse_address(value: &str) -> Option<IpAddr> {
    let value = if value.starts_with('"') && value.ends_with('"') && value.len() >= 2 {
        &value[1..value.len() - 1]
    } else {
        value
    };
    value
        .parse()
        .ok()
        .or_else(|| value.parse::<SocketAddr>().ok().map(|s| s.ip()))
        .or_else(|| value.strip_prefix('[')?.strip_suffix(']')?.parse().ok())
        .map(normalize)
}

fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        _ => ip,
    }
}
