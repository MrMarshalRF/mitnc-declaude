//! Explicit, opt-in synchronization. No library startup triggers network I/O.
use ipnet::IpNet;
use serde_json::Value;
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const MAX_BYTES: usize = 1024 * 1024;
pub const DOCS_URL: &str = "https://platform.claude.com/docs/en/api/ip-addresses.md";
pub const BOTS_URL: &str = "https://claude.com/crawling/bots.json";
pub const SAIL_URL: &str = "https://claude.com/.well-known/sail";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Outbound,
    Bots,
    Sail,
}
impl Source {
    pub fn url(self) -> &'static str {
        match self {
            Self::Outbound => DOCS_URL,
            Self::Bots => BOTS_URL,
            Self::Sail => SAIL_URL,
        }
    }
    pub fn from_url(url: &str) -> Result<Self, String> {
        match url {
            DOCS_URL => Ok(Self::Outbound),
            BOTS_URL => Ok(Self::Bots),
            SAIL_URL => Ok(Self::Sail),
            _ => Err("source URL is not allowlisted".into()),
        }
    }
}

pub use mitnc_core::cidr::CidrCache;

/// Parse only documented source-specific structures; unknown formats fail shut.
/// Outbound request-source ranges are deliberately separate from inbound API
/// destinations. No claim is made about completeness of the optional SAIL feed.
pub fn parse_source(source: Source, bytes: &[u8]) -> Result<Vec<String>, String> {
    if bytes.len() > MAX_BYTES {
        return Err("source exceeds 1 MiB".into());
    }
    let raw = std::str::from_utf8(bytes).map_err(|_| "source is not UTF-8")?;
    let ranges = match source {
        Source::Outbound => parse_outbound(raw)?,
        Source::Bots | Source::Sail => {
            let value: Value = serde_json::from_str(raw).map_err(|_| "source JSON is invalid")?;
            let prefixes = value
                .get("prefixes")
                .and_then(Value::as_array)
                .ok_or("source prefixes array missing")?;
            if prefixes.len() > 4096 {
                return Err("too many prefixes".into());
            }
            let mut ranges = Vec::new();
            for item in prefixes {
                let mut found = false;
                for key in ["ipv4Prefix", "ipv6Prefix"] {
                    if let Some(value) = item.get(key) {
                        ranges.push(value.as_str().ok_or("prefix is not a string")?.to_owned());
                        found = true;
                    }
                }
                if !found {
                    return Err("unknown prefix record".into());
                }
            }
            ranges
        }
    };
    validate_prefixes(ranges)
}

fn parse_outbound(raw: &str) -> Result<Vec<String>, String> {
    let mut active = false;
    let mut heading_depth = 0;
    let mut saw_section = false;
    let mut ranges = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let depth = trimmed.bytes().take_while(|b| *b == b'#').count();
        if depth > 0 && trimmed.as_bytes().get(depth) == Some(&b' ') {
            let title = trimmed[depth..].trim().to_ascii_lowercase();
            if title == "outbound ip addresses" {
                active = true;
                heading_depth = depth;
                saw_section = true;
            } else if active
                && (depth <= heading_depth
                    || title.contains("inbound")
                    || title.contains("outbound"))
            {
                active = false;
            }
            continue;
        }
        if active {
            // Extract only plain CIDR tokens from the outbound section. Parsing
            // and sanity checks reject malformed or overbroad advertised ranges.
            for token in trimmed.split_whitespace() {
                let token = markdown_cidr_token(token);
                if let Some((address, _prefix)) = token.split_once('/') {
                    // A mask-only prose token such as `/20` is not a CIDR.
                    // Keep malformed masks after real addresses for strict
                    // validation below, rather than accepting a partial feed.
                    if address.parse::<std::net::IpAddr>().is_ok() {
                        ranges.push(token.to_owned());
                    }
                }
            }
        }
    }
    if !saw_section {
        return Err("outbound section missing".into());
    }
    Ok(ranges)
}

fn markdown_cidr_token(token: &str) -> &str {
    let token = token.trim_matches(|c: char| matches!(c, '*' | '|' | ',' | ';' | '(' | ')'));
    if let Some((code, suffix)) = token
        .strip_prefix('`')
        .and_then(|body| body.split_once('`'))
    {
        // Markdown list headings can end in `address/mask`:**. Only remove
        // punctuation OUTSIDE a closed code span. In-span `address/21:` and
        // other malformed masks still fail validation, and IPv6 colons survive.
        if suffix
            .bytes()
            .all(|b| matches!(b, b':' | b'*' | b'|' | b',' | b';' | b'(' | b')' | b'.'))
        {
            return code;
        }
    }
    token.trim_matches('`')
}

pub fn validate_prefixes(ranges: Vec<String>) -> Result<Vec<String>, String> {
    if ranges.is_empty() || ranges.len() > 4096 {
        return Err("empty or oversized prefix list".into());
    }
    let mut unique = BTreeSet::new();
    for range in ranges {
        let net: IpNet = range.parse().map_err(|_| "invalid CIDR prefix")?;
        let minimum = match net {
            IpNet::V4(_) => 16,
            IpNet::V6(_) => 32,
        };
        if net.prefix_len() < minimum {
            return Err("CIDR prefix is too broad".into());
        }
        if net.addr() != net.network() {
            return Err("CIDR prefix has nonzero host bits".into());
        }
        unique.insert(net.to_string());
    }
    Ok(unique.into_iter().collect())
}

/// Create a completely validated cache, then atomically replace the destination
/// using a same-directory temporary file. On validation, fetch, serialization,
/// write or persist failure the existing destination is retained.
pub fn write_cache(path: &Path, cache: &CidrCache) -> Result<(), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock precedes epoch")?
        .as_secs();
    cache.validate(now, 168)?;
    if cache.schema_version != 1 || !valid_date(&cache.snapshot_date) || cache.updated_unix == 0 {
        return Err("invalid cache metadata".into());
    }
    if cache.sources.is_empty() || cache.sources.len() > 3 {
        return Err("invalid cache sources".into());
    }
    for url in &cache.sources {
        Source::from_url(url)?;
    }
    let _ = validate_prefixes(cache.cidrs.clone())?;
    let bytes = serde_json::to_vec_pretty(cache).map_err(|_| "cache serialization failed")?;
    if bytes.len() > MAX_BYTES {
        return Err("cache exceeds 1 MiB".into());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .map_err(|_| "cache temporary file creation failed")?;
    temporary
        .write_all(&bytes)
        .map_err(|_| "cache write failed")?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|_| "cache sync failed")?;
    temporary
        .persist(path)
        .map_err(|_| "atomic cache replacement failed")?;
    Ok(())
}
fn valid_date(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
        && s[5..7]
            .parse::<u8>()
            .is_ok_and(|month| (1..=12).contains(&month))
        && s[8..10]
            .parse::<u8>()
            .is_ok_and(|day| (1..=31).contains(&day))
}

/// Explicit network operation against exact HTTPS official endpoints. Redirects
/// and environment proxies are disabled. Every selected source must succeed;
/// failure never commits a partial feed. SAIL is opt-in and format-validated.
pub fn synchronize(
    path: &Path,
    snapshot_date: &str,
    sources: &[Source],
) -> Result<CidrCache, String> {
    if sources.is_empty() || sources.len() > 3 || !valid_date(snapshot_date) {
        return Err("invalid synchronization options".into());
    }
    let client = reqwest::blocking::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent("mitnc-sync/0.1.0 (explicit CIDR refresh)")
        .build()
        .map_err(|_| "HTTPS client initialization failed")?;
    let mut cidrs = Vec::new();
    let mut urls = BTreeSet::new();
    for &source in sources {
        if !urls.insert(source.url().to_owned()) {
            return Err("duplicate source".into());
        }
        let response = client
            .get(source.url())
            .send()
            .map_err(|_| "source request failed")?;
        if !response.status().is_success() {
            return Err("source returned unsuccessful status".into());
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_BYTES as u64)
        {
            return Err("source exceeds 1 MiB".into());
        }
        let mut bytes = Vec::new();
        response
            .take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| "source read failed")?;
        cidrs.extend(parse_source(source, &bytes)?);
    }
    let cache = CidrCache {
        schema_version: 1,
        snapshot_date: snapshot_date.to_owned(),
        updated_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system clock precedes epoch")?
            .as_secs(),
        cidrs: validate_prefixes(cidrs)?,
        sources: urls.into_iter().collect(),
    };
    write_cache(path, &cache)?;
    Ok(cache)
}
