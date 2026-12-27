use crate::PolicyMode;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Select the single header that the configured proxy actually sanitizes/appends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForwardedHeader {
    #[default]
    #[serde(rename = "x-forwarded-for")]
    XForwardedFor,
    #[serde(rename = "forwarded")]
    Forwarded,
    #[serde(rename = "cf-connecting-ip")]
    CfConnectingIp,
}
impl ForwardedHeader {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::XForwardedFor => "x-forwarded-for",
            Self::Forwarded => "forwarded",
            Self::CfConnectingIp => "cf-connecting-ip",
        }
    }
}

/// Detector switches. Unsupported probes are disabled and rejected when enabled.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DetectorConfig {
    pub env_vars: bool,
    pub process_ancestry: bool,
    pub cidr_blocklist: bool,
    pub http_and_mcp_headers: bool,
    pub anthropic_id_prefixes: bool,
    pub payload_signatures: bool,
    pub live_session_mtime: bool,
    pub parent_socket_probe: bool,
    pub shell_snapshot_probe: bool,
    pub integrity_canary: bool,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            env_vars: true,
            process_ancestry: true,
            cidr_blocklist: true,
            http_and_mcp_headers: true,
            anthropic_id_prefixes: true,
            payload_signatures: true,
            live_session_mtime: false,
            parent_socket_probe: false,
            shell_snapshot_probe: false,
            integrity_canary: false,
        }
    }
}

/// Runtime configuration. No secret value or emergency bypass token is stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub mode: PolicyMode,
    pub threshold: u32,
    pub fail_closed: bool,
    pub trusted_proxies: Vec<IpNet>,
    pub forwarded_header: ForwardedHeader,
    pub allowed_ips: Vec<IpNet>,
    pub additional_cidrs: Vec<IpNet>,
    pub cache_path: Option<PathBuf>,
    pub max_cache_age_hours: u64,
    pub detectors: DetectorConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mode: PolicyMode::Enforce,
            threshold: 100,
            fail_closed: false,
            trusted_proxies: Vec::new(),
            forwarded_header: ForwardedHeader::default(),
            allowed_ips: Vec::new(),
            additional_cidrs: Vec::new(),
            cache_path: None,
            max_cache_age_hours: 168,
            detectors: DetectorConfig::default(),
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileConfig {
    policy: PolicyConfig,
    detectors: DetectorConfig,
    network: NetworkConfig,
    allowlist: AllowlistConfig,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PolicyConfig {
    mode: PolicyMode,
    threshold: u32,
    fail_closed: bool,
}
impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            mode: PolicyMode::Enforce,
            threshold: 100,
            fail_closed: false,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct NetworkConfig {
    trusted_proxies: Vec<IpNet>,
    forwarded_header: ForwardedHeader,
    additional_cidrs: Vec<IpNet>,
    cache_path: Option<PathBuf>,
    max_cache_age_hours: u64,
}
impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            forwarded_header: ForwardedHeader::default(),
            additional_cidrs: Vec::new(),
            cache_path: None,
            max_cache_age_hours: 168,
        }
    }
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct AllowlistConfig {
    ips: Vec<IpNet>,
    env_bypass_token_sha256: Option<String>,
}

impl Config {
    /// Parse the documented nested TOML tables. Invalid values never silently fall back.
    /// Errors deliberately omit source excerpts, paths and input values.
    pub fn from_toml(input: &str) -> Result<Self, String> {
        if input.len() > 65_536 {
            return Err("configuration exceeds 65536 bytes".into());
        }
        let file: FileConfig = toml::from_str(input)
            .map_err(|_| "invalid configuration or unknown configuration key".to_string())?;
        if file
            .allowlist
            .env_bypass_token_sha256
            .as_ref()
            .is_some_and(|v| !v.is_empty())
        {
            return Err("environment bypass tokens are unsupported".into());
        }
        let config = Self {
            mode: file.policy.mode,
            threshold: file.policy.threshold,
            fail_closed: file.policy.fail_closed,
            trusted_proxies: file.network.trusted_proxies,
            forwarded_header: file.network.forwarded_header,
            additional_cidrs: file.network.additional_cidrs,
            cache_path: file.network.cache_path,
            max_cache_age_hours: file.network.max_cache_age_hours,
            allowed_ips: file.allowlist.ips,
            detectors: file.detectors,
        };
        config.validate()?;
        Ok(config)
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.threshold == 0 || self.threshold > 10_000 {
            return Err("policy threshold must be in 1..=10000".into());
        }
        if self.max_cache_age_hours == 0 || self.max_cache_age_hours > 87_600 {
            return Err("maximum cache age must be in 1..=87600 hours".into());
        }
        if self.trusted_proxies.len() > 256
            || self.allowed_ips.len() > 4096
            || self.additional_cidrs.len() > 4096
        {
            return Err("too many configured network prefixes".into());
        }
        if self
            .additional_cidrs
            .iter()
            .any(|n| !crate::cidr::acceptable_prefix(n))
        {
            return Err("additional CIDR prefix is too broad".into());
        }
        if self
            .cache_path
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            return Err("cache path must not be empty".into());
        }
        if self.detectors.live_session_mtime
            || self.detectors.parent_socket_probe
            || self.detectors.shell_snapshot_probe
            || self.detectors.integrity_canary
        {
            return Err("requested detector is not implemented in this release".into());
        }
        Ok(())
    }
}
