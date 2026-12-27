//! Offline policy signals for self-declared client metadata and public address
//! snapshots. None of these signals authenticates a model or proves authorship.
pub mod cidr;
mod config;
mod protocol;

use cidr::CidrSet;
pub use config::{Config, DetectorConfig, ForwardedHeader};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::IpAddr};

pub const SNAPSHOT_DATE: &str = "2026-12-19";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyMode {
    #[default]
    Enforce,
    Audit,
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleTier {
    Hard,
    Strong,
    Soft,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedRule {
    pub id: String,
    pub tier: RuleTier,
    pub weight: u32,
    pub evidence: String,
}
impl MatchedRule {
    /// Evidence must be a caller-reviewed safe description, never an input value.
    pub fn new(
        id: impl Into<String>,
        tier: RuleTier,
        weight: u32,
        evidence: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            tier,
            weight,
            evidence: evidence.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitncDecision {
    pub allowed: bool,
    pub mode: PolicyMode,
    pub total_score: u32,
    pub threshold: u32,
    pub matched_rules: Vec<MatchedRule>,
    pub snapshot_date: String,
}

#[derive(Debug, Clone)]
pub struct Guard {
    config: Config,
    blocked: CidrSet,
    trusted: CidrSet,
    allowed: CidrSet,
    startup_rules: Vec<MatchedRule>,
}
impl Default for Guard {
    fn default() -> Self {
        Self::new(Config::default())
    }
}

impl Guard {
    /// Construct an offline guard. Invalid direct configurations and cache failures
    /// are recorded safely; fail_closed controls their policy effect.
    pub fn new(config: Config) -> Self {
        let mut startup_rules = Vec::new();
        let valid = config.validate().is_ok();
        if !valid {
            startup_rules.push(inspection_error(
                config.fail_closed,
                "CONFIG_INVALID",
                "runtime configuration is invalid",
            ));
        }
        let mut prefixes = cidr::EMBEDDED_CIDRS
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect::<Vec<_>>();
        if valid {
            prefixes.extend(config.additional_cidrs.iter().copied());
            if config.detectors.cidr_blocklist {
                if let Some(path) = &config.cache_path {
                    match cidr::load_cache(path, config.max_cache_age_hours) {
                        Ok(extra) => prefixes.extend(extra),
                        Err(_) => startup_rules.push(inspection_error(
                            config.fail_closed,
                            "CIDR_CACHE_UNAVAILABLE",
                            "optional CIDR cache rejected or unavailable",
                        )),
                    }
                }
            }
        }
        let trusted = if valid {
            CidrSet::new(config.trusted_proxies.iter().copied())
        } else {
            CidrSet::default()
        };
        let allowed = if valid {
            CidrSet::new(config.allowed_ips.iter().copied())
        } else {
            CidrSet::default()
        };
        Self {
            config,
            blocked: CidrSet::new(prefixes),
            trusted,
            allowed,
            startup_rules,
        }
    }
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Aggregate caller-reviewed rules, retaining only the strongest duplicate ID.
    /// Many weak markers alone never deny, including in strict mode.
    pub fn decide(&self, mut rules: Vec<MatchedRule>) -> MitncDecision {
        rules.extend(self.startup_rules.iter().cloned());
        let mut unique = BTreeMap::<String, MatchedRule>::new();
        for rule in rules {
            match unique.get_mut(&rule.id) {
                Some(existing)
                    if (tier_rank(rule.tier), rule.weight)
                        > (tier_rank(existing.tier), existing.weight) =>
                {
                    *existing = rule
                }
                Some(_) => {}
                None => {
                    unique.insert(rule.id.clone(), rule);
                }
            }
        }
        let matched_rules = unique.into_values().collect::<Vec<_>>();
        let total_score = matched_rules
            .iter()
            .fold(0u32, |sum, r| sum.saturating_add(r.weight));
        let meaningful = matched_rules
            .iter()
            .any(|r| r.tier != RuleTier::Soft && r.weight > 0);
        let hard = matched_rules
            .iter()
            .any(|r| r.tier == RuleTier::Hard && r.weight > 0);
        let configured = self.config.threshold.clamp(1, 10_000);
        let threshold = if self.config.mode == PolicyMode::Strict {
            configured.min(60)
        } else {
            configured
        };
        MitncDecision {
            allowed: self.config.mode == PolicyMode::Audit
                || (!hard && (!meaningful || total_score < threshold)),
            mode: self.config.mode,
            total_score,
            threshold,
            matched_rules,
            snapshot_date: SNAPSHOT_DATE.into(),
        }
    }

    pub fn check_http(
        &self,
        peer_ip: IpAddr,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> MitncDecision {
        protocol::check_http(self, peer_ip, headers, body)
    }
    pub fn check_mcp_message(&self, bytes: &[u8]) -> Result<MitncDecision, String> {
        protocol::check_mcp(self, bytes)
    }
}
fn tier_rank(tier: RuleTier) -> u8 {
    match tier {
        RuleTier::Soft => 0,
        RuleTier::Strong => 1,
        RuleTier::Hard => 2,
    }
}
pub(crate) fn inspection_error(fail_closed: bool, id: &str, evidence: &str) -> MatchedRule {
    MatchedRule::new(
        id,
        if fail_closed {
            RuleTier::Hard
        } else {
            RuleTier::Soft
        },
        if fail_closed { 100 } else { 0 },
        evidence,
    )
}
