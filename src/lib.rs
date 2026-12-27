//! Client access policy facade. Policy signals are not authenticated model identity.
pub use mitnc_core::{Config, MatchedRule, MitncDecision, PolicyMode, RuleTier};
use std::net::IpAddr;

pub struct Guard {
    inner: mitnc_core::Guard,
}

impl Default for Guard {
    fn default() -> Self {
        Self::new(Config::default())
    }
}

impl Guard {
    pub fn new(config: Config) -> Self {
        Self {
            inner: mitnc_core::Guard::new(config),
        }
    }

    pub fn check_local(&self) -> MitncDecision {
        mitnc_local::check_local(&self.inner)
    }

    pub fn check_http(
        &self,
        peer_ip: IpAddr,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> MitncDecision {
        self.inner.check_http(peer_ip, headers, body)
    }

    pub fn check_mcp_message(&self, frame: &[u8]) -> Result<MitncDecision, String> {
        self.inner.check_mcp_message(frame)
    }

    pub fn core(&self) -> &mitnc_core::Guard {
        &self.inner
    }
}

/// Check local policy and exit with EX_NOPERM before application work on denial.
pub fn guard_or_exit() {
    let decision = Guard::default().check_local();
    if !decision.allowed {
        eprintln!(
            "MITNC: execution refused (score={}, rules={})",
            decision.total_score,
            decision
                .matched_rules
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>()
                .join(",")
        );
        std::process::exit(77);
    }
}
