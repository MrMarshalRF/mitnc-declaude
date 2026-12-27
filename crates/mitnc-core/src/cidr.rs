use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::Read,
    net::IpAddr,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

/// Outbound request sources and crawler addresses. API inbound destination ranges
/// are intentionally absent. These public prefixes do not authenticate a caller.
pub const EMBEDDED_CIDRS: &[&str] = &[
    "160.79.104.0/21",
    "153.61.208.0/20",
    "216.73.216.0/22",
    "153.61.208.192/27",
    "34.162.230.222/32",
    "34.162.244.71/32",
    "34.162.191.81/32",
    "34.162.86.102/32",
    "34.162.111.78/32",
    "34.162.90.102/32",
    "34.162.27.34/32",
    "34.162.153.71/32",
    "34.152.124.140/32",
    "34.153.21.190/32",
    "34.186.252.4/32",
    "136.79.143.251/32",
    "136.83.20.215/32",
];

#[derive(Debug, Clone, Default)]
struct Node {
    terminal: bool,
    children: [Option<Box<Node>>; 2],
}

/// Bounded binary radix matcher supporting IPv4 and IPv6 independently.
#[derive(Debug, Clone, Default)]
pub struct CidrSet {
    v4: Node,
    v6: Node,
}

impl CidrSet {
    pub fn new(prefixes: impl IntoIterator<Item = IpNet>) -> Self {
        let mut set = Self::default();
        for net in prefixes {
            set.insert(net);
        }
        set
    }
    fn insert(&mut self, net: IpNet) {
        let (mut node, bits, width, prefix) = match net {
            IpNet::V4(n) => (
                &mut self.v4,
                u128::from(u32::from(n.network())),
                32,
                n.prefix_len(),
            ),
            IpNet::V6(n) => (&mut self.v6, u128::from(n.network()), 128, n.prefix_len()),
        };
        for i in 0..prefix {
            if node.terminal {
                return;
            }
            let index = ((bits >> (width - 1 - i)) & 1) as usize;
            node = node.children[index].get_or_insert_with(|| Box::new(Node::default()));
        }
        node.terminal = true;
        node.children = [None, None];
    }
    pub fn contains(&self, ip: IpAddr) -> bool {
        let (mut node, bits, width) = match ip {
            IpAddr::V4(v) => (&self.v4, u128::from(u32::from(v)), 32),
            IpAddr::V6(v) => (&self.v6, u128::from(v), 128),
        };
        for i in 0..width {
            if node.terminal {
                return true;
            }
            let index = ((bits >> (width - 1 - i)) & 1) as usize;
            match node.children[index].as_deref() {
                Some(next) => node = next,
                None => return false,
            }
        }
        node.terminal
    }
}

pub fn acceptable_prefix(net: &IpNet) -> bool {
    match net {
        IpNet::V4(n) => n.prefix_len() >= 16,
        IpNet::V6(n) => n.prefix_len() >= 32,
    }
}

/// Shared offline cache format used by mitnc-sync. Source strings are provenance,
/// not instructions and are never fetched by the core.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CidrCache {
    pub schema_version: u32,
    pub snapshot_date: String,
    pub updated_unix: u64,
    pub cidrs: Vec<String>,
    pub sources: Vec<String>,
}

impl CidrCache {
    pub fn validate(&self, now_unix: u64, max_age_hours: u64) -> Result<Vec<IpNet>, String> {
        if self.schema_version != 1
            || self.snapshot_date.len() > 64
            || self.snapshot_date.is_empty()
            || self.sources.len() > 32
            || self.sources.iter().any(|s| s.len() > 2048)
        {
            return Err("invalid CIDR cache metadata".into());
        }
        if self.updated_unix > now_unix
            || now_unix - self.updated_unix > max_age_hours.saturating_mul(3600)
        {
            return Err("CIDR cache timestamp is stale or in the future".into());
        }
        if self.cidrs.is_empty() || self.cidrs.len() > 4096 {
            return Err("invalid CIDR cache prefix count".into());
        }
        self.cidrs
            .iter()
            .map(|s| {
                if s.len() > 64 {
                    return Err("invalid CIDR cache prefix".into());
                }
                let net: IpNet = s
                    .parse()
                    .map_err(|_| "invalid CIDR cache prefix".to_string())?;
                if !acceptable_prefix(&net) {
                    return Err("CIDR cache prefix is too broad".into());
                }
                Ok(net)
            })
            .collect()
    }
}

pub(crate) fn load_cache(path: &Path, max_age_hours: u64) -> Result<Vec<IpNet>, String> {
    // A bounded read also covers a growing file; metadata alone cannot enforce this limit.
    let file = File::open(path).map_err(|_| "CIDR cache cannot be opened".to_string())?;
    if !file
        .metadata()
        .map_err(|_| "CIDR cache metadata unavailable".to_string())?
        .is_file()
    {
        return Err("CIDR cache is not a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(1_048_577)
        .read_to_end(&mut bytes)
        .map_err(|_| "CIDR cache cannot be read".to_string())?;
    if bytes.len() > 1_048_576 {
        return Err("CIDR cache exceeds size limit".into());
    }
    let cache: CidrCache =
        serde_json::from_slice(&bytes).map_err(|_| "invalid CIDR cache JSON".to_string())?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock unavailable".to_string())?
        .as_secs();
    cache.validate(now, max_age_hours)
}
