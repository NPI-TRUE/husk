use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};

use crate::config::schema::{EffectiveConfig, NetworkMode, NetworkRules};

pub const ANTIGRAVITY_PRESET_NAME: &str = "antigravity";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedNetwork {
    pub offline: bool,
    pub allow_all: bool,
    pub allow_hosts: Vec<String>,
    pub deny_hosts: Vec<String>,
}

impl ResolvedNetwork {
    /// Sandbox-scoped rules that `sbx policy` must hold for this network configuration.
    pub fn policy_rules(&self) -> NetworkRules {
        let everything = || BTreeSet::from(["**".to_string()]);
        if self.offline {
            return NetworkRules {
                allow: BTreeSet::new(),
                deny: everything(),
            };
        }
        NetworkRules {
            allow: if self.allow_all {
                everything()
            } else {
                self.allow_hosts.iter().cloned().collect()
            },
            deny: self.deny_hosts.iter().cloned().collect(),
        }
    }
}

pub fn default_presets() -> BTreeMap<String, Vec<String>> {
    let mut map = BTreeMap::new();
    map.insert(
        ANTIGRAVITY_PRESET_NAME.to_string(),
        vec![
            "accounts.google.com".to_string(),
            "oauth2.googleapis.com".to_string(),
            "www.googleapis.com".to_string(),
            "people.googleapis.com".to_string(),
            "aicode.googleapis.com".to_string(),
            "aicode-webchannel.googleapis.com".to_string(),
            "businessaicode.googleapis.com".to_string(),
            "cloudaicompanion.googleapis.com".to_string(),
            "cloudcode-pa.googleapis.com".to_string(),
            "daily-cloudcode-pa.googleapis.com".to_string(),
            "generativelanguage.googleapis.com".to_string(),
            "antigravity.google".to_string(),
            "antigravity-unleash.goog".to_string(),
            "*.run.app".to_string(),
        ],
    );
    map.insert(
        "github".to_string(),
        vec![
            "github.com".to_string(),
            "api.github.com".to_string(),
            "objects.githubusercontent.com".to_string(),
            "raw.githubusercontent.com".to_string(),
            "codeload.github.com".to_string(),
        ],
    );
    map.insert(
        "rust".to_string(),
        vec![
            "crates.io".to_string(),
            "static.crates.io".to_string(),
            "index.crates.io".to_string(),
            "static.rust-lang.org".to_string(),
            "sh.rustup.rs".to_string(),
        ],
    );
    map.insert(
        "npm".to_string(),
        vec![
            "registry.npmjs.org".to_string(),
            "registry.yarnpkg.com".to_string(),
        ],
    );
    map.insert(
        "pypi".to_string(),
        vec!["pypi.org".to_string(), "files.pythonhosted.org".to_string()],
    );
    map.insert(
        "go".to_string(),
        vec![
            "proxy.golang.org".to_string(),
            "sum.golang.org".to_string(),
            "storage.googleapis.com".to_string(),
        ],
    );
    map.insert(
        "ai".to_string(),
        vec![
            "api.anthropic.com".to_string(),
            "api.openai.com".to_string(),
            "generativelanguage.googleapis.com".to_string(),
        ],
    );
    map
}

/// Normalizes a raw host, pattern, or full URL into an sbx-compatible host pattern.
pub fn normalize_host_pattern(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("network host pattern cannot be empty");
    }
    if trimmed == "*" || trimmed == "**" {
        return Ok("**".to_string());
    }

    let without_scheme = match trimmed.find("://") {
        Some(idx) => &trimmed[idx + 3..],
        None => trimmed,
    };

    // Preserve CIDR notation such as `10.0.0.0/8` or `2001:db8::1/128`.
    let host_part = if is_cidr_like(without_scheme) {
        without_scheme
    } else {
        // Isolate the authority first: `@` is also valid in paths (e.g. npm scopes).
        let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
        match authority.rfind('@') {
            Some(idx) => &authority[idx + 1..],
            None => authority,
        }
        .trim()
    };

    if host_part.is_empty() {
        bail!("could not extract host from '{raw}'");
    }
    if host_part.chars().any(char::is_whitespace) {
        bail!("host pattern '{raw}' contains whitespace");
    }

    Ok(host_part.to_ascii_lowercase())
}

fn is_cidr_like(s: &str) -> bool {
    let Some((addr, prefix)) = s.split_once('/') else {
        return false;
    };
    if prefix.is_empty() || !prefix.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    addr.parse::<std::net::IpAddr>().is_ok()
}

/// Whether denying `denied` could also block traffic that `allowed` permits. Deny rules win in
/// sbx, so this errs towards `true` when the overlap cannot be ruled out.
pub fn deny_affects(denied: &str, allowed: &str) -> bool {
    let denied = strip_port(denied);
    let allowed = strip_port(allowed);
    // Allowed hostnames are also checked against address rules once resolved.
    if is_address(denied) {
        return true;
    }
    if is_address(allowed) {
        return false;
    }
    let suffix = |pattern: &str| pattern.rsplit_once('*').map(|(_, tail)| tail.to_string());
    match (suffix(denied), suffix(allowed)) {
        (None, None) => denied == allowed,
        (Some(tail), None) => allowed.ends_with(&tail),
        (None, Some(tail)) => denied.ends_with(&tail),
        (Some(a), Some(b)) => a.ends_with(&b) || b.ends_with(&a),
    }
}

fn strip_port(pattern: &str) -> &str {
    match pattern.rsplit_once(':') {
        Some((host, port))
            if !port.is_empty()
                && port.chars().all(|c| c.is_ascii_digit())
                && (!host.contains(':') || host.ends_with(']')) =>
        {
            host
        }
        _ => pattern,
    }
}

fn is_address(pattern: &str) -> bool {
    is_cidr_like(pattern)
        || pattern
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok()
}

pub fn resolve_network(effective: &EffectiveConfig) -> Result<ResolvedNetwork> {
    let deny_hosts = effective.network.deny.clone();
    if deny_hosts.iter().any(|h| h == "**") {
        return Ok(ResolvedNetwork {
            offline: true,
            allow_all: false,
            allow_hosts: Vec::new(),
            deny_hosts,
        });
    }

    match effective.network.mode {
        NetworkMode::Offline => Ok(ResolvedNetwork {
            offline: true,
            allow_all: false,
            allow_hosts: Vec::new(),
            deny_hosts,
        }),
        NetworkMode::AllowAll => Ok(ResolvedNetwork {
            offline: false,
            allow_all: true,
            allow_hosts: Vec::new(),
            deny_hosts,
        }),
        NetworkMode::Presets | NetworkMode::Custom => {
            let mut allow_set = BTreeSet::new();

            if effective.network.mode == NetworkMode::Presets {
                for preset in &effective.network.presets {
                    if let Some(hosts) = effective.network.preset_defs.get(preset) {
                        for h in hosts {
                            allow_set.insert(normalize_host_pattern(h)?);
                        }
                    }
                }
            }

            if effective.agent.is_antigravity()
                && let Some(hosts) = effective.network.preset_defs.get(ANTIGRAVITY_PRESET_NAME)
            {
                for h in hosts {
                    allow_set.insert(normalize_host_pattern(h)?);
                }
            }

            for host in &effective.network.allow {
                let normalized = normalize_host_pattern(host)?;
                if normalized == "**" {
                    return Ok(ResolvedNetwork {
                        offline: false,
                        allow_all: true,
                        allow_hosts: Vec::new(),
                        deny_hosts,
                    });
                }
                allow_set.insert(normalized);
            }

            // sbx refuses opposite decisions for the same resource, and deny must win.
            for host in &deny_hosts {
                allow_set.remove(host);
            }

            let allow_hosts: Vec<String> = allow_set.into_iter().collect();
            let offline = allow_hosts.is_empty();

            Ok(ResolvedNetwork {
                offline,
                allow_all: false,
                allow_hosts,
                deny_hosts,
            })
        }
    }
}
