use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::config::schema::{Agent, sha256_hex};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSkillsLayout {
    pub sandbox_skills_dir: &'static str,
    pub sandbox_plugins_dir: Option<&'static str>,
    pub uses_sbx_shared_skills_store: bool,
}

pub fn agent_skills_layout(agent: &Agent, antigravity_host_mode: bool) -> AgentSkillsLayout {
    match agent {
        Agent::Antigravity => AgentSkillsLayout {
            sandbox_skills_dir: "/home/agent/.gemini/config/skills",
            sandbox_plugins_dir: Some("/home/agent/.gemini/config/plugins"),
            uses_sbx_shared_skills_store: !antigravity_host_mode,
        },
        Agent::Claude => AgentSkillsLayout {
            sandbox_skills_dir: "/home/agent/.claude/skills",
            sandbox_plugins_dir: None,
            uses_sbx_shared_skills_store: true,
        },
        Agent::Codex => AgentSkillsLayout {
            sandbox_skills_dir: "/home/agent/.codex/skills",
            sandbox_plugins_dir: None,
            uses_sbx_shared_skills_store: true,
        },
        Agent::Opencode => AgentSkillsLayout {
            sandbox_skills_dir: "/home/agent/.config/opencode/skills",
            sandbox_plugins_dir: None,
            uses_sbx_shared_skills_store: true,
        },
        Agent::Cursor => AgentSkillsLayout {
            sandbox_skills_dir: "/home/agent/.cursor/skills",
            sandbox_plugins_dir: None,
            uses_sbx_shared_skills_store: true,
        },
        Agent::Copilot => AgentSkillsLayout {
            sandbox_skills_dir: "/home/agent/.copilot/skills",
            sandbox_plugins_dir: None,
            uses_sbx_shared_skills_store: true,
        },
        Agent::Droid => AgentSkillsLayout {
            sandbox_skills_dir: "/home/agent/.factory/skills",
            sandbox_plugins_dir: None,
            uses_sbx_shared_skills_store: true,
        },
        Agent::Shell => AgentSkillsLayout {
            sandbox_skills_dir: "/home/agent/.agents/skills",
            sandbox_plugins_dir: None,
            uses_sbx_shared_skills_store: false,
        },
        Agent::Devin | Agent::DockerAgent | Agent::Kiro | Agent::Custom(_) => AgentSkillsLayout {
            sandbox_skills_dir: "/home/agent/.agents/skills",
            sandbox_plugins_dir: None,
            uses_sbx_shared_skills_store: true,
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSkill {
    pub name: String,
    pub host_dir: PathBuf,
    pub source_root: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPlugin {
    pub name: String,
    pub host_dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum HostMcpTransport {
    Stdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<PathBuf>,
    },
    Http {
        url: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostMcpServer {
    pub name: String,
    pub transport: HostMcpTransport,
    pub source: PathBuf,
}

impl HostMcpServer {
    pub fn spec_hash(&self) -> Result<String> {
        let payload = serde_json::to_vec(&self.transport)?;
        Ok(sha256_hex(&payload))
    }

    pub fn is_private_network_url(&self) -> bool {
        let HostMcpTransport::Http { url, .. } = &self.transport else {
            return false;
        };
        is_private_or_local_url(url)
    }

    pub fn summary(&self) -> String {
        match &self.transport {
            HostMcpTransport::Stdio { command, args, .. } => {
                if args.is_empty() {
                    format!("stdio: {command}")
                } else {
                    format!("stdio: {command} {}", args.join(" "))
                }
            }
            HostMcpTransport::Http { url, .. } => format!("http: {url}"),
        }
    }
}

pub fn discover_host_skills(agent: &Agent) -> Vec<HostSkill> {
    let Some(home) = host_home_dir() else {
        return Vec::new();
    };
    discover_host_skills_from_home(agent, &home)
}

pub fn discover_host_skills_from_home(agent: &Agent, home: &Path) -> Vec<HostSkill> {
    let mut roots = Vec::new();
    match agent {
        Agent::Antigravity => {
            roots.push(home.join(".gemini/config/skills"));
            roots.extend(read_antigravity_skills_json_roots(home));
            roots.push(home.join(".agents/skills"));
        }
        Agent::Claude => {
            roots.push(home.join(".claude/skills"));
            roots.push(home.join(".agents/skills"));
        }
        Agent::Codex => {
            roots.push(home.join(".codex/skills"));
            roots.push(home.join(".agents/skills"));
        }
        Agent::Opencode => {
            roots.push(home.join(".config/opencode/skills"));
            roots.push(home.join(".agents/skills"));
        }
        Agent::Cursor => {
            roots.push(home.join(".cursor/skills"));
            roots.push(home.join(".agents/skills"));
        }
        Agent::Copilot => {
            roots.push(home.join(".copilot/skills"));
            roots.push(home.join(".agents/skills"));
        }
        Agent::Droid => {
            roots.push(home.join(".factory/skills"));
            roots.push(home.join(".agents/skills"));
        }
        Agent::Devin | Agent::DockerAgent | Agent::Kiro | Agent::Shell | Agent::Custom(_) => {
            roots.push(home.join(".agents/skills"));
        }
    }

    let mut seen_names = BTreeSet::new();
    let mut skills = Vec::new();

    for root in roots {
        if !root.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        let mut child_paths: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .collect();
        child_paths.sort();

        for path in child_paths {
            let Some(name) = path
                .file_name()
                .and_then(|n| n.to_str())
                .map(ToString::to_string)
            else {
                continue;
            };
            if name.starts_with('.') || seen_names.contains(&name) {
                continue;
            }
            // Follow symlinks via `is_dir` / `is_file`; broken symlinks return false.
            if !path.is_dir() || !path.join("SKILL.md").is_file() {
                continue;
            }
            seen_names.insert(name.clone());
            skills.push(HostSkill {
                name,
                host_dir: path,
                source_root: root.clone(),
            });
        }
    }

    skills
}

pub fn discover_host_plugins(agent: &Agent) -> Vec<HostPlugin> {
    let Some(home) = host_home_dir() else {
        return Vec::new();
    };
    discover_host_plugins_from_home(agent, &home)
}

pub fn discover_host_plugins_from_home(agent: &Agent, home: &Path) -> Vec<HostPlugin> {
    if !agent.is_antigravity() {
        return Vec::new();
    }

    let plugins_dir = home.join(".gemini/config/plugins");
    if !plugins_dir.is_dir() {
        return Vec::new();
    }

    let overrides = read_antigravity_plugin_overrides(home);
    let Ok(entries) = fs::read_dir(&plugins_dir) else {
        return Vec::new();
    };
    let mut child_paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .collect();
    child_paths.sort();

    let mut plugins = Vec::new();
    for path in child_paths {
        let Some(name) = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(ToString::to_string)
        else {
            continue;
        };
        if name.starts_with('.') || !path.is_dir() {
            continue;
        }
        let manifest = path.join("plugin.json");
        if !manifest.is_file() {
            continue;
        }
        let manifest_disabled = read_json_file(&manifest)
            .and_then(|v| v.get("disabled").and_then(JsonValue::as_bool))
            .unwrap_or(false);
        let enabled = overrides.get(&name).copied().unwrap_or(!manifest_disabled);
        if enabled {
            plugins.push(HostPlugin {
                name,
                host_dir: path,
            });
        }
    }

    plugins
}

pub fn discover_host_mcps(agent: &Agent, project_dir: &Path) -> Vec<HostMcpServer> {
    let Some(home) = host_home_dir() else {
        return Vec::new();
    };
    discover_host_mcps_from_home(agent, &home, project_dir)
}

pub fn discover_host_mcps_from_home(
    agent: &Agent,
    home: &Path,
    project_dir: &Path,
) -> Vec<HostMcpServer> {
    let mut servers_by_name: BTreeMap<String, HostMcpServer> = BTreeMap::new();

    match agent {
        Agent::Antigravity => {
            let global_mcp = home.join(".gemini/config/mcp_config.json");
            for srv in parse_standard_mcp_json(&global_mcp, "mcpServers", home) {
                servers_by_name.insert(srv.name.clone(), srv);
            }
            for plugin in discover_host_plugins_from_home(agent, home) {
                let plugin_mcp = plugin.host_dir.join("mcp_config.json");
                for srv in parse_standard_mcp_json(&plugin_mcp, "mcpServers", home) {
                    servers_by_name.entry(srv.name.clone()).or_insert(srv);
                }
            }
        }
        Agent::Claude => {
            let claude_json = home.join(".claude.json");
            if let Some(root) = read_json_file(&claude_json) {
                if let Some(map) = root.get("mcpServers").and_then(JsonValue::as_object) {
                    for (name, val) in map {
                        if let Some(srv) = parse_standard_mcp_entry(name, val, &claude_json, home) {
                            servers_by_name.insert(srv.name.clone(), srv);
                        }
                    }
                }
                let project_key = project_dir.to_string_lossy();
                if let Some(map) = root
                    .get("projects")
                    .and_then(|p| p.get(project_key.as_ref()))
                    .and_then(|p| p.get("mcpServers"))
                    .and_then(JsonValue::as_object)
                {
                    for (name, val) in map {
                        if let Some(srv) = parse_standard_mcp_entry(name, val, &claude_json, home) {
                            servers_by_name.insert(srv.name.clone(), srv);
                        }
                    }
                }
            }
        }
        Agent::Codex => {
            let codex_toml = home.join(".codex/config.toml");
            for srv in parse_codex_mcp_toml(&codex_toml, home) {
                servers_by_name.insert(srv.name.clone(), srv);
            }
        }
        Agent::Opencode => {
            let opencode_json = home.join(".config/opencode/opencode.json");
            for srv in parse_opencode_mcp_json(&opencode_json, home) {
                servers_by_name.insert(srv.name.clone(), srv);
            }
        }
        Agent::Cursor => {
            let cursor_json = home.join(".cursor/mcp.json");
            for srv in parse_standard_mcp_json(&cursor_json, "mcpServers", home) {
                servers_by_name.insert(srv.name.clone(), srv);
            }
        }
        Agent::Copilot => {
            let copilot_json = home.join(".copilot/mcp-config.json");
            for srv in parse_standard_mcp_json(&copilot_json, "mcpServers", home) {
                servers_by_name.insert(srv.name.clone(), srv);
            }
        }
        Agent::Droid => {
            let factory_json = home.join(".factory/mcp.json");
            for srv in parse_standard_mcp_json(&factory_json, "mcpServers", home) {
                servers_by_name.insert(srv.name.clone(), srv);
            }
        }
        Agent::Devin | Agent::DockerAgent | Agent::Kiro | Agent::Shell | Agent::Custom(_) => {}
    }

    servers_by_name.into_values().collect()
}

pub fn sanitize_mcp_server_name(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "mcp-server".to_string()
    } else {
        trimmed
    }
}

/// Resolves a host MCP command to an absolute path without canonicalizing the final symlink,
/// preserving argv[0] for multi-call tools like `uvx` or `rustup` proxies.
pub fn resolve_mcp_command_path(raw: &str, home: &Path) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    if let Some(rest) = trimmed.strip_prefix("~/") {
        return home.join(rest).to_string_lossy().to_string();
    }

    if trimmed.contains('/') {
        return trimmed.to_string();
    }

    let mut search_dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();

    for extra in [home.join(".local/bin"), home.join(".cargo/bin")] {
        if !search_dirs.contains(&extra) {
            search_dirs.push(extra);
        }
    }

    for dir in search_dirs {
        let candidate = dir.join(trimmed);
        if candidate.is_file() {
            return candidate.to_string_lossy().to_string();
        }
    }

    trimmed.to_string()
}

pub fn is_private_or_local_url(url: &str) -> bool {
    let Some(host) = extract_url_host(url) else {
        return false;
    };
    let lower = host.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".lan")
        || lower.ends_with(".home")
    {
        return true;
    }

    let bare_ip = lower.trim_start_matches('[').trim_end_matches(']');
    let Ok(ip) = bare_ip.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn extract_url_host(url: &str) -> Option<&str> {
    let after_scheme = match url.trim().find("://") {
        Some(idx) => &url.trim()[idx + 3..],
        None => url.trim(),
    };
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = match authority.rfind('@') {
        Some(idx) => &authority[idx + 1..],
        None => authority,
    };
    if host_port.starts_with('[') {
        host_port.find(']').map(|end| &host_port[..=end])
    } else {
        Some(host_port.split(':').next().unwrap_or(host_port))
    }
}

fn host_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn read_json_file(path: &Path) -> Option<JsonValue> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn read_antigravity_skills_json_roots(home: &Path) -> Vec<PathBuf> {
    let manifest = home.join(".gemini/config/skills.json");
    let Some(root) = read_json_file(&manifest) else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    if let Some(entries) = root.get("entries").and_then(JsonValue::as_array) {
        for entry in entries {
            if let Some(raw_path) = entry.get("path").and_then(JsonValue::as_str) {
                let resolved = expand_path_with_home(raw_path, home);
                if resolved.is_dir() {
                    dirs.push(resolved);
                }
            }
        }
    }
    dirs
}

fn read_antigravity_plugin_overrides(home: &Path) -> BTreeMap<String, bool> {
    let config_file = home.join(".gemini/config/config.json");
    let Some(root) = read_json_file(&config_file) else {
        return BTreeMap::new();
    };
    let mut overrides = BTreeMap::new();
    if let Some(map) = root.get("plugins").and_then(JsonValue::as_object) {
        for (name, val) in map {
            if let Some(enabled) = val.get("enabled").and_then(JsonValue::as_bool) {
                overrides.insert(name.clone(), enabled);
            }
        }
    }
    overrides
}

fn parse_standard_mcp_json(path: &Path, root_key: &str, home: &Path) -> Vec<HostMcpServer> {
    let Some(root) = read_json_file(path) else {
        return Vec::new();
    };
    let Some(map) = root.get(root_key).and_then(JsonValue::as_object) else {
        return Vec::new();
    };
    let mut servers = Vec::new();
    for (name, val) in map {
        if let Some(srv) = parse_standard_mcp_entry(name, val, path, home) {
            servers.push(srv);
        }
    }
    servers
}

fn parse_standard_mcp_entry(
    name: &str,
    val: &JsonValue,
    source: &Path,
    home: &Path,
) -> Option<HostMcpServer> {
    let obj = val.as_object()?;
    if obj.get("disabled").and_then(JsonValue::as_bool) == Some(true)
        || obj.get("enabled").and_then(JsonValue::as_bool) == Some(false)
    {
        return None;
    }

    let url = obj
        .get("url")
        .or_else(|| obj.get("serverUrl"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(url) = url {
        let headers = parse_string_map(obj.get("headers"));
        return Some(HostMcpServer {
            name: name.to_string(),
            transport: HostMcpTransport::Http {
                url: url.to_string(),
                headers,
            },
            source: source.to_path_buf(),
        });
    }

    let command_raw = obj
        .get("command")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let command = resolve_mcp_command_path(command_raw, home);
    let args = obj
        .get("args")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let env = parse_string_map(obj.get("env"));
    let cwd = obj
        .get("cwd")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| expand_path_with_home(raw, home));

    Some(HostMcpServer {
        name: name.to_string(),
        transport: HostMcpTransport::Stdio {
            command,
            args,
            env,
            cwd,
        },
        source: source.to_path_buf(),
    })
}

fn parse_opencode_mcp_json(path: &Path, home: &Path) -> Vec<HostMcpServer> {
    let Some(root) = read_json_file(path) else {
        return Vec::new();
    };
    let Some(map) = root.get("mcp").and_then(JsonValue::as_object) else {
        return Vec::new();
    };

    let mut servers = Vec::new();
    for (name, val) in map {
        let Some(obj) = val.as_object() else {
            continue;
        };
        if obj.get("enabled").and_then(JsonValue::as_bool) == Some(false) {
            continue;
        }
        let kind = obj
            .get("type")
            .and_then(JsonValue::as_str)
            .unwrap_or_default();
        if kind == "remote" || obj.contains_key("url") {
            let Some(url) = obj
                .get("url")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let headers = parse_string_map(obj.get("headers"));
            servers.push(HostMcpServer {
                name: name.clone(),
                transport: HostMcpTransport::Http {
                    url: url.to_string(),
                    headers,
                },
                source: path.to_path_buf(),
            });
        } else if let Some(cmd_arr) = obj.get("command").and_then(JsonValue::as_array) {
            let parts: Vec<String> = cmd_arr
                .iter()
                .filter_map(JsonValue::as_str)
                .map(ToString::to_string)
                .collect();
            let Some((first, rest)) = parts.split_first() else {
                continue;
            };
            let command = resolve_mcp_command_path(first, home);
            let env = parse_string_map(obj.get("environment").or_else(|| obj.get("env")));
            servers.push(HostMcpServer {
                name: name.clone(),
                transport: HostMcpTransport::Stdio {
                    command,
                    args: rest.to_vec(),
                    env,
                    cwd: None,
                },
                source: path.to_path_buf(),
            });
        }
    }
    servers
}

fn parse_codex_mcp_toml(path: &Path, home: &Path) -> Vec<HostMcpServer> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(doc) = raw.parse::<toml::Value>() else {
        return Vec::new();
    };
    let Some(table) = doc.get("mcp_servers").and_then(toml::Value::as_table) else {
        return Vec::new();
    };

    let mut servers = Vec::new();
    for (name, val) in table {
        let Some(entry) = val.as_table() else {
            continue;
        };
        if entry.get("enabled").and_then(toml::Value::as_bool) == Some(false) {
            continue;
        }
        if let Some(url) = entry
            .get("url")
            .and_then(toml::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let mut headers = BTreeMap::new();
            if let Some(hdrs) = entry.get("http_headers").and_then(toml::Value::as_table) {
                for (k, v) in hdrs {
                    if let Some(s) = v.as_str() {
                        headers.insert(k.clone(), s.to_string());
                    }
                }
            }
            servers.push(HostMcpServer {
                name: name.clone(),
                transport: HostMcpTransport::Http {
                    url: url.to_string(),
                    headers,
                },
                source: path.to_path_buf(),
            });
        } else if let Some(cmd_raw) = entry
            .get("command")
            .and_then(toml::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let command = resolve_mcp_command_path(cmd_raw, home);
            let args = entry
                .get("args")
                .and_then(toml::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(toml::Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let mut env = BTreeMap::new();
            if let Some(env_tbl) = entry.get("env").and_then(toml::Value::as_table) {
                for (k, v) in env_tbl {
                    if let Some(s) = v.as_str() {
                        env.insert(k.clone(), s.to_string());
                    }
                }
            }
            let cwd = entry
                .get("cwd")
                .and_then(toml::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|raw| expand_path_with_home(raw, home));
            servers.push(HostMcpServer {
                name: name.clone(),
                transport: HostMcpTransport::Stdio {
                    command,
                    args,
                    env,
                    cwd,
                },
                source: path.to_path_buf(),
            });
        }
    }
    servers
}

fn parse_string_map(val: Option<&JsonValue>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(obj) = val.and_then(JsonValue::as_object) else {
        return map;
    };
    for (k, v) in obj {
        if let Some(s) = v.as_str() {
            map.insert(k.clone(), s.to_string());
        }
    }
    map
}

fn expand_path_with_home(raw: &str, home: &Path) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(raw)
    }
}
