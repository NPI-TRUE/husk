use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use directories::ProjectDirs;

use crate::config::schema::{
    Agent, GlobalConfig, ManagedMcpRegistry, ProjectConfig, SandboxState, sha256_hex,
};

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub config_dir: PathBuf,
    pub cache_dir: PathBuf,
}

impl AppPaths {
    pub fn discover() -> Result<Self> {
        let env_config = std::env::var_os("HUSK_CONFIG_DIR").map(PathBuf::from);
        let env_cache = std::env::var_os("HUSK_CACHE_DIR").map(PathBuf::from);

        if let (Some(config_dir), Some(cache_dir)) = (env_config.clone(), env_cache.clone()) {
            return Ok(Self {
                config_dir,
                cache_dir,
            });
        }

        let proj_dirs = ProjectDirs::from("", "", "husk")
            .ok_or_else(|| anyhow!("unable to determine standard config/cache directories"))?;

        Ok(Self {
            config_dir: env_config.unwrap_or_else(|| proj_dirs.config_dir().to_path_buf()),
            cache_dir: env_cache.unwrap_or_else(|| proj_dirs.cache_dir().to_path_buf()),
        })
    }

    pub fn from_roots(config_dir: PathBuf, cache_dir: PathBuf) -> Self {
        Self {
            config_dir,
            cache_dir,
        }
    }

    pub fn global_config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    pub fn projects_dir(&self) -> PathBuf {
        self.config_dir.join("projects")
    }

    pub fn project_config_file(&self, canonical_dir: &Path) -> PathBuf {
        let hash = sha256_hex(canonical_dir.to_string_lossy().as_bytes());
        self.projects_dir().join(format!("{}.toml", &hash[..16]))
    }

    pub fn kits_cache_dir(&self) -> PathBuf {
        self.cache_dir.join("kits")
    }

    pub fn antigravity_staging_dir(&self) -> PathBuf {
        self.cache_dir
            .join("agents")
            .join("antigravity")
            .join("bin")
    }

    pub fn host_sync_agent_dir(&self, agent: &Agent) -> PathBuf {
        self.cache_dir.join("sync").join(agent.as_str())
    }

    pub fn state_dir(&self) -> PathBuf {
        self.cache_dir.join("state")
    }

    pub fn sandbox_state_file(&self, sandbox_name: &str) -> PathBuf {
        self.state_dir().join(format!("{sandbox_name}.json"))
    }

    pub fn mcp_registry_file(&self) -> PathBuf {
        self.state_dir().join("mcp-registry.json")
    }

    pub fn last_sandbox_file(&self) -> PathBuf {
        self.cache_dir.join("last-sandbox")
    }
}

pub fn canonicalize_project_dir(dir: Option<&Path>) -> Result<PathBuf> {
    let raw = match dir {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir().context("failed to read current working directory")?,
    };
    fs::canonicalize(&raw).with_context(|| format!("directory does not exist: {}", raw.display()))
}

pub fn global_exists(paths: &AppPaths) -> bool {
    paths.global_config_file().is_file()
}

pub fn load_global(paths: &AppPaths) -> Result<GlobalConfig> {
    let file = paths.global_config_file();
    if !file.is_file() {
        return Ok(GlobalConfig::default());
    }
    let content = fs::read_to_string(&file)
        .with_context(|| format!("failed to read global config at {}", file.display()))?;
    toml::from_str(&content)
        .with_context(|| format!("failed to parse global config at {}", file.display()))
}

pub fn save_global(paths: &AppPaths, config: &GlobalConfig) -> Result<PathBuf> {
    let file = paths.global_config_file();
    if let Some(parent) = file.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create config directory {}", parent.display()))?;
    }
    let serialized = toml::to_string_pretty(config).context("failed to serialize global config")?;
    fs::write(&file, serialized)
        .with_context(|| format!("failed to write global config to {}", file.display()))?;
    Ok(file)
}

pub fn load_project(paths: &AppPaths, canonical_dir: &Path) -> Result<Option<ProjectConfig>> {
    let file = paths.project_config_file(canonical_dir);
    if !file.is_file() {
        return Ok(None);
    }
    let content = fs::read_to_string(&file)
        .with_context(|| format!("failed to read project config at {}", file.display()))?;
    let parsed: ProjectConfig = toml::from_str(&content)
        .with_context(|| format!("failed to parse project config at {}", file.display()))?;
    Ok(Some(parsed))
}

pub fn save_project(paths: &AppPaths, config: &ProjectConfig) -> Result<PathBuf> {
    let file = paths.project_config_file(&config.path);
    if let Some(parent) = file.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create projects directory {}", parent.display()))?;
    }
    let serialized =
        toml::to_string_pretty(config).context("failed to serialize project config")?;
    fs::write(&file, serialized)
        .with_context(|| format!("failed to write project config to {}", file.display()))?;
    Ok(file)
}

pub fn delete_project(paths: &AppPaths, canonical_dir: &Path) -> Result<bool> {
    let file = paths.project_config_file(canonical_dir);
    if !file.is_file() {
        return Ok(false);
    }
    fs::remove_file(&file)
        .with_context(|| format!("failed to remove project config at {}", file.display()))?;
    Ok(true)
}

pub fn list_projects(paths: &AppPaths) -> Result<Vec<(PathBuf, ProjectConfig)>> {
    let dir = paths.projects_dir();
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(&dir)
        .with_context(|| format!("failed to read projects directory {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let content = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let parsed: ProjectConfig = toml::from_str(&content)
            .with_context(|| format!("failed to parse {}", path.display()))?;
        entries.push((path, parsed));
    }
    entries.sort_by(|a, b| a.1.path.cmp(&b.1.path));
    Ok(entries)
}

pub fn prune_missing_projects(paths: &AppPaths, dry_run: bool) -> Result<Vec<PathBuf>> {
    let mut pruned = Vec::new();
    for (config_file, project) in list_projects(paths)? {
        if !project.path.exists() {
            if !dry_run {
                fs::remove_file(&config_file)
                    .with_context(|| format!("failed to remove {}", config_file.display()))?;
            }
            pruned.push(project.path);
        }
    }
    Ok(pruned)
}

pub fn load_sandbox_state(paths: &AppPaths, sandbox_name: &str) -> Result<Option<SandboxState>> {
    let file = paths.sandbox_state_file(sandbox_name);
    if !file.is_file() {
        return Ok(None);
    }
    let content = fs::read_to_string(&file)
        .with_context(|| format!("failed to read sandbox state at {}", file.display()))?;
    let state: SandboxState = serde_json::from_str(&content)
        .with_context(|| format!("failed to parse sandbox state at {}", file.display()))?;
    Ok(Some(state))
}

pub fn save_sandbox_state(paths: &AppPaths, state: &SandboxState) -> Result<()> {
    let file = paths.sandbox_state_file(&state.sandbox_name);
    if let Some(parent) = file.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create state directory {}", parent.display()))?;
    }
    let serialized = serde_json::to_string_pretty(state)?;
    fs::write(&file, serialized)
        .with_context(|| format!("failed to write sandbox state at {}", file.display()))?;
    Ok(())
}

pub fn delete_sandbox_state(paths: &AppPaths, sandbox_name: &str) -> Result<()> {
    let file = paths.sandbox_state_file(sandbox_name);
    if file.is_file() {
        fs::remove_file(&file)
            .with_context(|| format!("failed to remove sandbox state at {}", file.display()))?;
    }
    Ok(())
}

pub fn list_project_sandbox_states(
    paths: &AppPaths,
    canonical_dir: &Path,
) -> Result<Vec<SandboxState>> {
    let dir = paths.state_dir();
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut matched = Vec::new();
    for entry in fs::read_dir(&dir)
        .with_context(|| format!("failed to read state directory {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json")
            || path.file_name().and_then(|n| n.to_str()) == Some("mcp-registry.json")
        {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(state) = serde_json::from_str::<SandboxState>(&content) else {
            continue;
        };
        if state.project_path == canonical_dir {
            matched.push(state);
        }
    }
    matched.sort_by(|a, b| a.sandbox_name.cmp(&b.sandbox_name));
    Ok(matched)
}

pub fn load_mcp_registry(paths: &AppPaths) -> Result<ManagedMcpRegistry> {
    let file = paths.mcp_registry_file();
    if !file.is_file() {
        return Ok(ManagedMcpRegistry::default());
    }
    let content = fs::read_to_string(&file)
        .with_context(|| format!("failed to read MCP registry at {}", file.display()))?;
    serde_json::from_str(&content)
        .with_context(|| format!("failed to parse MCP registry at {}", file.display()))
}

pub fn save_mcp_registry(paths: &AppPaths, registry: &ManagedMcpRegistry) -> Result<()> {
    let file = paths.mcp_registry_file();
    if let Some(parent) = file.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create state directory {}", parent.display()))?;
    }
    let serialized = serde_json::to_string_pretty(registry)?;
    fs::write(&file, serialized)
        .with_context(|| format!("failed to write MCP registry at {}", file.display()))?;
    Ok(())
}

pub fn load_last_sandbox(paths: &AppPaths) -> Result<Option<String>> {
    let file = paths.last_sandbox_file();
    if !file.is_file() {
        return Ok(None);
    }
    let content = fs::read_to_string(&file)
        .with_context(|| format!("failed to read last sandbox at {}", file.display()))?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_string()))
    }
}

pub fn save_last_sandbox(paths: &AppPaths, sandbox_name: &str) -> Result<()> {
    let file = paths.last_sandbox_file();
    if let Some(parent) = file.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create state directory {}", parent.display()))?;
    }
    fs::write(&file, format!("{sandbox_name}\n"))
        .with_context(|| format!("failed to write last sandbox at {}", file.display()))?;
    Ok(())
}

pub fn clear_last_sandbox_if_matches(paths: &AppPaths, sandbox_name: &str) -> Result<()> {
    if load_last_sandbox(paths)?.as_deref() == Some(sandbox_name) {
        let file = paths.last_sandbox_file();
        if file.is_file() {
            fs::remove_file(&file)
                .with_context(|| format!("failed to remove last sandbox at {}", file.display()))?;
        }
    }
    Ok(())
}
