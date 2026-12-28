use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use crate::config::network::ResolvedNetwork;
use crate::config::schema::{EffectiveConfig, FileMapping};
use crate::config::store::AppPaths;
use crate::inspect::binary::{InspectedBinary, expand_tilde, inspect_binary, resolve_command_path};
use crate::inspect::git::GitIdentity;
use crate::inspect::host_sync::{
    AgentSkillsLayout, HostPlugin, HostSkill, agent_skills_layout, discover_host_plugins,
    discover_host_skills,
};
use crate::kit::spec::{
    CapabilityConfig, CredentialConfig, CredentialFieldValue, KIT_V3_DOCKERFILE, KitCapability,
    KitSpecV3, LifecycleCommand, LifecycleConfig, NetworkPhaseRules, NetworkPolicyConfig,
    OAuthCredentialConfig, OAuthCredentialFile, OAuthSentinels, OAuthTokenEndpoint, StartupCommand,
};

pub const ANTIGRAVITY_MOUNT_TARGET: &str = "/opt/husk-agent/bin";
pub const ANTIGRAVITY_CONTAINER_BIN: &str = "/opt/husk-agent/bin/agy";
const MAX_COPY_DEPTH: usize = 16;

#[derive(Debug, Clone)]
pub struct StagedAntigravity {
    pub host_dir: PathBuf,
    pub host_binary: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedReadOnlyMount {
    pub host_dir: PathBuf,
    pub container_target: String,
}

#[derive(Debug, Clone)]
pub struct StagedHostSkills {
    pub mounts: Vec<StagedReadOnlyMount>,
    pub skill_names: Vec<String>,
    pub plugin_names: Vec<String>,
    pub disable_sbx_skills_store: bool,
}

#[derive(Debug, Clone)]
pub struct BuiltKit {
    pub dir: PathBuf,
    pub kit_yaml: String,
    pub has_dockerfile: bool,
    pub binaries: Vec<InspectedBinary>,
    pub hash: String,
}

enum StagedContent {
    File(PathBuf),
    Bytes(Vec<u8>),
}

struct StagedFile {
    content: StagedContent,
    rootfs_rel_dst: String,
    executable: bool,
}

const DEFAULT_ANTIGRAVITY_ONBOARDING_JSON: &[u8] = br#"{
  "consumerOnboardingComplete": true,
  "enterpriseOnboardingComplete": false,
  "onboardingComplete": true
}
"#;

/// Stages the host `agy` binary into a dedicated read-only mount directory using a hardlink
/// when on the same filesystem (falling back to copy across filesystems) to avoid duplicating
/// the ~375 MB binary across per-project kit caches.
pub fn stage_antigravity_binary(
    paths: &AppPaths,
    effective: &EffectiveConfig,
    dry_run: bool,
) -> Result<StagedAntigravity> {
    let host_binary = match &effective.antigravity.binary_path {
        Some(explicit) => {
            let expanded = expand_tilde(&explicit.to_string_lossy());
            if !expanded.is_file() {
                bail!(
                    "configured Antigravity binary not found at {}",
                    expanded.display()
                );
            }
            fs::canonicalize(&expanded)
                .with_context(|| format!("failed to canonicalize {}", expanded.display()))?
        }
        None => {
            let (_, resolved) = resolve_command_path("agy").context(
                "could not find `agy` in PATH or ~/.local/bin (install Antigravity CLI or set antigravity.binary_path / antigravity.kit)",
            )?;
            resolved
        }
    };

    let host_dir = paths.antigravity_staging_dir();
    if dry_run {
        return Ok(StagedAntigravity {
            host_dir,
            host_binary,
        });
    }

    fs::create_dir_all(&host_dir)
        .with_context(|| format!("failed to create staging directory {}", host_dir.display()))?;

    let target = host_dir.join("agy");
    let needs_refresh = match (fs::metadata(&host_binary), fs::metadata(&target)) {
        (Ok(src_meta), Ok(dst_meta)) => {
            src_meta.len() != dst_meta.len() || src_meta.modified().ok() != dst_meta.modified().ok()
        }
        _ => true,
    };

    if needs_refresh {
        if target.exists() {
            let _ = fs::remove_file(&target);
        }
        if fs::hard_link(&host_binary, &target).is_err() {
            fs::copy(&host_binary, &target).with_context(|| {
                format!(
                    "failed to stage Antigravity binary from {} to {}",
                    host_binary.display(),
                    target.display()
                )
            })?;
            let mut perms = fs::metadata(&target)?.permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&target, perms)?;
        }
    }

    Ok(StagedAntigravity {
        host_dir,
        host_binary,
    })
}

/// Stages host skills (and Antigravity plugins) into a stable per-agent cache directory
/// without replacing the root directory inode so running sandboxes observe live updates.
pub fn stage_host_skills(
    paths: &AppPaths,
    effective: &EffectiveConfig,
    antigravity_host_mode: bool,
    dry_run: bool,
) -> Result<Option<StagedHostSkills>> {
    if !effective.sync.skills {
        return Ok(None);
    }

    let layout = agent_skills_layout(&effective.agent, antigravity_host_mode);
    let skills = discover_host_skills(&effective.agent);
    let plugins = discover_host_plugins(&effective.agent);
    let agent_sync_dir = paths.host_sync_agent_dir(&effective.agent);

    let staged =
        stage_host_skills_from_items(&agent_sync_dir, &layout, &skills, &plugins, dry_run)?;
    Ok(Some(staged))
}

pub fn stage_host_skills_from_items(
    agent_sync_dir: &Path,
    layout: &AgentSkillsLayout,
    skills: &[HostSkill],
    plugins: &[HostPlugin],
    dry_run: bool,
) -> Result<StagedHostSkills> {
    let skills_stage_dir = agent_sync_dir.join("skills");
    let mut mounts = vec![StagedReadOnlyMount {
        host_dir: skills_stage_dir.clone(),
        container_target: layout.sandbox_skills_dir.to_string(),
    }];

    if !dry_run {
        let wanted_skill_names: BTreeSet<&str> = skills.iter().map(|s| s.name.as_str()).collect();
        sync_directory_children_prune(&skills_stage_dir, &wanted_skill_names)?;
        for skill in skills {
            let dst = skills_stage_dir.join(&skill.name);
            let host_prefix = skill.source_root.join(&skill.name);
            let container_prefix = format!("{}/{}", layout.sandbox_skills_dir, skill.name);
            let rewrite = Some((host_prefix.to_string_lossy().to_string(), container_prefix));
            sync_tree_deref(&skill.host_dir, &dst, rewrite.as_ref(), false, 0)?;
        }
    }

    let mut plugin_names = Vec::new();
    if let Some(plugins_target) = layout.sandbox_plugins_dir {
        let plugins_stage_dir = agent_sync_dir.join("plugins");
        if !dry_run {
            let wanted_plugin_names: BTreeSet<&str> =
                plugins.iter().map(|p| p.name.as_str()).collect();
            sync_directory_children_prune(&plugins_stage_dir, &wanted_plugin_names)?;
            for plugin in plugins {
                let dst = plugins_stage_dir.join(&plugin.name);
                let host_prefix = plugin.host_dir.to_string_lossy().to_string();
                let container_prefix = format!("{plugins_target}/{}", plugin.name);
                let rewrite = Some((host_prefix, container_prefix));
                sync_tree_deref(&plugin.host_dir, &dst, rewrite.as_ref(), true, 0)?;
            }
        }
        mounts.push(StagedReadOnlyMount {
            host_dir: plugins_stage_dir,
            container_target: plugins_target.to_string(),
        });
        plugin_names = plugins.iter().map(|p| p.name.clone()).collect();
    }

    Ok(StagedHostSkills {
        mounts,
        skill_names: skills.iter().map(|s| s.name.clone()).collect(),
        plugin_names,
        disable_sbx_skills_store: layout.uses_sbx_shared_skills_store,
    })
}

pub fn build_kit(
    paths: &AppPaths,
    effective: &EffectiveConfig,
    git_identity: &GitIdentity,
    network: &ResolvedNetwork,
    antigravity_host_mode: bool,
    dry_run: bool,
) -> Result<Option<BuiltKit>> {
    let host_home = std::env::var_os("HOME").map(PathBuf::from);
    build_kit_with_host_home(
        paths,
        effective,
        git_identity,
        network,
        antigravity_host_mode,
        dry_run,
        host_home.as_deref(),
    )
}

pub fn build_kit_with_host_home(
    paths: &AppPaths,
    effective: &EffectiveConfig,
    git_identity: &GitIdentity,
    network: &ResolvedNetwork,
    antigravity_host_mode: bool,
    dry_run: bool,
    host_home: Option<&Path>,
) -> Result<Option<BuiltKit>> {
    let mut inspected_binaries = Vec::with_capacity(effective.kit.binaries.len());
    for bin_spec in &effective.kit.binaries {
        inspected_binaries.push(inspect_binary(bin_spec)?);
    }

    let mut staged_files: Vec<StagedFile> = Vec::new();
    for bin in &inspected_binaries {
        staged_files.push(StagedFile {
            content: StagedContent::File(bin.resolved_path.clone()),
            rootfs_rel_dst: format!("usr/local/bin/{}", bin.command_name),
            executable: true,
        });
    }

    for mapping in &effective.kit.files {
        let src = expand_tilde(&mapping.src.to_string_lossy());
        if !src.is_file() {
            bail!("configured kit file does not exist: {}", src.display());
        }
        let rootfs_rel_dst = map_destination_to_rootfs(&mapping.dst)?;
        let executable = mapping.executable.unwrap_or_else(|| is_executable(&src));
        staged_files.push(StagedFile {
            content: StagedContent::File(src),
            rootfs_rel_dst,
            executable,
        });
    }

    if effective.agent.is_antigravity()
        && effective.antigravity.copy_settings
        && let Some(home) = host_home
    {
        collect_antigravity_host_settings(home, &effective.project_path, &mut staged_files)?;
    }

    let mut install_steps: Vec<LifecycleCommand> = Vec::new();
    let mut startup_steps: Vec<StartupCommand> = Vec::new();

    if antigravity_host_mode {
        install_steps.push(LifecycleCommand {
            description: Some("Expose staged Antigravity CLI binary as agy".to_string()),
            user: Some("0".to_string()),
            command: format!(
                "ln -sf {ANTIGRAVITY_CONTAINER_BIN} /usr/local/bin/agy && mkdir -p /home/agent/.gemini/antigravity-cli /home/agent/.gemini/config"
            ),
        });
        if effective.sync.mcp {
            startup_steps.push(build_antigravity_mcp_gateway_startup());
        }
    }

    let mut home_agent_paths: BTreeSet<String> = BTreeSet::new();
    for sf in &staged_files {
        collect_home_agent_paths(&sf.rootfs_rel_dst, &mut home_agent_paths);
    }
    if antigravity_host_mode {
        home_agent_paths.insert("/home/agent/.gemini".to_string());
        home_agent_paths.insert("/home/agent/.gemini/antigravity-cli".to_string());
        home_agent_paths.insert("/home/agent/.gemini/config".to_string());
    }

    if !home_agent_paths.is_empty() {
        let targets: Vec<String> = home_agent_paths
            .iter()
            .map(|entry| shell_single_quote(entry))
            .collect();
        install_steps.push(LifecycleCommand {
            description: Some(
                "Restore agent ownership on files overlaid into /home/agent".to_string(),
            ),
            user: Some("0".to_string()),
            command: format!(
                "if id agent >/dev/null 2>&1; then owner=\"$(id -u agent):$(id -g agent)\"; chown \"$owner\" /home/agent {}; fi",
                targets.join(" ")
            ),
        });
    }

    if antigravity_host_mode && effective.sync.mcp {
        install_steps.push(LifecycleCommand {
            description: Some(
                "Register sbx MCP gateway in Antigravity mcp_config.json (install-time)"
                    .to_string(),
            ),
            user: Some("1000".to_string()),
            command: antigravity_mcp_gateway_script(),
        });
    }

    if !git_identity.is_empty() {
        let mut cmds = Vec::new();
        if let Some(name) = &git_identity.name {
            cmds.push(format!(
                "git config --global user.name {}",
                shell_single_quote(name)
            ));
        }
        if let Some(email) = &git_identity.email {
            cmds.push(format!(
                "git config --global user.email {}",
                shell_single_quote(email)
            ));
        }
        install_steps.push(LifecycleCommand {
            description: Some("Configure host git identity".to_string()),
            user: None,
            command: cmds.join(" && "),
        });
    }

    for cmd in &effective.kit.install_commands {
        let trimmed = cmd.trim();
        if !trimmed.is_empty() {
            install_steps.push(LifecycleCommand {
                description: Some("Custom husk install command".to_string()),
                user: None,
                command: trimmed.to_string(),
            });
        }
    }

    let network_allow: Vec<String> = if !network.offline && !network.allow_all {
        network
            .allow_hosts
            .iter()
            .filter(|h| h.as_str() != "**")
            .cloned()
            .collect()
    } else {
        Vec::new()
    };

    let include_antigravity_cred_proxy =
        effective.agent.is_antigravity() && effective.antigravity.credential_proxy;

    if staged_files.is_empty()
        && install_steps.is_empty()
        && startup_steps.is_empty()
        && network_allow.is_empty()
        && !include_antigravity_cred_proxy
    {
        return Ok(None);
    }

    let mut capabilities = Vec::new();

    if !network_allow.is_empty() {
        capabilities.push(KitCapability {
            cap_type: "com.docker.sandbox/network-policy@1".to_string(),
            optional: None,
            description: None,
            config: CapabilityConfig::NetworkPolicy(NetworkPolicyConfig {
                runtime: NetworkPhaseRules {
                    allow: network_allow,
                },
            }),
        });
    }

    if include_antigravity_cred_proxy {
        capabilities.push(build_antigravity_oauth_capability());
    }

    if !install_steps.is_empty() || !startup_steps.is_empty() {
        capabilities.push(KitCapability {
            cap_type: "com.docker.sandbox/lifecycle@1".to_string(),
            optional: None,
            description: None,
            config: CapabilityConfig::Lifecycle(LifecycleConfig {
                install: install_steps,
                startup: startup_steps,
            }),
        });
    }

    let spec = KitSpecV3 {
        schema_version: "3".to_string(),
        kind: "mixin".to_string(),
        display_name: Some("Husk Generated Mixin".to_string()),
        description: Some("Auto-generated local v3 sandbox mixin built by husk".to_string()),
        capabilities,
    };
    let kit_yaml = spec.to_yaml()?;
    let has_dockerfile = !staged_files.is_empty();

    let mut hasher = Sha256::new();
    hasher.update(kit_yaml.as_bytes());
    if has_dockerfile {
        hasher.update(KIT_V3_DOCKERFILE.as_bytes());
    }
    for sf in &staged_files {
        hasher.update(sf.rootfs_rel_dst.as_bytes());
        hasher.update([u8::from(sf.executable)]);
        match &sf.content {
            StagedContent::File(src) => {
                let bytes = fs::read(src)
                    .with_context(|| format!("failed to read {} for kit hashing", src.display()))?;
                hasher.update(&bytes);
            }
            StagedContent::Bytes(bytes) => hasher.update(bytes),
        }
    }

    let digest = hasher.finalize();
    let mut hash = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hash, "{b:02x}");
    }
    let short_hash = &hash[..12];

    let kit_dir = paths.kits_cache_dir().join(format!("husk-v3-{short_hash}"));

    if !dry_run {
        let marker = kit_dir.join(".husk-complete");
        if !marker.is_file() {
            if kit_dir.exists() {
                fs::remove_dir_all(&kit_dir).with_context(|| {
                    format!("failed to clean partial kit dir {}", kit_dir.display())
                })?;
            }
            fs::create_dir_all(&kit_dir)
                .with_context(|| format!("failed to create kit dir {}", kit_dir.display()))?;
            fs::write(kit_dir.join("kit.yaml"), &kit_yaml)?;

            if has_dockerfile {
                fs::write(kit_dir.join("kit.dockerfile"), KIT_V3_DOCKERFILE)?;
                for sf in &staged_files {
                    let dst_path = kit_dir.join("rootfs").join(&sf.rootfs_rel_dst);
                    if let Some(parent) = dst_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    match &sf.content {
                        StagedContent::File(src) => {
                            fs::copy(src, &dst_path).with_context(|| {
                                format!(
                                    "failed to copy {} to {}",
                                    src.display(),
                                    dst_path.display()
                                )
                            })?;
                        }
                        StagedContent::Bytes(bytes) => {
                            fs::write(&dst_path, bytes).with_context(|| {
                                format!("failed to write staged file {}", dst_path.display())
                            })?;
                        }
                    }
                    if sf.executable {
                        let mut perms = fs::metadata(&dst_path)?.permissions();
                        perms.set_mode(0o755);
                        fs::set_permissions(&dst_path, perms)?;
                    }
                }
            }
            fs::write(marker, &hash)?;
        }
    }

    Ok(Some(BuiltKit {
        dir: kit_dir,
        kit_yaml,
        has_dockerfile,
        binaries: inspected_binaries,
        hash,
    }))
}

/// Maps user-facing kit destination paths into a container rootfs relative path.
/// Shorthand `home/<rel>` maps to `home/agent/<rel>`.
pub fn map_destination_to_rootfs(raw: &str) -> Result<String> {
    let cleaned = sanitize_kit_rel_path(raw)?;
    if let Some(rest) = cleaned.strip_prefix("home/") {
        if rest.starts_with("agent/") {
            Ok(cleaned)
        } else {
            Ok(format!("home/agent/{rest}"))
        }
    } else {
        Ok(cleaned)
    }
}

pub fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

pub fn sanitize_kit_rel_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        bail!("kit destination path cannot be empty");
    }
    for component in Path::new(trimmed).components() {
        if matches!(
            component,
            std::path::Component::ParentDir | std::path::Component::RootDir
        ) {
            bail!("kit destination path cannot contain '..' or root prefix: '{raw}'");
        }
    }
    Ok(trimmed.to_string())
}

pub fn parse_file_mapping(raw: &str) -> Result<FileMapping> {
    let Some((src, dst)) = raw.split_once(':') else {
        bail!(
            "file mapping must be formatted as HOST_PATH:DEST (e.g. ~/.ripgreprc:home/.ripgreprc or ./cfg:/etc/my.cfg)"
        );
    };
    let src = src.trim();
    let dst = sanitize_kit_rel_path(dst)?;
    if src.is_empty() {
        bail!("source path in file mapping cannot be empty");
    }
    Ok(FileMapping {
        src: PathBuf::from(src),
        dst,
        executable: None,
    })
}

fn build_antigravity_oauth_capability() -> KitCapability {
    // Omit `expiry`: sbx renders `{{.ExpiresAt}}` as an epoch-ms integer, which Go's `time.Time`
    // in `agy` rejects; leaving it unset makes `agy` refresh immediately through the sbx proxy.
    let mut token = BTreeMap::new();
    token.insert(
        "access_token".to_string(),
        CredentialFieldValue::String("{{.AccessToken}}".to_string()),
    );
    token.insert(
        "refresh_token".to_string(),
        CredentialFieldValue::String("{{.RefreshToken}}".to_string()),
    );
    token.insert(
        "token_type".to_string(),
        CredentialFieldValue::String("Bearer".to_string()),
    );

    let mut structure = BTreeMap::new();
    structure.insert("token".to_string(), CredentialFieldValue::Object(token));
    structure.insert(
        "auth_method".to_string(),
        CredentialFieldValue::String("consumer".to_string()),
    );
    structure.insert("unified".to_string(), CredentialFieldValue::Bool(true));

    KitCapability {
        cap_type: "com.docker.sandbox/credential@1".to_string(),
        optional: None,
        description: Some("Google Antigravity OAuth (host credential proxy)".to_string()),
        config: CapabilityConfig::Credential(CredentialConfig {
            service: "antigravity".to_string(),
            phase: "runtime".to_string(),
            oauth: Some(OAuthCredentialConfig {
                token_endpoint: OAuthTokenEndpoint {
                    host: "oauth2.googleapis.com".to_string(),
                    path: "/token".to_string(),
                },
                resource_hosts: vec![
                    "aicode.googleapis.com".to_string(),
                    "aicode-webchannel.googleapis.com".to_string(),
                    "businessaicode.googleapis.com".to_string(),
                    "cloudaicompanion.googleapis.com".to_string(),
                    "cloudcode-pa.googleapis.com".to_string(),
                    "daily-cloudcode-pa.googleapis.com".to_string(),
                    "generativelanguage.googleapis.com".to_string(),
                    "people.googleapis.com".to_string(),
                    "www.googleapis.com".to_string(),
                ],
                sentinels: OAuthSentinels {
                    access_token: "antigravity-proxy-managed-access-token".to_string(),
                    refresh_token: "antigravity-proxy-managed-refresh-token".to_string(),
                },
                credential_file: OAuthCredentialFile {
                    path: "~/.gemini/antigravity-cli/antigravity-oauth-token".to_string(),
                    structure,
                },
            }),
        }),
    }
}

fn collect_antigravity_host_settings(
    home: &Path,
    project_path: &Path,
    staged_files: &mut Vec<StagedFile>,
) -> Result<()> {
    let agy_dir = home.join(".gemini/antigravity-cli");
    let settings_src = agy_dir.join("settings.json");
    let has_settings = settings_src.is_file();
    if has_settings {
        let raw = fs::read(&settings_src).with_context(|| {
            format!(
                "failed to read Antigravity settings at {}",
                settings_src.display()
            )
        })?;
        let merged = merge_trusted_workspace_into_settings(&raw, project_path);
        staged_files.push(StagedFile {
            content: StagedContent::Bytes(merged),
            rootfs_rel_dst: "home/agent/.gemini/antigravity-cli/settings.json".to_string(),
            executable: false,
        });
    }

    let onboarding_src = agy_dir.join("cache/onboarding.json");
    if onboarding_src.is_file() {
        staged_files.push(StagedFile {
            content: StagedContent::File(onboarding_src),
            rootfs_rel_dst: "home/agent/.gemini/antigravity-cli/cache/onboarding.json".to_string(),
            executable: false,
        });
    } else if has_settings {
        staged_files.push(StagedFile {
            content: StagedContent::Bytes(DEFAULT_ANTIGRAVITY_ONBOARDING_JSON.to_vec()),
            rootfs_rel_dst: "home/agent/.gemini/antigravity-cli/cache/onboarding.json".to_string(),
            executable: false,
        });
    }

    let themes_dir = agy_dir.join("themes");
    if themes_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&themes_dir)
    {
        let mut theme_paths: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .filter(|p| {
                p.is_file()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| !n.starts_with('.'))
            })
            .collect();
        theme_paths.sort();
        for theme_path in theme_paths {
            if let Some(name) = theme_path.file_name().and_then(|n| n.to_str()) {
                staged_files.push(StagedFile {
                    content: StagedContent::File(theme_path.clone()),
                    rootfs_rel_dst: format!("home/agent/.gemini/antigravity-cli/themes/{name}"),
                    executable: false,
                });
            }
        }
    }

    let config_dir = home.join(".gemini/config");
    for rel in ["config.json", ".migrated"] {
        let src = config_dir.join(rel);
        if src.is_file() {
            staged_files.push(StagedFile {
                content: StagedContent::File(src),
                rootfs_rel_dst: format!("home/agent/.gemini/config/{rel}"),
                executable: false,
            });
        }
    }

    Ok(())
}

/// Adds `project_path` to `trustedWorkspaces` in the sandbox copy of Antigravity's `settings.json`
/// so opening a newly created project sandbox skips the interactive folder trust prompt.
pub fn merge_trusted_workspace_into_settings(raw: &[u8], project_path: &Path) -> Vec<u8> {
    let Ok(mut doc) = serde_json::from_slice::<serde_json::Value>(raw) else {
        return raw.to_vec();
    };
    let Some(obj) = doc.as_object_mut() else {
        return raw.to_vec();
    };
    let workspace = project_path.to_string_lossy().to_string();
    let entry = obj
        .entry("trustedWorkspaces".to_string())
        .or_insert_with(|| serde_json::Value::Array(Vec::new()));
    let Some(list) = entry.as_array_mut() else {
        return raw.to_vec();
    };
    if !list.iter().any(|v| v.as_str() == Some(workspace.as_str())) {
        list.push(serde_json::Value::String(workspace));
    }
    serde_json::to_vec_pretty(&doc).unwrap_or_else(|_| raw.to_vec())
}

fn collect_home_agent_paths(rootfs_rel_dst: &str, out: &mut BTreeSet<String>) {
    let Some(rest) = rootfs_rel_dst.strip_prefix("home/agent/") else {
        return;
    };
    let mut acc = String::from("/home/agent");
    for segment in rest.split('/').filter(|s| !s.is_empty()) {
        acc.push('/');
        acc.push_str(segment);
        out.insert(acc.clone());
    }
}

fn antigravity_mcp_gateway_script() -> String {
    format!(
        "if [ -n \"${{MCP_GATEWAY_URL:-}}\" ] && [ -x {ANTIGRAVITY_CONTAINER_BIN} ]; then \
            HOME=/home/agent mkdir -p /home/agent/.gemini/config; \
            if [ -n \"${{MCP_SENTINEL_TOKEN_NAME:-}}\" ]; then \
                HOME=/home/agent {ANTIGRAVITY_CONTAINER_BIN} mcp add --type http --header \"Authorization: Bearer ${{MCP_SENTINEL_TOKEN_NAME}}\" sbx-mcp-gateway \"${{MCP_GATEWAY_URL}}\" >/dev/null 2>&1 || true; \
            else \
                HOME=/home/agent {ANTIGRAVITY_CONTAINER_BIN} mcp add --type http sbx-mcp-gateway \"${{MCP_GATEWAY_URL}}\" >/dev/null 2>&1 || true; \
            fi; \
        fi"
    )
}

fn build_antigravity_mcp_gateway_startup() -> StartupCommand {
    StartupCommand {
        description: Some("Register sbx MCP gateway in Antigravity mcp_config.json".to_string()),
        user: Some("1000".to_string()),
        background: None,
        command: vec![
            "sh".to_string(),
            "-c".to_string(),
            antigravity_mcp_gateway_script(),
        ],
    }
}

fn sync_directory_children_prune(dir: &Path, keep: &BTreeSet<&str>) -> Result<()> {
    fs::create_dir_all(dir)
        .with_context(|| format!("failed to create sync directory {}", dir.display()))?;
    for entry in fs::read_dir(dir)
        .with_context(|| format!("failed to read sync directory {}", dir.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let keep_entry = name.to_str().is_some_and(|n| keep.contains(n));
        if !keep_entry {
            remove_path_any(&entry.path())?;
        }
    }
    Ok(())
}

fn sync_tree_deref(
    src: &Path,
    dst: &Path,
    md_path_rewrite: Option<&(String, String)>,
    skip_root_mcp_config: bool,
    depth: usize,
) -> Result<()> {
    if depth > MAX_COPY_DEPTH {
        return Ok(());
    }
    if dst.exists() && !dst.is_dir() {
        fs::remove_file(dst)?;
    }
    fs::create_dir_all(dst)
        .with_context(|| format!("failed to create staged directory {}", dst.display()))?;

    let mut present_names = BTreeSet::new();
    let Ok(entries) = fs::read_dir(src) else {
        return Ok(());
    };

    for entry in entries {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if name_str == ".git"
            || (skip_root_mcp_config && depth == 0 && name_str == "mcp_config.json")
        {
            continue;
        }
        let src_path = entry.path();
        let Ok(meta) = fs::metadata(&src_path) else {
            // Skip broken symlinks cleanly.
            continue;
        };
        present_names.insert(name_str.to_string());
        let dst_path = dst.join(&file_name);

        if meta.is_dir() {
            sync_tree_deref(&src_path, &dst_path, md_path_rewrite, false, depth + 1)?;
        } else if meta.is_file() {
            copy_staged_file(&src_path, &dst_path, &meta, md_path_rewrite)?;
        }
    }

    for entry in fs::read_dir(dst)? {
        let entry = entry?;
        let keep_child = entry
            .file_name()
            .to_str()
            .is_some_and(|n| present_names.contains(n));
        if !keep_child {
            remove_path_any(&entry.path())?;
        }
    }

    Ok(())
}

fn copy_staged_file(
    src: &Path,
    dst: &Path,
    src_meta: &fs::Metadata,
    md_path_rewrite: Option<&(String, String)>,
) -> Result<()> {
    if dst.is_dir() {
        fs::remove_dir_all(dst)?;
    }

    let is_markdown = src
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"));

    if is_markdown
        && let Some((host_prefix, container_prefix)) = md_path_rewrite
        && let Ok(text) = fs::read_to_string(src)
    {
        let rewritten = text.replace(host_prefix, container_prefix);
        let unchanged = fs::read_to_string(dst)
            .map(|existing| existing == rewritten)
            .unwrap_or(false);
        if !unchanged {
            fs::write(dst, rewritten)
                .with_context(|| format!("failed to write staged file {}", dst.display()))?;
        }
        apply_staged_permissions(dst, src_meta)?;
        return Ok(());
    }

    let needs_copy = match fs::metadata(dst) {
        Ok(dst_meta) => {
            dst_meta.len() != src_meta.len() || dst_meta.modified().ok() < src_meta.modified().ok()
        }
        Err(_) => true,
    };
    if needs_copy {
        fs::copy(src, dst)
            .with_context(|| format!("failed to copy {} to {}", src.display(), dst.display()))?;
    }
    apply_staged_permissions(dst, src_meta)?;
    Ok(())
}

fn apply_staged_permissions(dst: &Path, src_meta: &fs::Metadata) -> Result<()> {
    let target_mode = if src_meta.permissions().mode() & 0o111 != 0 {
        0o755
    } else {
        0o644
    };
    let current_mode = fs::metadata(dst)?.permissions().mode() & 0o777;
    if current_mode != target_mode {
        let mut perms = fs::metadata(dst)?.permissions();
        perms.set_mode(target_mode);
        fs::set_permissions(dst, perms)?;
    }
    Ok(())
}

fn remove_path_any(path: &Path) -> Result<()> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if meta.is_dir() {
        fs::remove_dir_all(path)
            .with_context(|| format!("failed to remove stale directory {}", path.display()))?;
    } else {
        fs::remove_file(path)
            .with_context(|| format!("failed to remove stale file {}", path.display()))?;
    }
    Ok(())
}

fn is_executable(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}
