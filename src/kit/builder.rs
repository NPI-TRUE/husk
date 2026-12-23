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
use crate::kit::spec::{
    CapabilityConfig, CredentialConfig, KIT_V3_DOCKERFILE, KitCapability, KitSpecV3,
    LifecycleCommand, LifecycleConfig, NetworkPhaseRules, NetworkPolicyConfig,
    OAuthCredentialConfig, OAuthCredentialFile, OAuthSentinels, OAuthTokenEndpoint,
};

pub const ANTIGRAVITY_MOUNT_TARGET: &str = "/opt/husk-agent/bin";
pub const ANTIGRAVITY_CONTAINER_BIN: &str = "/opt/husk-agent/bin/agy";

#[derive(Debug, Clone)]
pub struct StagedAntigravity {
    pub host_dir: PathBuf,
    pub host_binary: PathBuf,
}

#[derive(Debug, Clone)]
pub struct BuiltKit {
    pub dir: PathBuf,
    pub kit_yaml: String,
    pub has_dockerfile: bool,
    pub binaries: Vec<InspectedBinary>,
    pub hash: String,
}

struct StagedFile {
    src: PathBuf,
    rootfs_rel_dst: String,
    executable: bool,
}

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

pub fn build_kit(
    paths: &AppPaths,
    effective: &EffectiveConfig,
    git_identity: &GitIdentity,
    network: &ResolvedNetwork,
    antigravity_host_mode: bool,
    dry_run: bool,
) -> Result<Option<BuiltKit>> {
    let mut inspected_binaries = Vec::with_capacity(effective.kit.binaries.len());
    for bin_spec in &effective.kit.binaries {
        inspected_binaries.push(inspect_binary(bin_spec)?);
    }

    let mut staged_files: Vec<StagedFile> = Vec::new();
    for bin in &inspected_binaries {
        staged_files.push(StagedFile {
            src: bin.resolved_path.clone(),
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
            src,
            rootfs_rel_dst,
            executable,
        });
    }

    if effective.agent.is_antigravity() && effective.antigravity.copy_settings {
        let settings_src = expand_tilde("~/.gemini/antigravity-cli/settings.json");
        if settings_src.is_file() {
            staged_files.push(StagedFile {
                src: settings_src,
                rootfs_rel_dst: "home/agent/.gemini/antigravity-cli/settings.json".to_string(),
                executable: false,
            });
        }
    }

    let mut install_steps: Vec<LifecycleCommand> = Vec::new();

    if antigravity_host_mode {
        install_steps.push(LifecycleCommand {
            description: Some("Expose staged Antigravity CLI binary as agy".to_string()),
            user: Some("0".to_string()),
            command: format!(
                "ln -sf {ANTIGRAVITY_CONTAINER_BIN} /usr/local/bin/agy && mkdir -p /home/agent/.gemini/antigravity-cli"
            ),
        });
    }

    let mut home_agent_entries: BTreeSet<String> = staged_files
        .iter()
        .filter_map(|sf| home_agent_top_entry(&sf.rootfs_rel_dst))
        .collect();
    if antigravity_host_mode {
        home_agent_entries.insert(".gemini".to_string());
    }

    if !home_agent_entries.is_empty() {
        let targets: Vec<String> = home_agent_entries
            .iter()
            .map(|entry| shell_single_quote(&format!("/home/agent/{entry}")))
            .collect();
        install_steps.push(LifecycleCommand {
            description: Some(
                "Restore agent ownership on files overlaid into /home/agent".to_string(),
            ),
            user: Some("0".to_string()),
            command: format!(
                "if id agent >/dev/null 2>&1; then owner=\"$(id -u agent):$(id -g agent)\"; chown \"$owner\" /home/agent && chown -R \"$owner\" {}; fi",
                targets.join(" ")
            ),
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

    if !install_steps.is_empty() {
        capabilities.push(KitCapability {
            cap_type: "com.docker.sandbox/lifecycle@1".to_string(),
            optional: None,
            description: None,
            config: CapabilityConfig::Lifecycle(LifecycleConfig {
                install: install_steps,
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
        let bytes = fs::read(&sf.src)
            .with_context(|| format!("failed to read {} for kit hashing", sf.src.display()))?;
        hasher.update(&bytes);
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
                    fs::copy(&sf.src, &dst_path).with_context(|| {
                        format!(
                            "failed to copy {} to {}",
                            sf.src.display(),
                            dst_path.display()
                        )
                    })?;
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
    let mut structure = BTreeMap::new();
    structure.insert("access_token".to_string(), "{{.AccessToken}}".to_string());
    structure.insert("refresh_token".to_string(), "{{.RefreshToken}}".to_string());
    structure.insert("token_type".to_string(), "Bearer".to_string());
    structure.insert("expiry".to_string(), "{{.ExpiresAt}}".to_string());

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
                    "cloudaicompanion.googleapis.com".to_string(),
                    "cloudcode-pa.googleapis.com".to_string(),
                    "daily-cloudcode-pa.googleapis.com".to_string(),
                    "generativelanguage.googleapis.com".to_string(),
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

fn home_agent_top_entry(rootfs_rel_dst: &str) -> Option<String> {
    let rest = rootfs_rel_dst.strip_prefix("home/agent/")?;
    let top = rest.split('/').next()?;
    if top.is_empty() {
        None
    } else {
        Some(top.to_string())
    }
}

fn is_executable(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}
