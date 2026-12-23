use std::path::Path;
use std::process::Command;

use crate::config::schema::{GitConfig, GitMode};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GitIdentity {
    pub name: Option<String>,
    pub email: Option<String>,
}

impl GitIdentity {
    pub fn is_empty(&self) -> bool {
        self.name.is_none() && self.email.is_none()
    }
}

pub fn detect_host_git_identity(dir: &Path) -> GitIdentity {
    GitIdentity {
        name: read_git_config_key(dir, "user.name"),
        email: read_git_config_key(dir, "user.email"),
    }
}

pub fn resolve_git_identity(config: &GitConfig, dir: &Path) -> GitIdentity {
    match config.mode {
        GitMode::None => GitIdentity::default(),
        GitMode::Host => detect_host_git_identity(dir),
        GitMode::Custom => GitIdentity {
            name: config.name.clone().filter(|s| !s.trim().is_empty()),
            email: config.email.clone().filter(|s| !s.trim().is_empty()),
        },
    }
}

fn read_git_config_key(dir: &Path, key: &str) -> Option<String> {
    let output = Command::new("git")
        .arg("config")
        .arg("--get")
        .arg(key)
        .current_dir(dir)
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let value = String::from_utf8(output.stdout).ok()?.trim().to_string();
    if value.is_empty() { None } else { Some(value) }
}
