use std::collections::BTreeMap;

use anyhow::{Context, Result};
use serde::Serialize;

pub const KIT_V3_SYNTAX_HEADER: &str = "# syntax=docker/sandbox-kit:3\n";
pub const KIT_V3_DOCKERFILE: &str = "FROM scratch\nCOPY rootfs/ /\n";

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KitSpecV3 {
    pub schema_version: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<KitCapability>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct KitCapability {
    #[serde(rename = "type")]
    pub cap_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub optional: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub config: CapabilityConfig,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum CapabilityConfig {
    NetworkPolicy(NetworkPolicyConfig),
    Lifecycle(LifecycleConfig),
    Credential(CredentialConfig),
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NetworkPolicyConfig {
    pub runtime: NetworkPhaseRules,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NetworkPhaseRules {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LifecycleConfig {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub install: Vec<LifecycleCommand>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub startup: Vec<StartupCommand>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LifecycleCommand {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    pub command: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct StartupCommand {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub background: Option<bool>,
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CredentialConfig {
    pub service: String,
    pub phase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oauth: Option<OAuthCredentialConfig>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OAuthCredentialConfig {
    pub token_endpoint: OAuthTokenEndpoint,
    pub resource_hosts: Vec<String>,
    pub sentinels: OAuthSentinels,
    pub credential_file: OAuthCredentialFile,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct OAuthTokenEndpoint {
    pub host: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OAuthSentinels {
    pub access_token: String,
    pub refresh_token: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum CredentialFieldValue {
    String(String),
    Bool(bool),
    Object(BTreeMap<String, CredentialFieldValue>),
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct OAuthCredentialFile {
    pub path: String,
    pub structure: BTreeMap<String, CredentialFieldValue>,
}

impl KitSpecV3 {
    pub fn to_yaml(&self) -> Result<String> {
        let body = serde_yaml::to_string(self).context("failed to serialize kit.yaml")?;
        Ok(format!("{KIT_V3_SYNTAX_HEADER}{body}"))
    }
}
