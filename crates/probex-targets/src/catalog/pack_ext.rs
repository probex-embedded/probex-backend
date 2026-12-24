// SPDX-License-Identifier: BSD-3-Clause
//! Self-contained Pack manifest (`pack.json`) and ProbeX sidecar extension
//! (`probex-ext.json`) schemas.
//!
//! Unmodified upstream CMSIS `.pack` files work out of the box. When a target
//! needs capabilities outside CMSIS-Pack—such as optional ping-pong fast
//! programming, explicit ARMv8-M TrustZone security policies, custom stack
//! sizes, in-session soft-breakpoint approval, or replacing a broken vendor
//! FLM—a thin `probex-ext.json` sidecar (or self-contained ProbeX pack
//! directory) supplies those extensions without modifying the upstream `.pack`
//! or recompiling engine code.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::schema::{
    BoardSpec, LoaderLifecycle, OverlayRule, PingPongSpec, StackPolicy, TrustZonePolicy,
    WorkRamPolicy, SCHEMA_VERSION,
};

/// Manifest (`pack.json`) for a self-contained ProbeX pack directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackManifest {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub id: String,
    pub vendor: String,
    pub version: String,
    /// Optional relative path to a `.pdsc` or `.pack` file inside this directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdsc: Option<String>,
    /// Optional relative path to a `probex-ext.json` file (defaults to `"probex-ext.json"` if present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<String>,
    /// Optional relative path to pack-local board definitions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boards: Option<String>,
}

/// Thin ProbeX capability extension attached to a loader by basename (e.g.
/// `"STM32H5xx_2M_0C00.FLM"` or `"ProbeX-N32H76x-Code.FLM"`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoaderExtOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_policy: Option<StackPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_ram_policy: Option<WorkRamPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ping_pong: Option<PingPongSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trustzone: Option<TrustZonePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<LoaderLifecycle>,
}

/// Sidecar extension file (`probex-ext.json` or `<PackStem>.probex-ext.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbexExtension {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Optional pack-local or sidecar declarative overlay rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overlays: Vec<OverlayRule>,
    /// Optional loader capability extensions keyed by loader basename (case-insensitive).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub loader_overrides: BTreeMap<String, LoaderExtOverride>,
    /// Optional pack-local development board definitions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boards: Vec<BoardSpec>,
}

impl Default for ProbexExtension {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            overlays: Vec::new(),
            loader_overrides: BTreeMap::new(),
            boards: Vec::new(),
        }
    }
}

fn default_schema_version() -> u32 {
    SCHEMA_VERSION
}
