// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//
// Unless explicitly acquired and licensed from Licensor under another license, the contents of this
// file are subject to the Reciprocal Public License ("RPL") Version 1.5, or subsequent versions as
// allowed by the RPL, and You may not copy or use this file in either source code or executable
// form, except in compliance with the terms and conditions of the RPL.
//
// All software distributed under the RPL is provided strictly on an "AS IS" basis, WITHOUT WARRANTY
// OF ANY KIND, EITHER EXPRESS OR IMPLIED, AND LICENSOR HEREBY DISCLAIMS ALL SUCH WARRANTIES,
// INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
// PURPOSE, QUIET ENJOYMENT, OR NON-INFRINGEMENT. See the RPL for specific language governing rights
// and limitations under the RPL.

use anyhow::{Context, Result, ensure};
use globset::{GlobBuilder, GlobMatcher};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock};

pub const DEFAULT_CATALOG: &str = include_str!("../artifacts/default.yaml");

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct Definition {
    pub id: String,
    pub name: String,
    pub category: String,
    #[serde(default)]
    pub patterns: Vec<String>,
    /// Volume-relative exclusions apply only to this definition. For NTFS
    /// streams they match the path of the file containing the stream.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_patterns: Vec<String>,
    /// Optional directories under each user profile. When present, every
    /// ProfilePattern is relative to one of these directories.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profile_roots: Vec<String>,
    #[serde(default)]
    pub profile_patterns: Vec<String>,
    #[serde(default)]
    pub raw_paths: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct Catalog {
    pub schema_version: u32,
    pub artifacts: Vec<Definition>,
}

// Validate every pattern when loading a catalog, but only compile the regex
// when its family is actually searched. Share it across cloned rule sets.
type Matcher = Arc<LazyLock<GlobMatcher, Box<dyn FnOnce() -> GlobMatcher + Send + Sync>>>;

#[derive(Clone)]
pub struct Pattern {
    whole: Matcher,
    required_extension: Option<&'static str>,
    parts: Vec<Option<Matcher>>,
}

impl Pattern {
    pub fn new(value: &str) -> Result<Self> {
        Self::with_parts(value, &mut HashMap::new())
    }

    // Many selectors share profile components (AppData, Roaming, Code,
    // workspaceStorage, ...). Compile each component only once per catalog.
    fn with_parts<'a>(value: &'a str, parts_cache: &mut HashMap<&'a str, Matcher>) -> Result<Self> {
        ensure!(
            !value.starts_with('/')
                && !value.contains('\\')
                && !value.contains(':')
                && !value.split('/').any(|p| p == ".." || p.is_empty()),
            "Invalid catalog path: {value}"
        );
        fn matcher(value: &str) -> Result<Matcher> {
            let glob = GlobBuilder::new(value)
                .case_insensitive(true)
                .literal_separator(true)
                .build()?;
            Ok(Arc::new(LazyLock::new(Box::new(move || {
                glob.compile_matcher()
            }))))
        }
        let parts = value
            .split('/')
            .map(|p| {
                if p == "**" {
                    Ok(None)
                } else if let Some(matcher) = parts_cache.get(p) {
                    Ok(Some(Arc::clone(matcher)))
                } else {
                    let matcher = matcher(p)?;
                    parts_cache.insert(p, Arc::clone(&matcher));
                    Ok(Some(matcher))
                }
            })
            .collect::<Result<_>>()?;
        // Several browsers share the same relative filenames and subtrees.
        let whole = if let Some(compiled) = parts_cache.get(value) {
            Arc::clone(compiled)
        } else {
            let compiled = matcher(value)?;
            parts_cache.insert(value, Arc::clone(&compiled));
            compiled
        };
        Ok(Self {
            whole,
            required_extension: None,
            parts,
        })
    }
    /// Narrow a volume glob without changing which directories it can traverse.
    pub(crate) fn require_extension(&mut self, extension: &'static str) {
        self.required_extension = Some(extension);
    }
    pub fn matches(&self, path: &str) -> bool {
        self.required_extension.is_none_or(|extension| {
            path.rsplit_once('.')
                .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case(extension))
        }) && self.whole.is_match(path)
    }
    pub fn can_descend(&self, dir: &str) -> bool {
        // Only the part before the first ** can rule out a directory. Once
        // reached, ** can consume the rest of this prefix, and matches()
        // still checks the entire path of every file.
        for (i, segment) in dir.split('/').filter(|s| !s.is_empty()).enumerate() {
            match self.parts.get(i) {
                Some(None) => return true,
                Some(Some(m)) if m.is_match(segment) => {}
                _ => return false,
            }
        }
        true
    }
}

#[derive(Clone)]
pub struct Rules {
    pub catalog: Catalog,
    pub sha256: String,
    pub files: Vec<Vec<Pattern>>,
    exclusions: Vec<Vec<Pattern>>,
    profile_roots: Vec<Vec<Pattern>>,
    pub profiles: Vec<Vec<Pattern>>,
    excluded_paths: Vec<Pattern>,
}

/// Optional application families in the windows.ai bundle. Recall policy
/// remains in windows.registry.profiles, separate from the local Recall store.
pub const AI_FAMILIES: [&str; 12] = [
    "windows.ai.chatgpt",
    "windows.ai.claude",
    "windows.ai.cline",
    "windows.ai.codex",
    "windows.ai.copilot",
    "windows.ai.cursor",
    "windows.ai.gemini",
    "windows.ai.msty",
    "windows.ai.opencode",
    "windows.ai.recall",
    "windows.ai.roo-code",
    "windows.ai.vscode",
];

/// An optional group has one CLI switch and an ID for focused collections.
/// Only its individual definitions are counted in the coverage report.
#[derive(Clone, Copy)]
pub struct Bundle {
    pub id: &'static str,
    pub flag: &'static str,
    pub description: &'static str,
}

impl Bundle {
    pub const AI: Self = Self {
        id: "windows.ai",
        flag: "--ai",
        description: "AI assistant",
    };
    pub const APPS: Self = Self {
        id: "windows.apps",
        flag: "--apps",
        description: "application activity",
    };
    pub const CONTENT: Self = Self {
        id: "windows.app-content",
        flag: "--app-content",
        description: "application content",
    };
    pub const COMMS: Self = Self {
        id: "windows.comms",
        flag: "--comms",
        description: "communication activity",
    };
    pub const COMMS_CONTENT: Self = Self {
        id: "windows.comms-content",
        flag: "--comms-content",
        description: "communication content",
    };
    pub const BROWSER_ACTIVITY: Self = Self {
        id: "windows.browser-activity",
        flag: "--browser-activity",
        description: "browser activity",
    };
    pub const BROWSER_CONTENT: Self = Self {
        id: "windows.browser-content",
        flag: "--browser-content",
        description: "browser content",
    };
    pub const BROWSER_PROFILES: Self = Self {
        id: "windows.browser-profiles",
        flag: "--browser-profiles",
        description: "full browser profile",
    };
    pub const SERVER_LOGS: Self = Self {
        id: "windows.server-logs",
        flag: "--server-logs",
        description: "server log",
    };
    pub const SERVER_CONTENT: Self = Self {
        id: "windows.server-content",
        flag: "--server-content",
        description: "server content",
    };
    pub const SOFTWARE: Self = Self {
        id: "windows.software",
        flag: "--software",
        description: "software activity",
    };
    pub const SOFTWARE_CONTENT: Self = Self {
        id: "windows.software-content",
        flag: "--software-content",
        description: "software content",
    };
    pub const APPX_PACKAGES: Self = Self {
        id: "windows.appx-packages",
        flag: "--appx-packages",
        description: "AppX package",
    };
    pub const STORAGE: Self = Self {
        id: "windows.storage",
        flag: "--storage",
        description: "storage metadata",
    };
    pub const STORAGE_CONTENT: Self = Self {
        id: "windows.storage-content",
        flag: "--storage-content",
        description: "storage content",
    };
    pub const WSL: Self = Self {
        id: "windows.wsl",
        flag: "--wsl",
        description: "WSL",
    };
    pub const VSS_STORE_FILES: Self = Self {
        id: "windows.vss-store-files",
        flag: "--vss-store-files",
        description: "VSS store file",
    };
    pub const SECURITY_LOGS: Self = Self {
        id: "windows.security-logs",
        flag: "--security-logs",
        description: "security log",
    };
    pub const SECURITY_CONTENT: Self = Self {
        id: "windows.security-content",
        flag: "--security-content",
        description: "security content",
    };
    pub const NETWORK_LOGS: Self = Self {
        id: "windows.network-logs",
        flag: "--network-logs",
        description: "network log",
    };
    pub const NETWORK_PROFILES: Self = Self {
        id: "windows.network-profiles",
        flag: "--network-profiles",
        description: "network profile",
    };
    pub const PRINT_JOBS: Self = Self {
        id: "windows.print-jobs",
        flag: "--print-jobs",
        description: "print job",
    };
    pub const MOBILE_BACKUPS: Self = Self {
        id: "windows.mobile-backups",
        flag: "--mobile-backups",
        description: "mobile backup",
    };
    pub const REMOTE_LOGS: Self = Self {
        id: "windows.remote-logs",
        flag: "--remote-logs",
        description: "remote access log",
    };
    pub const REMOTE_PROFILES: Self = Self {
        id: "windows.remote-profiles",
        flag: "--remote-profiles",
        description: "remote access profile",
    };
    pub const REMOTE_CONTENT: Self = Self {
        id: "windows.remote-content",
        flag: "--remote-content",
        description: "remote session content",
    };
    pub const REMOTE_BINARIES: Self = Self {
        id: "windows.remote-binaries",
        flag: "--remote-binaries",
        description: "remote tool program",
    };
    pub const SYSTEM_LOGS: Self = Self {
        id: "windows.system-logs",
        flag: "--system-logs",
        description: "system logs",
    };
    pub const SYSTEM_TRACES: Self = Self {
        id: "windows.system-traces",
        flag: "--system-traces",
        description: "system traces",
    };
    pub const WER_CONTENT: Self = Self {
        id: "windows.wer-content",
        flag: "--wer-content",
        description: "WER attachment",
    };
    pub const ACCOUNT_LOGS: Self = Self {
        id: "windows.account-logs",
        flag: "--account-logs",
        description: "account logs",
    };
    pub const ACCOUNT_PROFILES: Self = Self {
        id: "windows.account-profiles",
        flag: "--account-profiles",
        description: "account profiles",
    };
    pub const ACCOUNT_HISTORY: Self = Self {
        id: "windows.account-history",
        flag: "--account-history",
        description: "account history",
    };
    pub const STARTUP_FILES: Self = Self {
        id: "windows.startup-files",
        flag: "--startup-files",
        description: "startup files",
    };
    pub const STARTUP_BINARIES: Self = Self {
        id: "windows.startup-binaries",
        flag: "--startup-binaries",
        description: "startup binaries",
    };
    pub const DRIVER_FILES: Self = Self {
        id: "windows.driver-files",
        flag: "--driver-files",
        description: "driver files",
    };
    pub const WMI_BACKUPS: Self = Self {
        id: "windows.wmi-backups",
        flag: "--wmi-backups",
        description: "WMI backup",
    };
    pub const FILE_ACTIVITY: Self = Self {
        id: "windows.file-activity",
        flag: "--file-activity",
        description: "file activity",
    };
    pub const TRANSFER_HISTORY: Self = Self {
        id: "windows.transfer-history",
        flag: "--transfer-history",
        description: "transfer history",
    };
    pub const FILE_CONTENT: Self = Self {
        id: "windows.file-content",
        flag: "--file-content",
        description: "file content",
    };
    pub const SYNC_CONTENT: Self = Self {
        id: "windows.sync-content",
        flag: "--sync-content",
        description: "sync content",
    };
    pub const EXECUTION_TRACES: Self = Self {
        id: "windows.execution-traces",
        flag: "--execution-traces",
        description: "execution traces",
    };
    pub const COMMAND_HISTORY: Self = Self {
        id: "windows.command-history",
        flag: "--command-history",
        description: "command history",
    };
    pub const COMMAND_OUTPUT: Self = Self {
        id: "windows.command-output",
        flag: "--command-output",
        description: "command output",
    };
    pub const CLIPBOARD: Self = Self {
        id: "windows.clipboard",
        flag: "--clipboard",
        description: "clipboard",
    };
    pub const ALL: [Self; 45] = [
        Self::AI,
        Self::APPS,
        Self::CONTENT,
        Self::COMMS,
        Self::COMMS_CONTENT,
        Self::BROWSER_ACTIVITY,
        Self::BROWSER_CONTENT,
        Self::BROWSER_PROFILES,
        Self::SERVER_LOGS,
        Self::SERVER_CONTENT,
        Self::SOFTWARE,
        Self::SOFTWARE_CONTENT,
        Self::APPX_PACKAGES,
        Self::STORAGE,
        Self::STORAGE_CONTENT,
        Self::WSL,
        Self::VSS_STORE_FILES,
        Self::SECURITY_LOGS,
        Self::SECURITY_CONTENT,
        Self::NETWORK_LOGS,
        Self::NETWORK_PROFILES,
        Self::PRINT_JOBS,
        Self::MOBILE_BACKUPS,
        Self::REMOTE_LOGS,
        Self::REMOTE_PROFILES,
        Self::REMOTE_CONTENT,
        Self::REMOTE_BINARIES,
        Self::SYSTEM_LOGS,
        Self::SYSTEM_TRACES,
        Self::WER_CONTENT,
        Self::ACCOUNT_LOGS,
        Self::ACCOUNT_PROFILES,
        Self::ACCOUNT_HISTORY,
        Self::STARTUP_FILES,
        Self::STARTUP_BINARIES,
        Self::DRIVER_FILES,
        Self::WMI_BACKUPS,
        Self::FILE_ACTIVITY,
        Self::TRANSFER_HISTORY,
        Self::FILE_CONTENT,
        Self::SYNC_CONTENT,
        Self::EXECUTION_TRACES,
        Self::COMMAND_HISTORY,
        Self::COMMAND_OUTPUT,
        Self::CLIPBOARD,
    ];
}

impl Definition {
    /// Both the ID namespace and category must match. Leave unrelated IDs in
    /// custom catalogs alone even if the name of a category happens to match.
    pub fn optional_bundle(&self) -> Option<Bundle> {
        match self.category.as_str() {
            "Applications" if self.id.starts_with("windows.apps.") => Some(Bundle::APPS),
            "Application content" if self.id.starts_with("windows.app-content.") => {
                Some(Bundle::CONTENT)
            }
            "Communication activity" if self.id.starts_with("windows.comms.") => {
                Some(Bundle::COMMS)
            }
            "Communication content" if self.id.starts_with("windows.comms-content.") => {
                Some(Bundle::COMMS_CONTENT)
            }
            "Browser activity" if self.id.starts_with("windows.browser-activity.") => {
                Some(Bundle::BROWSER_ACTIVITY)
            }
            "Browser content" if self.id.starts_with("windows.browser-content.") => {
                Some(Bundle::BROWSER_CONTENT)
            }
            "Browser profiles" if self.id.starts_with("windows.browser-profiles.") => {
                Some(Bundle::BROWSER_PROFILES)
            }
            "Server logs" if self.id.starts_with("windows.server-logs.") => {
                Some(Bundle::SERVER_LOGS)
            }
            "Server content" if self.id.starts_with("windows.server-content.") => {
                Some(Bundle::SERVER_CONTENT)
            }
            "Software" if self.id.starts_with("windows.software.") => Some(Bundle::SOFTWARE),
            "Software content" if self.id.starts_with("windows.software-content.") => {
                Some(Bundle::SOFTWARE_CONTENT)
            }
            "AppX packages" if self.id.starts_with("windows.appx-packages.") => {
                Some(Bundle::APPX_PACKAGES)
            }
            // The mirror uses the NTFS namespace so metadata-only data volumes
            // can include it without allowing any other storage payloads.
            "Storage"
                if self.id.starts_with("windows.storage.") || self.id == "windows.ntfs.mirror" =>
            {
                Some(Bundle::STORAGE)
            }
            "Storage content" if self.id.starts_with("windows.storage-content.") => {
                Some(Bundle::STORAGE_CONTENT)
            }
            "WSL" if self.id.starts_with("windows.wsl.") => Some(Bundle::WSL),
            "VSS store files" if self.id.starts_with("windows.vss-store-files.") => {
                Some(Bundle::VSS_STORE_FILES)
            }
            "Security logs" if self.id.starts_with("windows.security-logs.") => {
                Some(Bundle::SECURITY_LOGS)
            }
            "Security content" if self.id.starts_with("windows.security-content.") => {
                Some(Bundle::SECURITY_CONTENT)
            }
            "Network logs" if self.id.starts_with("windows.network-logs.") => {
                Some(Bundle::NETWORK_LOGS)
            }
            "Network profiles" if self.id.starts_with("windows.network-profiles.") => {
                Some(Bundle::NETWORK_PROFILES)
            }
            "Print jobs" if self.id.starts_with("windows.print-jobs.") => Some(Bundle::PRINT_JOBS),
            "Mobile backups" if self.id.starts_with("windows.mobile-backups.") => {
                Some(Bundle::MOBILE_BACKUPS)
            }
            "Remote logs" if self.id.starts_with("windows.remote-logs.") => {
                Some(Bundle::REMOTE_LOGS)
            }
            "Remote profiles" if self.id.starts_with("windows.remote-profiles.") => {
                Some(Bundle::REMOTE_PROFILES)
            }
            "Remote content" if self.id.starts_with("windows.remote-content.") => {
                Some(Bundle::REMOTE_CONTENT)
            }
            "Remote binaries" if self.id.starts_with("windows.remote-binaries.") => {
                Some(Bundle::REMOTE_BINARIES)
            }
            "System logs" if self.id.starts_with("windows.system-logs.") => {
                Some(Bundle::SYSTEM_LOGS)
            }
            "System traces" if self.id.starts_with("windows.system-traces.") => {
                Some(Bundle::SYSTEM_TRACES)
            }
            "WER content" if self.id.starts_with("windows.wer-content.") => {
                Some(Bundle::WER_CONTENT)
            }
            "Account logs" if self.id.starts_with("windows.account-logs.") => {
                Some(Bundle::ACCOUNT_LOGS)
            }
            "Account profiles" if self.id.starts_with("windows.account-profiles.") => {
                Some(Bundle::ACCOUNT_PROFILES)
            }
            "Account history" if self.id.starts_with("windows.account-history.") => {
                Some(Bundle::ACCOUNT_HISTORY)
            }
            "Startup files" if self.id.starts_with("windows.startup-files.") => {
                Some(Bundle::STARTUP_FILES)
            }
            "Startup binaries" if self.id.starts_with("windows.startup-binaries.") => {
                Some(Bundle::STARTUP_BINARIES)
            }
            "Driver files" if self.id.starts_with("windows.driver-files.") => {
                Some(Bundle::DRIVER_FILES)
            }
            "WMI backups" if self.id.starts_with("windows.wmi-backups.") => {
                Some(Bundle::WMI_BACKUPS)
            }
            "File activity" if self.id.starts_with("windows.file-activity.") => {
                Some(Bundle::FILE_ACTIVITY)
            }
            "Transfer history" if self.id.starts_with("windows.transfer-history.") => {
                Some(Bundle::TRANSFER_HISTORY)
            }
            "File content" if self.id.starts_with("windows.file-content.") => {
                Some(Bundle::FILE_CONTENT)
            }
            "Sync content" if self.id.starts_with("windows.sync-content.") => {
                Some(Bundle::SYNC_CONTENT)
            }
            "Execution traces" if self.id.starts_with("windows.execution-traces.") => {
                Some(Bundle::EXECUTION_TRACES)
            }
            "Command history" if self.id.starts_with("windows.command-history.") => {
                Some(Bundle::COMMAND_HISTORY)
            }
            "Command output" if self.id.starts_with("windows.command-output.") => {
                Some(Bundle::COMMAND_OUTPUT)
            }
            "Clipboard" if self.id.starts_with("windows.clipboard.") => Some(Bundle::CLIPBOARD),
            _ if AI_FAMILIES.contains(&self.id.as_str()) => Some(Bundle::AI),
            _ => None,
        }
    }
}

pub const DISK_MEMORY_FAMILIES: [&str; 4] = [
    "windows.swapfile",
    "windows.hibernation",
    "windows.crashdump",
    "windows.minidumps",
];

impl Rules {
    pub fn has_family(&self, id: &str) -> bool {
        self.catalog.artifacts.iter().any(|a| a.id == id)
    }

    /// Exact custom IDs take precedence over the built-in shorthand.
    pub fn bundle_members(&self, id: &str) -> Vec<&str> {
        if Bundle::ALL.iter().any(|group| group.id == id) && !self.has_family(id) {
            return self
                .catalog
                .artifacts
                .iter()
                .filter(|d| d.optional_bundle().is_some_and(|group| group.id == id))
                .map(|d| d.id.as_str())
                .collect();
        }
        let aliases: &[&str] = match id {
            "windows.paging" => &DISK_MEMORY_FAMILIES,
            "windows.crashdumps" => &["windows.crashdump", "windows.minidumps"],
            _ => return Vec::new(),
        };
        if self.has_family(id) {
            return Vec::new();
        }
        aliases
            .iter()
            .copied()
            .filter(|key| self.has_family(key))
            .collect()
    }

    /// Preserve unknown IDs so discovery reports a typo even in a mixed selection.
    pub fn expand_selection(&self, ids: &[String]) -> Vec<String> {
        let mut selected = Vec::new();
        for id in ids {
            let aliases = self.bundle_members(id);
            if !aliases.is_empty() {
                for key in aliases {
                    if !selected.iter().any(|s| s == key) {
                        selected.push(key.to_owned());
                    }
                }
            } else if !selected.contains(id) {
                selected.push(id.clone());
            }
        }
        selected
    }

    pub fn load(text: &str) -> Result<Self> {
        let catalog: Catalog =
            serde_yaml_ng::from_str(text).context("Invalid acquisition catalog")?;
        Self::compile(catalog, crate::model::sha256(text.as_bytes()))
    }

    pub(crate) fn compile(catalog: Catalog, sha256: String) -> Result<Self> {
        ensure!(
            catalog.schema_version == 1,
            "Unsupported catalog schema version"
        );
        ensure!(!catalog.artifacts.is_empty(), "Catalog has no artifacts");
        let mut ids = HashSet::new();
        let mut files = Vec::new();
        let mut exclusions = Vec::new();
        let mut profile_roots = Vec::new();
        let mut profiles = Vec::new();
        let mut parts = HashMap::new();
        for d in &catalog.artifacts {
            ensure!(
                d.id.chars()
                    .all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c)),
                "Artifact IDs must use ASCII letters, numbers, dot, dash or underscore"
            );
            ensure!(
                !d.id.is_empty() && ids.insert(d.id.clone()),
                "Empty or duplicate artifact ID: {}",
                d.id
            );
            ensure!(
                !d.patterns.is_empty() || !d.profile_patterns.is_empty() || !d.raw_paths.is_empty(),
                "Artifact {} has no selectors",
                d.id
            );
            files.push(
                d.patterns
                    .iter()
                    .map(|p| Pattern::with_parts(p, &mut parts))
                    .collect::<Result<_>>()?,
            );
            exclusions.push(
                d.exclude_patterns
                    .iter()
                    .map(|p| Pattern::with_parts(p, &mut parts))
                    .collect::<Result<_>>()?,
            );
            ensure!(
                d.profile_roots.is_empty() || !d.profile_patterns.is_empty(),
                "Artifact {} has ProfileRoots without ProfilePatterns",
                d.id
            );
            profile_roots.push(
                d.profile_roots
                    .iter()
                    .map(|root| {
                        // The boundary between the root and the suffix must be
                        // unambiguous. Recursive globs belong in the suffix only.
                        ensure!(
                            !root.contains("**") && !root.split('/').any(|s| s == "."),
                            "Invalid fixed-depth profile root: {root}"
                        );
                        Pattern::with_parts(root, &mut parts)
                    })
                    .collect::<Result<_>>()?,
            );
            profiles.push(
                d.profile_patterns
                    .iter()
                    .map(|p| Pattern::with_parts(p, &mut parts))
                    .collect::<Result<_>>()?,
            );
            for p in &d.raw_paths {
                let (base, stream) = p
                    .rsplit_once(':')
                    .map(|(b, s)| (b, Some(s)))
                    .unwrap_or((p.as_str(), None));
                ensure!(
                    !p.starts_with('/')
                        && !p.contains('\\')
                        && !base.contains(':')
                        && !base.split('/').any(|s| s == ".." || s.is_empty())
                        && stream.is_none_or(|s| !s.is_empty() && !s.contains('/')),
                    "Invalid raw path"
                );
            }
        }
        Ok(Self {
            catalog,
            sha256,
            files,
            exclusions,
            profile_roots,
            profiles,
            // The volume-root pagefile belongs to the RAM acquisition phase.
            excluded_paths: vec![Pattern::new("pagefile.sys")?],
        })
    }
    /// Add volume patterns found on the evidence itself, such as relocated IIS log
    /// folders, to an existing family.
    pub fn add_patterns(&mut self, id: &str, patterns: &[String]) -> Result<()> {
        let index = self
            .catalog
            .artifacts
            .iter()
            .position(|a| a.id == id)
            .with_context(|| format!("Unknown artifact ID: {id}"))?;
        for pattern in patterns {
            if !self.catalog.artifacts[index].patterns.contains(pattern) {
                self.files[index].push(Pattern::new(pattern)?);
                self.catalog.artifacts[index].patterns.push(pattern.clone());
            }
        }
        Ok(())
    }
    pub fn exclude_disk_path(&mut self, pattern: &str) -> Result<()> {
        self.excluded_paths.push(Pattern::new(pattern)?);
        Ok(())
    }
    pub fn disk_path_excluded(&self, relative: &str) -> bool {
        self.excluded_paths
            .iter()
            .any(|pattern| pattern.matches(relative))
    }

    pub(crate) fn excluded_by_definition(&self, index: usize, relative: &str) -> bool {
        self.exclusions[index].iter().any(|m| m.matches(relative))
    }

    // Test a shared set of suffixes only inside a matching product directory.
    // Avoid expanding every browser location × every filename into a regex.
    fn profile_match(&self, i: usize, path: &str, directory: bool) -> bool {
        let suffix_matches = |suffix: &str| {
            self.profiles[i].iter().any(|pattern| {
                if directory {
                    pattern.can_descend(suffix)
                } else {
                    pattern.matches(suffix)
                }
            })
        };
        let roots = &self.profile_roots[i];
        if roots.is_empty() {
            return suffix_matches(path);
        }
        roots.iter().any(|root| {
            let Some((end, _)) = path.match_indices('/').nth(root.parts.len() - 1) else {
                // Still above, or at, the root. A file here cannot match a suffix.
                return directory && root.can_descend(path);
            };
            root.matches(&path[..end]) && suffix_matches(&path[end + 1..])
        })
    }

    pub fn matching(&self, relative: &str, profile_relative: Option<&str>) -> Vec<usize> {
        self.matching_in(relative, profile_relative, 0..self.files.len())
    }

    // Resolve the selected families once per source. In particular, a normal
    // collection need not run the optional globs against every user's files.
    pub(crate) fn matching_in(
        &self,
        relative: &str,
        profile_relative: Option<&str>,
        selected: impl Iterator<Item = usize>,
    ) -> Vec<usize> {
        if self.disk_path_excluded(relative) {
            return Vec::new();
        }
        selected
            .filter(|&i| {
                (self.files[i].iter().any(|m| m.matches(relative))
                    || profile_relative.is_some_and(|r| self.profile_match(i, r, false)))
                    && !self.excluded_by_definition(i, relative)
            })
            .collect()
    }
    pub fn can_descend(&self, relative: &str, profile_relative: Option<&str>) -> bool {
        self.can_descend_selected(relative, profile_relative, &[])
    }
    pub fn can_descend_selected(
        &self,
        relative: &str,
        profile_relative: Option<&str>,
        only: &[String],
    ) -> bool {
        let selected = (0..self.files.len())
            .filter(|&i| only.is_empty() || only.contains(&self.catalog.artifacts[i].id));
        self.can_descend_in(relative, profile_relative, selected)
    }

    pub(crate) fn can_descend_in(
        &self,
        relative: &str,
        profile_relative: Option<&str>,
        mut selected: impl Iterator<Item = usize> + Clone,
    ) -> bool {
        selected
            .clone()
            .flat_map(|i| &self.files[i])
            .any(|m| m.can_descend(relative))
            || profile_relative.is_some_and(|r| selected.any(|i| self.profile_match(i, r, true)))
    }
}
