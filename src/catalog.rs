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
use std::sync::Arc;

pub const DEFAULT_CATALOG: &str = include_str!("../artifacts/default.yaml");

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct Definition {
    pub id: String,
    pub name: String,
    pub category: String,
    #[serde(default)]
    pub patterns: Vec<String>,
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

#[derive(Clone)]
pub struct Pattern {
    whole: GlobMatcher,
    required_extension: Option<&'static str>,
    parts: Vec<Option<Arc<GlobMatcher>>>,
}

impl Pattern {
    pub fn new(value: &str) -> Result<Self> {
        Self::with_parts(value, &mut HashMap::new())
    }

    // Many selectors share profile components (AppData, Roaming, Code,
    // workspaceStorage, ...). Compile each component only once per catalog.
    fn with_parts<'a>(
        value: &'a str,
        parts_cache: &mut HashMap<&'a str, Arc<GlobMatcher>>,
    ) -> Result<Self> {
        ensure!(
            !value.starts_with('/')
                && !value.contains('\\')
                && !value.contains(':')
                && !value.split('/').any(|p| p == ".." || p.is_empty()),
            "Invalid catalog path: {value}"
        );
        fn compile(value: &str) -> Result<GlobMatcher> {
            Ok(GlobBuilder::new(value)
                .case_insensitive(true)
                .literal_separator(true)
                .build()?
                .compile_matcher())
        }
        let parts = value
            .split('/')
            .map(|p| {
                if p == "**" {
                    Ok(None)
                } else if let Some(matcher) = parts_cache.get(p) {
                    Ok(Some(Arc::clone(matcher)))
                } else {
                    let matcher = Arc::new(compile(p)?);
                    parts_cache.insert(p, Arc::clone(&matcher));
                    Ok(Some(matcher))
                }
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            whole: compile(value)?,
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
        let pieces: Vec<_> = dir.split('/').filter(|v| !v.is_empty()).collect();
        // NFA states avoid exponential recursion with repeated ** patterns.
        let mut states = HashSet::from([0]);
        for segment in pieces {
            let mut expanded = states.clone();
            for (i, part) in self.parts.iter().enumerate() {
                if expanded.contains(&i) && part.is_none() {
                    expanded.insert(i + 1);
                }
            }
            let mut next = HashSet::new();
            for i in expanded {
                match self.parts.get(i) {
                    Some(None) => {
                        next.insert(i);
                    }
                    Some(Some(m)) if m.is_match(segment) => {
                        next.insert(i + 1);
                    }
                    _ => {}
                }
            }
            if next.is_empty() {
                return false;
            }
            states = next;
        }
        !states.is_empty()
    }
}

#[derive(Clone)]
pub struct Rules {
    pub catalog: Catalog,
    pub sha256: String,
    pub files: Vec<Vec<Pattern>>,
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

    /// Bundle IDs select their available members. Explicit custom definitions take precedence.
    pub fn expand_selection(&self, ids: &[String]) -> Vec<String> {
        let mut selected = Vec::new();
        for id in ids {
            let aliases: &[&str] = match id.as_str() {
                "windows.ai" => &AI_FAMILIES,
                "windows.paging" => &DISK_MEMORY_FAMILIES,
                "windows.crashdumps" => &["windows.crashdump", "windows.minidumps"],
                _ => &[],
            };
            if !self.has_family(id) && aliases.iter().any(|key| self.has_family(key)) {
                for &key in aliases {
                    if self.has_family(key) && !selected.iter().any(|s| s == key) {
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
    pub fn matching(&self, relative: &str, profile_relative: Option<&str>) -> Vec<usize> {
        self.matching_in(relative, profile_relative, 0..self.files.len())
    }

    // Resolve the selected families once per source. In particular, a normal
    // collection need not run the AI globs against every user's files.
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
                self.files[i].iter().any(|m| m.matches(relative))
                    || profile_relative
                        .is_some_and(|r| self.profiles[i].iter().any(|m| m.matches(r)))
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
        selected: impl Iterator<Item = usize> + Clone,
    ) -> bool {
        selected
            .clone()
            .flat_map(|i| &self.files[i])
            .any(|m| m.can_descend(relative))
            || profile_relative.is_some_and(|r| {
                selected
                    .flat_map(|i| &self.profiles[i])
                    .any(|m| m.can_descend(r))
            })
    }
}
