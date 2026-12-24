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

//! Acquisition groups are wizard choices. Stable selectors let the CLI address
//! a topic or part of a choice independently of its display label. Acquisition
//! order still depends on the file and all its matches (ordering::disk_priority).

use crate::catalog::{Bundle, Catalog, DEFAULT_CATALOG, Definition};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::LazyLock;

pub const DPAPI: &str = "windows.dpapi";
pub const THUNDERBIRD: &str = "windows.thunderbird";

pub(crate) static BUILTIN: LazyLock<Catalog> =
    LazyLock::new(|| serde_yaml_ng::from_str(DEFAULT_CATALOG).expect("valid embedded catalogue"));

#[derive(Deserialize, Serialize, Debug, PartialEq, Eq)]
pub enum Caution {
    Sensitive,
    Large,
    #[serde(rename = "Potentially malicious")]
    PotentiallyMalicious,
}

impl Caution {
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Sensitive => "Sensitive",
            Self::Large => "Large",
            Self::PotentiallyMalicious => "Potentially malicious",
        }
    }

    pub const fn tag(&self) -> &'static str {
        match self {
            Self::PotentiallyMalicious => "PotentiallyMalicious",
            _ => self.label(),
        }
    }
}

pub const DEFAULT_TAG: &str = "Default";

/// The Default sensitivity tag describes handling, independently of
/// whether a definition is included in the normal collection.
pub fn sensitivity_tags(cautions: &[Caution]) -> impl Iterator<Item = &'static str> + '_ {
    cautions
        .iter()
        .map(Caution::tag)
        .chain(cautions.is_empty().then_some(DEFAULT_TAG))
}

/// One independently selectable group. The legacy category is retained as a
/// compatibility key for custom catalogues and for the examiner notes.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct Group {
    pub category: String,
    pub topic: String,
    selector: Option<String>,
    #[serde(default)]
    selectors: HashMap<String, String>,
    pub label: String,
    pub help: Option<String>,
    #[serde(default)]
    pub cautions: Vec<Caution>,
    #[serde(default, rename = "Default")]
    members: Vec<String>,
    opt_in: Option<String>,
    #[serde(rename = "Guide")]
    _guide: Option<String>,
}

impl Group {
    fn selector(&self, id: &str) -> Option<&str> {
        self.selectors
            .get(id)
            .map(String::as_str)
            .or(self.selector.as_deref())
    }

    fn bundle(&self) -> Option<Bundle> {
        let id = self.opt_in.as_deref()?;
        Bundle::ALL.iter().find(|b| b.id == id).copied()
    }

    fn activation(&self) -> Option<&'static str> {
        match self.opt_in.as_deref()? {
            DPAPI => Some("--dpapi"),
            THUNDERBIRD => Some("-a windows.thunderbird"),
            _ => self.bundle().map(|b| b.flag),
        }
    }
}

struct Index {
    groups: Vec<Group>,
    by_id: HashMap<String, usize>,
    by_category: HashMap<String, usize>,
}

fn namespace(id: &str) -> Option<&str> {
    match id {
        "windows.ntfs.mirror" => Some(Bundle::STORAGE.id),
        DPAPI | THUNDERBIRD => Some(id),
        _ => id.rsplit_once('.').map(|(parent, _)| parent),
    }
}

static INDEX: LazyLock<Index> = LazyLock::new(|| {
    let groups: Vec<Group> = serde_yaml_ng::from_str(include_str!("../artifacts/groups.yaml"))
        .expect("valid embedded collection groups");
    let mut by_category = HashMap::new();
    let mut by_id = HashMap::new();
    let mut optional = HashMap::new();
    for (i, g) in groups.iter().enumerate() {
        assert!(by_category.insert(g.category.clone(), i).is_none());
        if let Some(id) = &g.opt_in {
            assert!(g.members.is_empty() && g.activation().is_some());
            assert!(optional.insert(id.as_str(), i).is_none());
        } else {
            assert!(!g.members.is_empty());
            for id in &g.members {
                assert!(by_id.insert(id.to_owned(), i).is_none());
            }
        }
    }
    // Resolve the shipped IDs once, independently of their display strings.
    // A user-provided catalogue never contributes to this index.
    for def in &BUILTIN.artifacts {
        if let Some(i) = namespace(&def.id).and_then(|key| optional.get(key)) {
            assert!(by_id.insert(def.id.clone(), *i).is_none());
        }
        assert!(
            by_id.contains_key(&def.id),
            "Missing collection policy for {}",
            def.id
        );
    }
    Index {
        groups,
        by_id,
        by_category,
    }
});

impl Definition {
    pub fn group(&self) -> Option<&'static Group> {
        if let Some(&i) = INDEX.by_id.get(&self.id) {
            let g = &INDEX.groups[i];
            // Existing custom catalogues can give default IDs their own labels.
            // Renaming a protected ID's category must never enable it.
            return (g.opt_in.is_some()
                || g.category == self.category
                || self.id == "windows.hibernation")
                .then_some(g);
        }
        // Preserve schema 1 extensions, e.g. windows.apps.local is part of
        // --apps only when the author also chose the Applications category.
        let g = &INDEX.groups[*INDEX.by_category.get(&self.category)?];
        let bundle = g.bundle()?;
        (bundle.id != Bundle::AI.id
            && self
                .id
                .strip_prefix(bundle.id)
                .is_some_and(|s| s.starts_with('.')))
        .then_some(g)
    }

    pub fn optional_bundle(&self) -> Option<Bundle> {
        self.group()?.bundle()
    }

    /// None means selected by default. Paging is a legacy custom-catalogue ID.
    pub fn activation(&self) -> Option<&'static str> {
        if self.id == "windows.paging" {
            Some("-a windows.paging")
        } else {
            self.group()?.activation()
        }
    }

    /// An exact custom ID can shadow a bundle alias. In that catalogue
    /// only the individual IDs can select its members from the command line.
    pub(crate) fn activation_hint(&self, rules: &crate::catalog::Rules) -> Option<&'static str> {
        if self
            .optional_bundle()
            .is_some_and(|b| rules.has_family(b.id))
        {
            return Some("-a <artifact-id>");
        }
        self.activation()
    }

    pub fn topic(&self) -> &str {
        self.group().map_or(&self.category, |g| &g.topic)
    }

    /// Stable ID mapping, even in a custom catalogue that relabels a built-in.
    fn policy_group(&self) -> Option<&'static Group> {
        INDEX
            .by_id
            .get(&self.id)
            .map(|&i| &INDEX.groups[i])
            .or_else(|| self.group())
    }

    pub fn selector(&self) -> Option<&'static str> {
        self.policy_group()?.selector(&self.id)
    }

    pub fn cautions(&self) -> &'static [Caution] {
        self.policy_group().map_or(&[], |g| &g.cautions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{catalog::Rules, wizard};
    use std::collections::{BTreeSet, HashSet};

    #[test]
    fn shipped_groups_cover_the_catalog_and_every_switch_once() {
        let rules = Rules::load(DEFAULT_CATALOG).unwrap();
        let defs = &rules.catalog.artifacts;
        assert_eq!(defs.len(), INDEX.by_id.len());
        let mut used = HashSet::new();
        let mut topics = HashSet::new();
        for d in defs {
            let g = d.group().unwrap_or_else(|| panic!("unassigned {}", d.id));
            assert_eq!(g.category, d.category, "{}", d.id);
            let (topic, sub) = d
                .selector()
                .expect("Missing category selector")
                .split_once('.')
                .unwrap();
            for name in [topic, sub] {
                assert!(
                    name.starts_with(|c: char| c.is_ascii_uppercase())
                        && name.bytes().all(|b| b.is_ascii_alphanumeric()),
                    "{name}"
                );
            }
            assert!(!g.label.trim().is_empty() && !g.topic.trim().is_empty());
            used.insert(&g.category);
            topics.insert(&g.topic);
        }
        assert_eq!(used.len(), INDEX.groups.len());
        assert_eq!(topics.len(), 22);
        assert_eq!(wizard::default_artifacts(&rules, &[]).len(), 59);
        for b in Bundle::ALL {
            let selected = rules.bundle_members(b.id);
            assert!(!selected.is_empty(), "{}", b.id);
            assert_eq!(
                b.flag,
                format!("--{}", b.id.strip_prefix("windows.").unwrap())
            );
            let policy = INDEX
                .groups
                .iter()
                .find(|g| g.opt_in.as_deref() == Some(b.id))
                .unwrap();
            assert_eq!(policy.activation(), Some(b.flag));
            let expected: Vec<_> = defs
                .iter()
                .filter(|d| d.category == policy.category)
                .map(|d| d.id.as_str())
                .collect();
            assert_eq!(selected, expected, "{}", b.id);
        }
    }

    #[test]
    fn relabeling_a_catalog_cannot_opt_in_or_drop_shipped_members() {
        let rules = Rules::load(DEFAULT_CATALOG).unwrap();
        let mut custom = rules.catalog.clone();
        for def in &mut custom.artifacts {
            def.category = "One label for everything".into();
        }
        let renamed = Rules::load(&serde_yaml_ng::to_string(&custom).unwrap()).unwrap();
        let defaults = wizard::default_artifacts(&renamed, &[]);
        assert_eq!(defaults, wizard::default_artifacts(&rules, &[]));
        assert!(defaults.iter().any(|s| s == "windows.browsers.chromium"));
        for id in ["windows.browser-profiles.chrome", DPAPI, THUNDERBIRD] {
            assert!(!defaults.iter().any(|s| s == id));
        }
        for b in Bundle::ALL {
            assert_eq!(
                rules.bundle_members(b.id),
                renamed.bundle_members(b.id),
                "{}",
                b.flag
            );
        }
    }

    #[test]
    fn exact_selector_duplicates_require_a_review() {
        let mut selectors = HashMap::new();
        let mut duplicates = BTreeSet::new();
        for d in &BUILTIN.artifacts {
            let key = (
                &d.patterns,
                &d.raw_paths,
                &d.exclude_patterns,
                &d.profile_roots,
                &d.profile_patterns,
            );
            if let Some(other) = selectors.insert(key, d.id.as_str()) {
                let mut pair = [other, d.id.as_str()];
                pair.sort();
                duplicates.insert(pair);
            }
        }
        // Both independent switches select the boot stores through one YAML anchor.
        assert_eq!(
            duplicates,
            BTreeSet::from([["windows.software.bcd", "windows.storage.bcd"]])
        );
    }
}
