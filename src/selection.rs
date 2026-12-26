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

//! Selection is independent of acquisition ordering. Only explicit exclusions
//! veto shared paths. An ordinary, unselected opt-in does not veto a default.
use crate::{
    catalog::Rules,
    collection_groups::{Caution, DEFAULT_TAG, sensitivity_tags},
    compatibility,
    model::{Issue, Plan, PlannedFile, Source},
    ordering,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

#[derive(clap::Args, Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[group(id = "CollectionPolicy")]
#[command(next_help_heading = "Collection Policy")]
pub struct Options {
    /// Select compatible catalog artifacts across all tags. Extra scans still require their own flags
    #[arg(short = 'A', long, conflicts_with = "artifacts")]
    pub all_artifacts: bool,
    /// Add categories or subcategories to the starting set (e.g. ServerRoles.IIS,Accounts.DPAPI)
    #[arg(long, value_name = "NAME", value_delimiter = ',')]
    pub include_category: Vec<String>,
    /// Exclude categories or subcategories, including shared paths (repeatable)
    #[arg(long, value_name = "NAME", value_delimiter = ',')]
    pub exclude_category: Vec<String>,
    /// Add definitions tagged Default, Sensitive, PotentiallyMalicious or Large
    #[arg(long, value_name = "TAG", value_delimiter = ',')]
    pub include_sensitivity: Vec<String>,
    /// Veto matching payloads, including scan additions (repeatable)
    #[arg(long, value_name = "TAG", value_delimiter = ',')]
    pub exclude_sensitivity: Vec<String>,
    /// Limit total payload per category or subcategory, e.g. ServerRoles.IIS=512MiB (repeatable)
    #[arg(long, value_name = "NAME=SIZE", value_delimiter = ',')]
    pub max_size: Vec<String>,
    /// Filter by the source Windows version (Auto, Any, Win7, Win11, Server2022, Client:BUILD, ...)
    #[arg(long, value_name = "OS", default_value = "Auto")]
    pub target_os: String,
}

// These selectors control additional copies, never turn on a scanner.
pub const EXTRA: [(&str, &str); 4] = [
    (crate::yara_scan::files::ARTIFACT, "SuspiciousFiles.YARA"),
    (crate::unsigned_pe::ARTIFACT, "SuspiciousFiles.UnsignedEXE"),
    (crate::entropy::ARTIFACT, "SuspiciousFiles.Entropy"),
    (crate::persistence::ARTIFACT, "Persistence.Hunter"),
];

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Budget {
    pub max_bytes: u64,
    pub reserved_bytes: u64,
    pub omitted: u64,
}

#[derive(Debug, Clone)]
enum Exclusion {
    Explicit,
    Inherited(String),
}

#[derive(Default, Clone)]
struct Filters {
    // Restrict the extra path checks to definitions with an actual veto or
    // limit, including redirected log locations on the corresponding source.
    by_source: HashMap<String, (Arc<Rules>, Vec<usize>)>,
    raw: HashMap<String, Vec<usize>>,
    selectors: HashMap<String, String>,
    blocked: HashMap<String, Exclusion>,
    added: HashSet<String>,
}
impl std::fmt::Debug for Filters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Filters")
            .field("blocked", &self.blocked)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Policy {
    pub options: Options,
    /// The effective requests, even in a preview which does not scan live processes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_yara_rules: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_yara_rules: Option<String>,
    pub targets: compatibility::Systems,
    pub limits: BTreeMap<String, Budget>,
    pub omitted: u64,
    #[serde(skip)]
    filters: Arc<Filters>,
}

fn size(s: &str) -> Result<u64> {
    let idx = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (n, unit) = s.split_at(idx);
    let multiplier: u64 = match unit.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "kib" => 1 << 10,
        "mib" => 1 << 20,
        "gib" => 1 << 30,
        "tib" => 1 << 40,
        "kb" => 1000,
        "mb" => 1_000_000,
        "gb" => 1_000_000_000,
        "tb" => 1_000_000_000_000,
        _ => bail!(
            "Invalid --max-size unit in {s:?}. Use bytes, KiB, MiB, GiB, TiB, KB, MB, GB or TB"
        ),
    };
    n.parse::<u64>()
        .ok()
        .and_then(|v| v.checked_mul(multiplier))
        .filter(|&n| n > 0)
        .with_context(|| {
            format!("Invalid --max-size {s:?}. Use a positive whole size such as 512MiB")
        })
}

fn normalize(values: &mut [String], names: &HashMap<String, String>, kind: &str) -> Result<()> {
    for v in values {
        let mut key = v.trim().to_ascii_lowercase();
        if kind == "sensitivity" && key == "malicious" {
            key = "potentiallymalicious".into();
        }
        *v = names
            .get(&key)
            .with_context(|| {
                format!(
                    "Unknown {kind} {v:?}. Check list-artifacts and the collection policy table."
                )
            })?
            .clone();
    }
    Ok(())
}

fn caution_matches(wanted: &[String], cautions: &[Caution]) -> bool {
    !wanted.is_empty() && sensitivity_tags(cautions).any(|tag| wanted.iter().any(|s| s == tag))
}

fn belongs(name: &str, selector: &str) -> bool {
    name == selector
        || selector
            .split_once('.')
            .is_some_and(|(category, _)| category == name)
}

impl Policy {
    pub fn new(rules: &Rules, options: &Options) -> Result<Self> {
        let mut opt = options.clone();
        if opt.target_os.is_empty() {
            opt.target_os = "Auto".into();
        }
        compatibility::parse_target(&opt.target_os)?;
        let mut filters = Filters::default();
        for d in &rules.catalog.artifacts {
            if let Some(name) = d.selector() {
                filters.selectors.insert(d.id.clone(), name.to_owned());
            }
        }
        for (id, name) in EXTRA {
            filters.selectors.insert(id.to_owned(), name.into());
        }
        let mut names = HashMap::new();
        for name in filters.selectors.values() {
            if let Some((root, _)) = name.split_once('.') {
                names.insert(root.to_ascii_lowercase(), root.to_owned());
            }
            names.insert(name.to_ascii_lowercase(), name.clone());
        }
        let tags = [
            DEFAULT_TAG,
            Caution::Sensitive.tag(),
            Caution::PotentiallyMalicious.tag(),
            Caution::Large.tag(),
        ]
        .into_iter()
        .map(|v| (v.to_ascii_lowercase(), v.into()))
        .collect();
        normalize(&mut opt.include_category, &names, "category")?;
        normalize(&mut opt.exclude_category, &names, "category")?;
        normalize(&mut opt.include_sensitivity, &tags, "sensitivity")?;
        normalize(&mut opt.exclude_sensitivity, &tags, "sensitivity")?;
        for (inc, exc) in [
            (&opt.include_category, &opt.exclude_category),
            (&opt.include_sensitivity, &opt.exclude_sensitivity),
        ] {
            for item in inc {
                ensure!(!exc.contains(item), "{item} is both included and excluded");
            }
        }
        let mut limits = BTreeMap::new();
        for expr in &opt.max_size {
            let (name, n) = expr
                .split_once('=')
                .context("--max-size expects NAME=SIZE, e.g. ServerRoles.IIS=512MiB")?;
            let key = names
                .get(&name.trim().to_ascii_lowercase())
                .with_context(|| format!("Unknown --max-size category {name:?}"))?;
            ensure!(
                limits
                    .insert(
                        key.clone(),
                        Budget {
                            max_bytes: size(n.trim())?,
                            ..Default::default()
                        }
                    )
                    .is_none(),
                "Duplicate --max-size for {key}"
            );
        }
        for (id, cautions) in rules
            .catalog
            .artifacts
            .iter()
            .map(|d| (d.id.as_str(), d.cautions()))
            .chain(
                EXTRA
                    .iter()
                    .map(|(id, _)| (*id, &[Caution::PotentiallyMalicious][..])),
            )
        {
            let selector = filters.selectors.get(id);
            let matches =
                |values: &[String]| selector.is_some_and(|s| values.iter().any(|v| belongs(v, s)));
            let explicit_child = selector.is_some_and(|s| opt.include_category.contains(s));
            if caution_matches(&opt.exclude_sensitivity, cautions)
                || selector.is_some_and(|s| opt.exclude_category.contains(s))
            {
                filters.blocked.insert(id.to_owned(), Exclusion::Explicit);
            } else if !explicit_child
                && let Some((parent, _)) = selector.and_then(|s| s.split_once('.'))
                && opt.exclude_category.iter().any(|name| name == parent)
            {
                filters
                    .blocked
                    .insert(id.to_owned(), Exclusion::Inherited(parent.to_owned()));
            } else if opt.all_artifacts
                || matches(&opt.include_category)
                || caution_matches(&opt.include_sensitivity, cautions)
            {
                filters.added.insert(id.to_owned());
            }
        }
        Ok(Self {
            options: opt,
            limits,
            filters: Arc::new(filters),
            ..Default::default()
        })
    }

    pub fn resolve(&self, rules: &Rules, defaults: &mut Vec<String>, excluded: &mut Vec<String>) {
        for d in &rules.catalog.artifacts {
            if self.blocked(&d.id) {
                excluded.push(d.id.clone());
            } else if self.filters.added.contains(&d.id) && !defaults.contains(&d.id) {
                defaults.push(d.id.clone());
            }
        }
        defaults.retain(|id| !excluded.contains(id));
    }

    pub fn blocked(&self, id: &str) -> bool {
        self.filters.blocked.contains_key(id)
    }

    fn blocks_file(&self, id: &str, file: &PlannedFile) -> bool {
        match self.filters.blocked.get(id) {
            None => false,
            Some(Exclusion::Explicit) => true,
            // A broad sibling definition (e.g. full browser profiles) may
            // also match a file in the explicitly requested child (history).
            // Only lift the inherited exclusion within that same category.
            Some(Exclusion::Inherited(parent)) => !file
                .artifacts
                .iter()
                .filter_map(|a| self.filters.selectors.get(a))
                .any(|s| belongs(parent, s) && self.options.include_category.contains(s)),
        }
    }

    /// Resolve dynamic locations for excluded or capped definitions as well.
    /// The location can be selected by another definition or a later scan.
    pub(crate) fn watches(&self, id: &str) -> bool {
        self.blocked(id)
            || self
                .filters
                .selectors
                .get(id)
                .is_some_and(|s| self.limits.keys().any(|key| belongs(key, s)))
    }

    pub(crate) fn attach(
        &mut self,
        rules: &Rules,
        configured: &BTreeMap<String, Rules>,
        sources: &[Source],
    ) {
        if self.filters.blocked.is_empty() && self.limits.is_empty() {
            return;
        }
        let indices: Vec<_> = rules
            .catalog
            .artifacts
            .iter()
            .enumerate()
            .filter(|(_, d)| self.watches(&d.id))
            .map(|(i, _)| i)
            .collect();
        if indices.is_empty() {
            return;
        }
        let filters = Arc::make_mut(&mut self.filters);
        for &index in &indices {
            for path in &rules.catalog.artifacts[index].raw_paths {
                filters
                    .raw
                    .entry(path.to_ascii_lowercase())
                    .or_default()
                    .push(index);
            }
        }
        let common = Arc::new(rules.clone());
        for source in sources {
            let rules = configured
                .get(&source.id)
                .map_or_else(|| common.clone(), |r| Arc::new(r.clone()));
            filters
                .by_source
                .insert(source.id.clone(), (rules, indices.clone()));
        }
    }
}

/// Find the same profile-relative name discovery used. Image sources keep the
/// directory traversal in the NTFS reader and have no native profile roots.
fn profile_name(source: &Source, file: &PlannedFile, text: &str) -> Option<String> {
    if source.image.is_some() {
        return crate::disk_image::profile_relative(text).map(str::to_owned);
    }
    source.profile_roots.iter().find_map(|root| {
        file.source_path
            .strip_prefix(root)
            .ok()
            .and_then(|p| crate::paths::relative_text(p).ok())
    })
}

impl Policy {
    fn restricted(&self) -> bool {
        !self.filters.blocked.is_empty() || !self.limits.is_empty()
    }

    /// A file can match several families, including one that was explicitly
    /// excluded. Recheck only those paths with a veto or a cap, even when a
    /// different family or a later scan found the file.
    fn reserve(
        &mut self,
        source: &Source,
        file: &mut PlannedFile,
        bytes: Option<u64>,
    ) -> Result<Option<String>> {
        let text = crate::paths::relative_text(&file.relative_path)?;
        let mut ids: Vec<&str> = file.artifacts.iter().map(String::as_str).collect();
        if let Some((rules, watched)) = self.filters.by_source.get(&file.source_id) {
            let profile = profile_name(source, file, &text);
            for index in rules.matching_in(&text, profile.as_deref(), watched.iter().copied()) {
                ids.push(&rules.catalog.artifacts[index].id);
            }
            // RawPaths are literal volume-relative paths, optionally naming
            // one stream. They are not included in ordinary glob matching.
            if !self.filters.raw.is_empty() {
                let mut key = text.to_ascii_lowercase();
                if let Some(stream) = &file.stream {
                    key.push(':');
                    key.push_str(&stream.to_ascii_lowercase());
                }
                if let Some(indices) = self.filters.raw.get(&key) {
                    for &i in indices {
                        if !rules.excluded_by_definition(i, &text) {
                            ids.push(&rules.catalog.artifacts[i].id);
                        }
                    }
                }
            }
        }
        if let Some(id) = ids.iter().find(|id| self.blocks_file(id, file)) {
            let name = self.filters.selectors.get(*id).map_or(*id, String::as_str);
            return Ok(Some(format!(
                "Explicitly excluded by collection policy ({name}, {id})"
            )));
        }
        let mut keys = Vec::new();
        for selector in ids.iter().filter_map(|id| self.filters.selectors.get(*id)) {
            if let Some((category, _)) = selector.split_once('.') {
                for key in [category, selector.as_str()] {
                    if self.limits.contains_key(key) && !keys.contains(&key) {
                        keys.push(key)
                    }
                }
            }
        }
        if keys.is_empty() {
            return Ok(None);
        }
        // The size of the inert reparse buffer of a Windows app alias is not
        // the size of its empty data stream. Never assume the buffer is free.
        let size = bytes.filter(|_| !file.app_exec_link);
        let mut denied = Vec::new();
        for key in &keys {
            let budget = self.limits.get_mut(*key).expect("known limit");
            if size.is_none_or(|bytes| bytes > budget.max_bytes - budget.reserved_bytes) {
                budget.omitted += 1;
                denied.push(*key);
            }
        }
        if !denied.is_empty() {
            let cause = if size.is_none() {
                "Unknown acquisition size"
            } else {
                "Whole file or stream exceeds remaining allowance"
            };
            return Ok(Some(format!(
                "{cause} for --max-size {}",
                denied.join(", ")
            )));
        }
        let size = size.expect("unknown payloads rejected");
        for key in keys {
            self.limits
                .get_mut(key)
                .expect("known limit")
                .reserved_bytes += size;
        }
        file.max_bytes = Some(size);
        Ok(None)
    }
}

/// Scan reports still describe detections when collection of the extra file
/// was declined. A scan match against an already acquired artifact is not a
/// second copy and cannot retroactively remove the original.
pub(crate) fn allow_extra(plan: &mut Plan, file: &mut PlannedFile) -> Result<bool> {
    let Some(policy) = plan.policy.as_mut().filter(|p| p.restricted()) else {
        return Ok(true);
    };
    let source = plan
        .sources
        .iter()
        .find(|s| s.id == file.source_id)
        .context("Unknown scan source")?;
    if let Some(reason) = policy.reserve(source, file, file.before.as_ref().map(|f| f.size))? {
        policy.omitted += 1;
        plan.issues.push(omission(file, reason)?);
        return Ok(false);
    }
    Ok(true)
}

fn omission(file: &PlannedFile, reason: String) -> Result<Issue> {
    let mut path = crate::paths::relative_text(&file.relative_path)?;
    if let Some(stream) = &file.stream {
        path.push(':');
        path.push_str(stream);
    }
    Ok(Issue {
        source_id: file.source_id.clone(),
        path,
        status: "Excluded".into(),
        reason,
    })
}

/// Reserve in volatility order, with a base file preceding its named
/// streams. Keep references into the plan only while sorting, so a large
/// listing of NTFS paths never needs a second owned copy of every name.
fn reservation_order(
    files: &[PlannedFile],
    start: usize,
    limited: bool,
) -> Vec<(usize, Option<usize>)> {
    let mut groups = HashMap::new();
    for f in &files[start..] {
        if f.stream.is_some() {
            groups
                .entry((&f.source_id, &f.relative_path))
                .or_insert((usize::MAX, None));
        }
    }
    if !groups.is_empty() {
        for (i, f) in files.iter().enumerate().skip(start) {
            if let Some((priority, base)) = groups.get_mut(&(&f.source_id, &f.relative_path)) {
                *priority = (*priority).min(ordering::disk_priority(f));
                if f.stream.is_none() {
                    *base = Some(i);
                }
            }
        }
    }
    let mut order: Vec<_> = (start..files.len())
        .map(|i| {
            let f = &files[i];
            // A raw-only stream such as $UsnJrnl:$J can be acquired on its own.
            let base = if f.stream.is_some() {
                groups[&(&f.source_id, &f.relative_path)].1
            } else {
                None
            };
            (i, base)
        })
        .collect();
    if limited {
        order.sort_by_cached_key(|&(i, _)| {
            let f = &files[i];
            let priority = groups
                .get(&(&f.source_id, &f.relative_path))
                .map_or_else(|| ordering::disk_priority(f), |(p, _)| *p);
            (priority, &f.source_id, &f.relative_path, &f.stream)
        });
    } else if !groups.is_empty() {
        order.sort_by_key(|&(i, _)| files[i].stream.is_some());
    }
    order
}

/// Budget whole streams by volatility and deterministic path order. Keep the
/// original plan order and all earlier reservations, including late scan files.
pub fn apply(plan: &mut Plan, start: usize) -> Result<()> {
    ensure!(start <= plan.files.len(), "Invalid policy starting point");
    let Some(policy) = plan.policy.as_ref().filter(|p| p.restricted()) else {
        return Ok(());
    };
    let limited = !policy.limits.is_empty();
    let order = reservation_order(&plan.files, start, limited);
    let sizes = (limited && plan.files[start..].iter().any(|f| f.before.is_none()))
        .then(|| crate::wizard::Sizes::discover(plan));
    let policy = plan.policy.as_mut().unwrap();
    let sources: HashMap<_, _> = plan.sources.iter().map(|s| (s.id.as_str(), s)).collect();
    let mut removed = HashSet::new();
    let mut withheld = HashMap::<(String, String), u64>::new();
    for (i, base) in order {
        let file = &mut plan.files[i];
        let source = sources
            .get(file.source_id.as_str())
            .context("Unknown collection source")?;
        let size = file
            .before
            .as_ref()
            .map(|m| m.size)
            .or_else(|| sizes.as_ref()?.size(file));
        let reason = if base.is_some_and(|index| removed.contains(&index)) {
            "Collection policy omitted the base file for this stream".into()
        } else if let Some(reason) = policy.reserve(source, file, size)? {
            reason
        } else {
            continue;
        };
        plan.issues.push(omission(file, reason)?);
        policy.omitted += 1;
        if let Some(meta) = &file.before {
            plan.known_bytes = plan
                .known_bytes
                .checked_sub(meta.size)
                .context("Inconsistent collection size")?;
        } else {
            plan.unknown_sizes = plan
                .unknown_sizes
                .checked_sub(1)
                .context("Inconsistent unknown file count")?;
        }
        for id in &file.artifacts {
            *withheld
                .entry((file.source_id.clone(), id.clone()))
                .or_default() += 1;
        }
        removed.insert(i);
    }
    if !removed.is_empty() {
        let mut i = 0;
        plan.files.retain(|_| {
            let keep = !removed.contains(&i);
            i += 1;
            keep
        });
        for row in &mut plan.coverage {
            if let Some(n) = withheld.get(&(row.source_id.clone(), row.artifact_id.clone())) {
                row.discovered = row.discovered.saturating_sub(*n);
                if row.discovered == 0 && row.status != "Partial" {
                    row.status = "Excluded".into();
                }
                row.reason = format!(
                    "Collection policy omitted {n} file(s) or stream(s). See discovery issues."
                );
            }
        }
    }
    Ok(())
}
