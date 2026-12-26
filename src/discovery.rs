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

use crate::{catalog::Rules, model::*, paths};
use anyhow::{Context, Result, bail};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::SystemTime,
};

/// Already preserved unnamed streams are analyzed from their verified collected copy.
#[derive(Clone)]
pub struct CopyInput {
    /// Canonical acquisition root, in the namespace used by handle-path validation.
    pub root: PathBuf,
    pub path: PathBuf,
    pub sha256: String,
    pub before: Option<Fingerprint>,
}

/// Run a read-only filter against a validated handle. Only I/O failures permit
/// retrying through the same source's locked-file backend, including on VSS.
pub(crate) fn inspect_file<T>(
    source: &Source,
    path: &Path,
    relative: &Path,
    cache: &mut std::collections::HashMap<PathBuf, crate::raw::RawVolume>,
    analyze: impl Fn(&mut dyn crate::raw::ReadSeek, u64) -> Result<T>,
) -> Result<(T, Fingerprint, String)> {
    use crate::{platform, raw::RawVolume};
    use anyhow::ensure;
    let normal = (|| -> Result<_> {
        let mut file = platform::open_source(path)?;
        platform::validate_open_file(&file, &source.root)?;
        let before = fingerprint(&file.metadata()?);
        let result = analyze(&mut file, before.size)?;
        let after = fingerprint(&file.metadata()?);
        ensure!(
            same_version(&before, &after),
            "Source changed during file analysis"
        );
        Ok((result, before, "FileAPI".into()))
    })();
    match normal {
        Ok(v) => Ok(v),
        Err(error) => {
            #[cfg(windows)]
            if crate::boot_store::eligible(source, path, relative, &error) {
                let store =
                    crate::boot_store::read(source, path, relative, None).with_context(|| {
                        format!("Locked boot store ({error:#}). Raw FAT32 inspection failed")
                    })?;
                let result = analyze(&mut std::io::Cursor::new(store.data), store.before.size)?;
                return Ok((result, store.before, "RawFAT32".into()));
            }
            // Do not mask analysis or changed-content failures by reading another version.
            let is_io = error
                .chain()
                .any(|e| e.downcast_ref::<std::io::Error>().is_some());
            let Some(device) = source.raw_device.as_ref().filter(|_| is_io) else {
                return Err(error);
            };
            if !cache.contains_key(device) {
                cache.insert(device.clone(), RawVolume::open(device)?);
            }
            let (result, before, after) = cache
                .get_mut(device)
                .expect("cached volume")
                .inspect_file(relative, analyze)
                .with_context(|| {
                    format!("File API failed ({error:#}); raw NTFS inspection failed")
                })?;
            ensure!(
                same_version(&before, &after),
                "Raw source changed during file analysis"
            );
            Ok((result, before, "RawNTFS".into()))
        }
    }
}

pub fn fingerprint(meta: &fs::Metadata) -> Fingerprint {
    fn timestamp(value: std::io::Result<SystemTime>) -> Option<String> {
        value.ok().map(|v| {
            chrono::DateTime::<chrono::Utc>::from(v)
                .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
        })
    }
    #[cfg(unix)]
    let identity = {
        use std::os::unix::fs::MetadataExt;
        Some(format!("posix:{}:{}", meta.dev(), meta.ino()))
    };
    #[cfg(not(unix))]
    let identity = None;
    Fingerprint {
        size: meta.len(),
        modified_ns: timestamp(meta.modified()),
        created_ns: timestamp(meta.created()),
        accessed_ns: timestamp(meta.accessed()),
        identity,
    }
}

pub(crate) fn different_file_ids(a: &Fingerprint, b: &Fingerprint) -> bool {
    match (&a.identity, &b.identity) {
        (Some(a), Some(b)) if a.split(':').next() == b.split(':').next() => a != b,
        _ => false, // Missing IDs and different namespaces cannot establish replacement.
    }
}

pub fn same_version(a: &Fingerprint, b: &Fingerprint) -> bool {
    fn time_eq(a: &Option<String>, b: &Option<String>) -> bool {
        match (a, b) {
            (Some(a), Some(b)) => match (
                chrono::DateTime::parse_from_rfc3339(a),
                chrono::DateTime::parse_from_rfc3339(b),
            ) {
                (Ok(a), Ok(b)) => a == b,
                _ => a == b,
            },
            _ => true, // Missing metadata is unknown, not proof of a change.
        }
    }
    a.size == b.size
        && time_eq(&a.modified_ns, &b.modified_ns)
        && time_eq(&a.created_ns, &b.created_ns)
        && !different_file_ids(a, b)
}

pub fn directory_source(root: &Path, id: &str, computer: &str) -> Result<Source> {
    scoped_directory_source(root, id, computer, false)
}

pub fn scoped_directory_source(
    root: &Path,
    id: &str,
    computer: &str,
    metadata_only: bool,
) -> Result<Source> {
    let root = crate::platform::canonicalize(root)
        .with_context(|| format!("Cannot resolve source {}", root.display()))?;
    if !root.is_dir() {
        bail!(
            "Source must be a Windows volume directory: {}",
            root.display()
        );
    }
    let mut profiles = Vec::new();
    for base in ["Users", "Windows/ServiceProfiles"] {
        if metadata_only {
            break;
        }
        let Some(parent) = find_case_path(&root, Path::new(base))? else {
            continue;
        };
        for entry in fs::read_dir(parent)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                profiles.push(entry.path());
            }
        }
    }
    for path in [
        "Windows/System32/config/systemprofile",
        "Windows/SysWOW64/config/systemprofile",
    ] {
        if metadata_only {
            break;
        }
        if let Some(path) = find_case_path(&root, Path::new(path))? {
            profiles.push(path);
        }
    }
    profiles.sort();
    profiles.dedup();
    Ok(Source {
        id: id.to_owned(),
        root,
        computer: computer.to_owned(),
        live: false,
        raw_device: None,
        image: None,
        snapshot: None,
        profile_roots: profiles,
        excluded_profiles: Vec::new(),
        metadata_only,
    })
}

/// Resolve only explicit components. Never follow a source link during planning.
pub fn find_case_path(root: &Path, relative: &Path) -> Result<Option<PathBuf>> {
    let mut current = root.to_owned();
    for part in relative.components() {
        let std::path::Component::Normal(name) = part else {
            bail!("Unsafe catalog path")
        };
        let exact = current.join(name);
        if let Ok(meta) = exact.symlink_metadata() {
            if meta.file_type().is_symlink() {
                return Ok(None);
            }
            current = exact;
            continue;
        }
        let entries = match fs::read_dir(&current) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut found = None;
        for entry in entries {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .zip(name.to_str())
                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
            {
                if entry.file_type()?.is_symlink() {
                    continue;
                }
                if found.is_some() {
                    bail!("Case-ambiguous source path: {}", exact.display());
                }
                found = Some(entry.path());
            }
        }
        let Some(next) = found else { return Ok(None) };
        current = next;
    }
    Ok(Some(current))
}

/// Check scope and reparse attributes *before* opening a directory. A
/// WalkDir filter runs after read_dir, which can contact a cloud provider
/// even when we then discard all the placeholder's children.
fn walk_selected_files(
    source: &Source,
    should_descend: impl Fn(&Path) -> bool,
    mut visit: impl FnMut(&Path, &fs::DirEntry) -> Result<()>,
) -> Result<Vec<Issue>> {
    // Raw NTFS candidates on metadata-only volumes are resolved separately.
    if source.metadata_only && source.raw_device.is_some() {
        return Ok(Vec::new());
    }
    let mut issues = Vec::new();
    let mut report = |path: &Path, status: &str, reason: String| {
        issues.push(Issue {
            source_id: source.id.clone(),
            path: path.display().to_string(),
            status: status.into(),
            reason,
        });
    };
    let mut pending = vec![source.root.clone()];
    while let Some(dir) = pending.pop() {
        // Recheck a queued directory in case it changed since enumeration.
        if dir != source.root {
            match dir.symlink_metadata() {
                Ok(meta) if meta.is_symlink() || crate::platform::is_reparse_point(&meta) => {
                    report(
                        &dir,
                        "Excluded",
                        "Skipped link or reparse directory, which may be a cloud placeholder"
                            .into(),
                    );
                    continue;
                }
                Ok(_) => {}
                Err(e) => {
                    report(&dir, "Failed", format!("Cannot inspect directory: {e}"));
                    continue;
                }
            }
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                report(&dir, "Failed", format!("Directory enumeration failed: {e}"));
                continue;
            }
        };
        for item in entries {
            let entry = match item {
                Ok(entry) => entry,
                Err(e) => {
                    report(&dir, "Failed", format!("Directory enumeration failed: {e}"));
                    continue;
                }
            };
            let path = entry.path();
            let ty = match entry.file_type() {
                Ok(ty) => ty,
                Err(e) => {
                    report(
                        &path,
                        "Failed",
                        format!("Cannot identify directory entry: {e}"),
                    );
                    continue;
                }
            };
            #[cfg(windows)]
            use std::os::windows::fs::FileTypeExt;
            #[cfg(windows)]
            let directory = ty.is_dir() || ty.is_symlink_dir();
            #[cfg(not(windows))]
            let directory = ty.is_dir();
            if directory {
                if should_descend(&path) {
                    pending.push(path);
                }
            } else if ty.is_symlink() {
                report(
                    &path,
                    "Excluded",
                    "Symbolic link traversal is disabled".into(),
                );
            } else if ty.is_file() {
                visit(&path, &entry)?;
            }
        }
    }
    Ok(issues)
}

pub fn build_plan(
    sources: Vec<Source>,
    rules: &Rules,
    only: &[String],
    memory: bool,
) -> Result<Plan> {
    build_plan_scoped(sources, rules, only, memory, None)
}

/// With an explicit policy, an empty selection means no catalogue collection.
/// Internal unscoped callers continue to use an empty selection for every ID.
pub fn build_plan_scoped(
    sources: Vec<Source>,
    rules: &Rules,
    only: &[String],
    memory: bool,
    mut policy: Option<crate::selection::Policy>,
) -> Result<Plan> {
    let only = rules.expand_selection(only);
    for id in &only {
        if !rules.catalog.artifacts.iter().any(|d| &d.id == id) {
            if id == "windows.pagefile" {
                bail!(
                    "Active pagefiles are collected alongside live RAM. Use -m or --memory on a live Windows host."
                );
            }
            bail!("Unknown artifact ID: {id}");
        }
    }
    let mut source_ids = std::collections::HashSet::new();
    for s in &sources {
        if s.id.is_empty() || !source_ids.insert(&s.id) {
            bail!("Source identifiers must be non-empty and unique");
        }
    }
    // Follow folders that configuration on the evidence moves outside the catalog paths:
    // IIS log folders in applicationHost.config and NTDS folders in the registry.
    let mut configured_issues = Vec::new();
    let mut configured = BTreeMap::new();
    let unscoped = policy.is_none() && only.is_empty();
    let selected: std::collections::HashSet<_> = only.iter().map(String::as_str).collect();
    // Read redirected locations solely for matching if they have a veto or
    // cap, even when only a different overlapping family is selected.
    let mut configured_ids = only.clone();
    if let Some(p) = &policy {
        for id in [crate::iis::FAMILY, crate::ntds::FAMILY] {
            if !selected.contains(id) && rules.has_family(id) && p.watches(id) {
                configured_ids.push(id.into());
            }
        }
    }
    let systems = match policy.as_ref() {
        Some(p)
            if configured_ids
                .iter()
                .any(|id| crate::compatibility::requirement(id).is_some())
                || !p.options.target_os.eq_ignore_ascii_case("Auto") =>
        {
            crate::compatibility::systems(&sources, &p.options.target_os)?
        }
        _ => BTreeMap::new(),
    };
    let mut iis_config_end = 0;
    if unscoped || !configured_ids.is_empty() {
        crate::iis::configured_rules(
            rules,
            &sources,
            &configured_ids,
            &mut configured,
            &mut configured_issues,
        )?;
        iis_config_end = configured_issues.len();
        crate::ntds::configured_rules(
            rules,
            &sources,
            &configured_ids,
            &systems,
            &mut configured,
            &mut configured_issues,
        )?;
    }
    if let Some(p) = &mut policy {
        p.targets = systems;
        p.attach(rules, &configured, &sources);
    }
    let mut plan = Plan {
        schema_version: SCHEMA_VERSION,
        created_utc: utc_now(),
        catalog_sha256: rules.sha256.clone(),
        sources,
        files: Vec::new(),
        coverage: Vec::new(),
        issues: configured_issues,
        iis_discovery_issues: 0,
        known_bytes: 0,
        unknown_sizes: 0,
        memory_requested: memory,
        source_volume_used_bytes: None,
        policy,
        live_acquisition: None,
        file_scan: None,
        persistence: None,
        entropy_scan: None,
        unsigned_pe: None,
    };
    let mut files: BTreeMap<(String, PathBuf, Option<String>), PlannedFile> = BTreeMap::new();
    for source in &plan.sources {
        let rules = configured.get(&source.id).unwrap_or(rules);
        let target = plan.policy.as_ref().and_then(|p| p.targets.get(&source.id));
        let enabled = |i: usize| {
            let id = rules.catalog.artifacts[i].id.as_str();
            (unscoped || selected.contains(id))
                && !plan.policy.as_ref().is_some_and(|p| p.blocked(id))
                && target.and_then(|t| t.excluded(id)).is_none()
                && (!source.metadata_only
                    || rules.catalog.artifacts[i].id.starts_with("windows.ntfs."))
        };
        let source_selection: Vec<_> = (0..rules.catalog.artifacts.len())
            .filter(|&i| enabled(i))
            .collect();
        let profiles_enabled = source_selection
            .iter()
            .any(|&i| !rules.profiles[i].is_empty());
        let mut counts = vec![0_u64; rules.catalog.artifacts.len()];
        let first_issue = plan.issues.len();
        if source_selection.is_empty() {
            // No eligible IDs. Do not touch the directory or enumerate the image.
        } else if let Some(volume) = &source.image {
            for file in volume.discover(
                source,
                rules,
                &source_selection,
                &mut counts,
                &mut plan.issues,
            )? {
                files.insert(
                    (
                        source.id.clone(),
                        file.relative_path.clone(),
                        file.stream.clone(),
                    ),
                    file,
                );
            }
        } else {
            let profile_relative = |path: &Path| -> Option<String> {
                source.profile_roots.iter().find_map(|p| {
                    path.strip_prefix(p)
                        .ok()
                        .and_then(|r| paths::relative_text(r).ok())
                })
            };
            let should_descend = |path: &Path| {
                let Ok(relative) = path.strip_prefix(&source.root) else {
                    return false;
                };
                let Ok(text) = paths::relative_text(relative) else {
                    return true;
                };
                let p = profile_relative(path);
                (profiles_enabled && source.profile_roots.iter().any(|r| r.starts_with(path)))
                    || rules.can_descend_in(&text, p.as_deref(), source_selection.iter().copied())
            };
            let issues = walk_selected_files(source, should_descend, |path, entry| {
                let relative = path.strip_prefix(&source.root)?;
                let text = match paths::relative_text(relative) {
                    Ok(p) => p,
                    Err(e) => {
                        plan.issues.push(Issue {
                            source_id: source.id.clone(),
                            path: path.display().to_string(),
                            status: "Unsupported".into(),
                            reason: e.to_string(),
                        });
                        return Ok(());
                    }
                };
                let profile = profile_relative(path);
                let indexes =
                    rules.matching_in(&text, profile.as_deref(), source_selection.iter().copied());
                if indexes.is_empty() {
                    return Ok(());
                }
                let (meta, app_exec_link) = match entry.metadata() {
                    Ok(m) => (
                        Some(fingerprint(&m)),
                        crate::platform::is_app_exec_link(path, &m),
                    ),
                    Err(e) => {
                        plan.issues.push(Issue {
                            source_id: source.id.clone(),
                            path: text.clone(),
                            status: "Failed".into(),
                            reason: format!("Cannot stat discovered file: {e}"),
                        });
                        (None, false)
                    }
                };
                let key = (source.id.clone(), relative.to_owned(), None);
                let ids: Vec<_> = indexes
                    .iter()
                    .map(|&i| {
                        counts[i] += 1;
                        rules.catalog.artifacts[i].id.clone()
                    })
                    .collect();
                // Rapidly rotating files can reuse the same name. Record their
                // IDs during planning so a reuse is visible even in directory
                // output. Failure here must not prevent a later acquisition.
                #[cfg(windows)]
                let meta = if source.is_live_read()
                    && crate::ordering::rotating_file(&text, &ids, meta.as_ref())
                {
                    crate::platform::open_source_attributes(path, &source.root)
                        .and_then(|file| {
                            let mut fp = fingerprint(&file.metadata()?);
                            fp.identity = Some(crate::metadata::file_identity(&file)?);
                            Ok(fp)
                        })
                        .ok()
                        .or(meta)
                } else {
                    meta
                };
                files.insert(
                    key,
                    PlannedFile {
                        id: uuid::Uuid::new_v4().to_string(),
                        source_id: source.id.clone(),
                        source_path: path.to_owned(),
                        relative_path: relative.to_owned(),
                        stream: None,
                        artifacts: ids,
                        before: meta,
                        app_exec_link,
                        max_bytes: None,
                        expected_sha256: None,
                    },
                );
                Ok(())
            })?;
            plan.issues.extend(issues);
            // Files are sorted by the plan's BTreeMap. Keep issue order stable too.
            plan.issues[first_issue..].sort_by(|a, b| a.path.cmp(&b.path));
            if source.raw_device.is_some() {
                for (i, d) in rules
                    .catalog
                    .artifacts
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| enabled(*i))
                {
                    for raw in &d.raw_paths {
                        let (base, stream) = raw
                            .rsplit_once(':')
                            .map(|(b, s)| (b, Some(s.to_owned())))
                            .unwrap_or((raw.as_str(), None));
                        if rules.disk_path_excluded(base) || rules.excluded_by_definition(i, base) {
                            continue;
                        }
                        let relative = PathBuf::from(base);
                        let key = (source.id.clone(), relative.clone(), stream.clone());
                        if let Some(existing) = files.get_mut(&key) {
                            if !existing.artifacts.contains(&d.id) {
                                existing.artifacts.push(d.id.clone());
                                counts[i] += 1;
                            }
                            continue;
                        }
                        // Raw-only paths are resolved during acquisition, including legitimate absence.
                        files.insert(
                            key,
                            PlannedFile {
                                id: uuid::Uuid::new_v4().to_string(),
                                source_id: source.id.clone(),
                                source_path: source.root.join(&relative),
                                relative_path: relative,
                                stream,
                                artifacts: vec![d.id.clone()],
                                before: None,
                                app_exec_link: false,
                                max_bytes: None,
                                expected_sha256: None,
                            },
                        );
                        counts[i] += 1;
                    }
                }
            }
        }
        // Attribute gaps before discarding the configured log folders. A
        // failure in another family must not turn a complete IIS scan partial.
        if let Some(&iis) = source_selection
            .iter()
            .find(|&&i| rules.catalog.artifacts[i].id == crate::iis::FAMILY)
        {
            let failed = |i: &&Issue| matches!(i.status.as_str(), "Failed" | "Unsupported");
            plan.iis_discovery_issues += plan.issues[..iis_config_end]
                .iter()
                .filter(failed)
                .filter(|i| i.source_id == source.id)
                .count();
            plan.iis_discovery_issues += plan.issues[first_issue..]
                .iter()
                .filter(failed)
                .filter(|i| {
                    // Directory walks use absolute paths, image walks use relative paths.
                    let path = Path::new(&i.path);
                    let relative = path.strip_prefix(&source.root).unwrap_or(path);
                    let text = relative.to_string_lossy().replace('\\', "/");
                    !crate::sigma_scan::non_web_tree(Path::new(&text))
                        && rules.files[iis]
                            .iter()
                            .any(|p| p.can_descend(&text) || p.matches(&text))
                })
                .count();
        }
        let enumeration_incomplete = plan.issues.iter().any(|i| {
            i.source_id == source.id && (i.status == "Failed" || i.status == "Unsupported")
        });
        for (i, d) in rules.catalog.artifacts.iter().enumerate() {
            let os_reason;
            let (status, reason) = if plan.policy.as_ref().is_some_and(|p| p.blocked(&d.id)) {
                ("Excluded", "Excluded by collection policy")
            } else if selected.contains(d.id.as_str())
                && let Some(t) = target
                && let Some(required) = t.excluded(&d.id)
            {
                os_reason = format!("Requires {required}. Source: {}", t.description());
                ("Excluded", os_reason.as_str())
            } else if !enabled(i) {
                (
                    "Excluded",
                    if source.metadata_only {
                        "Source has metadata-only scope: NTFS metadata families only (also subject to artifact selection)"
                    } else {
                        "Artifact selection explicitly narrowed scope"
                    },
                )
            } else if counts[i] > 0 {
                (
                    "Planned",
                    "Discovered files or raw metadata candidates; acquisition outcome is separate",
                )
            } else if enumeration_incomplete {
                (
                    "Unknown",
                    "Enumeration was incomplete; absence is not established",
                )
            } else {
                (
                    "NotPresent",
                    "No files matched in successfully enumerated locations; see discovery errors",
                )
            };
            plan.coverage.push(Coverage {
                source_id: source.id.clone(),
                artifact_id: d.id.clone(),
                discovered: counts[i],
                status: status.into(),
                reason: reason.into(),
            });
        }
    }
    plan.files = files.into_values().collect();
    for file in &plan.files {
        if let Some(meta) = &file.before {
            plan.known_bytes = plan
                .known_bytes
                .checked_add(meta.size)
                .context("Planned size exceeds u64")?;
        } else {
            plan.unknown_sizes += 1;
        }
    }
    Ok(plan)
}
