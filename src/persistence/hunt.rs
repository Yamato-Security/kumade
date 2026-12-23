// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//! Run the persistence engine against Kumade sources. Discovery finds the engine's
//! inputs (`artifacts/persistence.yaml`) like `collect` finds artifacts, and they are
//! copied into a private stage in Kumade's drive layout, through raw NTFS when Windows
//! locks them. Programs and scripts that persistence entries start stay where they are
//! (or as their collected copies); the engine reads them in place for hashes and
//! signatures, and Windows catalogs establish the signers of built-in programs.

use super::engine::{
    Coverage, Finding, Scan, checks, context::Context, file_checks, profile::Profile, resolver,
    timeline,
};
use super::wmi;
use crate::{
    catalog::{Catalog, Definition, Rules},
    collect,
    discovery::{self, CopyInput},
    model::{Fingerprint, Issue, PlannedFile, Source},
    paths,
    raw::RawVolume,
};
use anyhow::{Context as _, Result};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

pub(crate) const INPUTS: &str = include_str!("../../artifacts/persistence.yaml");
const CATALOGS: &str = "persistence.catalogs";
const EVENT_LOGS: &str = "persistence.eventlogs";
const TARGETS: &str = "persistence.targets";
const MIB: u64 = 1024 * 1024;
/// Larger or unknown-size targets are streamed into SHA-256 without staging.
const MAX_TARGET_COPY: u64 = 512 * MIB;
const WMI_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
/// Event logs only date changes; a larger log is left out of the stage.
const MAX_EVENT_LOG: u64 = 512 * MIB;
/// File checks whose finding is the persistence file itself (a startup shortcut, a
/// profile script, a task definition, …). Hives, the WMI repository and the BITS
/// queue are inputs rather than payloads.
const PAYLOAD_FILE_CHECKS: &[&str] = &[
    "start_menu_com",
    "gp_scripts",
    "sysvol_scripts",
    "aspnet_command_page",
    "scheduled_task_files",
    "accessibility_tools",
    "power_automate",
    "powershell_profiles",
    "windows_terminal",
    "error_handler_cmd",
    "startup_folder",
    "shell_folders_startup",
    "office_templates",
    "outlook_vba",
];

pub(crate) type Copies = HashMap<(String, PathBuf), CopyInput>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum)]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub(crate) fn of(label: &str) -> Self {
        match label {
            "INFO" => Self::Info,
            "LOW" => Self::Low,
            "HIGH" => Self::High,
            _ => Self::Medium,
        }
    }
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Settings {
    pub profile: Option<PathBuf>,
    pub timeline: bool,
    pub wmi_query: bool,
}

/// A file on a source that a persistence entry is or starts.
#[derive(Clone, Debug)]
pub(crate) struct Payload {
    pub source_id: String,
    pub relative: PathBuf,
    pub before: Option<Fingerprint>,
    pub sha256: String,
    pub severity: Severity,
    pub checks: BTreeSet<String>,
}

#[derive(Default)]
pub(crate) struct Hunt {
    pub computer: String,
    pub findings: Vec<Finding>,
    pub coverage: Vec<Coverage>,
    pub wmi: Option<wmi::Inventory>,
    pub payloads: Vec<Payload>,
    pub issues: Vec<Issue>,
    pub inputs: u64,
    pub catalogs: u64,
}

impl Hunt {
    pub(crate) fn wmi_persistence(&self) -> bool {
        self.wmi
            .as_ref()
            .is_some_and(wmi::Inventory::has_persistence)
            || self.findings.iter().any(|f| {
                f.check_id == "wmi_event_subscription" && Severity::of(&f.severity) > Severity::Info
            })
    }
}

/// Where one source appears in the stage, and how its paths are shown.
struct Volume {
    letter: char,
    display: String,
}

fn drive_letter(path: &Path) -> Option<char> {
    let text = path.to_string_lossy();
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    let bytes = text.as_bytes();
    (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        .then(|| (bytes[0] as char).to_ascii_uppercase())
}

/// Each source's drive letter in the stage: the volume's own letter on a live or VSS
/// source, a single-letter source label (`-d .../C`), else the next free letter.
fn volumes(sources: &[Source]) -> Vec<Volume> {
    let mut used = BTreeSet::new();
    let mut letters: Vec<Option<char>> = sources
        .iter()
        .map(|source| {
            let letter = if source.live || source.snapshot.is_some() {
                drive_letter(source.live_root())
            } else {
                let id = source.id.as_bytes();
                (id.len() == 1 && id[0].is_ascii_alphabetic())
                    .then(|| (id[0] as char).to_ascii_uppercase())
            };
            letter.filter(|l| used.insert(*l))
        })
        .collect();
    for letter in &mut letters {
        if letter.is_none() {
            let free = ('C'..='Z')
                .chain(['A', 'B'])
                .find(|l| !used.contains(l))
                .unwrap_or('Z');
            used.insert(free);
            *letter = Some(free);
        }
    }
    sources
        .iter()
        .zip(letters)
        .map(|(source, letter)| {
            let letter = letter.expect("assigned letter");
            let display = if source.live || source.snapshot.is_some() {
                format!("{letter}:\\")
            } else if source.image.is_some() {
                format!("{}:", source.id)
            } else {
                let mut root = paths::source_label(&source.root).into_owned();
                if !root.ends_with(std::path::MAIN_SEPARATOR) {
                    root.push(std::path::MAIN_SEPARATOR);
                }
                root
            };
            Volume { letter, display }
        })
        .collect()
}

fn read_into(
    source: &Source,
    item: &PlannedFile,
    copy: Option<&CopyInput>,
    destination: &Path,
    cache: &mut HashMap<PathBuf, RawVolume>,
) -> Result<()> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Some(copy) = copy {
        if fs::hard_link(&copy.path, destination).is_err() {
            fs::copy(&copy.path, destination)
                .with_context(|| format!("Cannot copy {}", copy.path.display()))?;
        }
        return Ok(());
    }
    let mut out = File::create_new(destination)?;
    let mut record = crate::pagefile::failure(&source.computer, String::new());
    collect::copy_source(source, item, cache, false, &mut record, &mut out, |_, _| {
        Ok(())
    })?;
    out.sync_all()?;
    Ok(())
}

#[derive(Default)]
struct HashSink {
    hash: Sha256,
    bytes: u64,
}

impl std::io::Write for HashSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.hash.update(buf);
        self.bytes += buf.len() as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn stream_hash(
    source: &Source,
    item: &PlannedFile,
    cache: &mut HashMap<PathBuf, RawVolume>,
) -> Result<(u64, String)> {
    let mut out = HashSink::default();
    let mut record = crate::pagefile::failure(&source.computer, String::new());
    collect::copy_source(source, item, cache, false, &mut record, &mut out, |_, _| {
        Ok(())
    })?;
    Ok((out.bytes, crate::model::hex(&out.hash.finalize())))
}

fn read_catalog(source: &Source, item: &PlannedFile, copy: Option<&CopyInput>) -> Result<Vec<u8>> {
    if let Some(copy) = copy {
        return Ok(resolver::CatalogIndex::read_file(&copy.path)?);
    }
    if let Some(image) = &source.image {
        let size = item.before.as_ref().context("Missing catalog size")?.size;
        anyhow::ensure!(
            size <= resolver::MAX_CERTIFICATE_BYTES,
            "Catalog exceeds 16 MiB"
        );
        // ImageVolume::copy verifies the recorded stream length before and after reading.
        let mut bytes = Vec::with_capacity(size as usize);
        image.copy(item, &mut bytes)?;
        return Ok(bytes);
    }
    Ok(resolver::CatalogIndex::read_file(&item.source_path)?)
}

fn issue(source_id: &str, relative: &Path, reason: String) -> Issue {
    Issue {
        source_id: source_id.into(),
        path: paths::relative_text(relative)
            .unwrap_or_else(|_| paths::source_label(relative).into_owned()),
        status: "Failed".into(),
        reason,
    }
}

/// Escape glob syntax so that a referenced path matches only itself.
fn literal_pattern(relative: &str) -> Option<String> {
    if relative.is_empty()
        || relative.contains(['\\', ':'])
        || relative.split('/').any(|p| p.is_empty() || p == "..")
    {
        return None;
    }
    Some(globset::escape(relative))
}

fn catalog_rules(id: &str, name: &str, patterns: Vec<String>) -> Result<Rules> {
    let catalog = Catalog {
        schema_version: 1,
        artifacts: vec![Definition {
            id: id.into(),
            name: name.into(),
            category: "Persistence".into(),
            patterns,
            exclude_patterns: Vec::new(),
            profile_roots: Vec::new(),
            profile_patterns: Vec::new(),
            raw_paths: Vec::new(),
        }],
    };
    Rules::load(&serde_yaml_ng::to_string(&catalog)?)
}

fn run_checks(ctx: &Context, definitions: &[checks::CheckDefinition]) -> Scan {
    // As in Juntei: registry checks, then file checks, each independently.
    let is_file = |d: &&checks::CheckDefinition| checks::FILE_CHECKS.contains(&d.id.as_str());
    let ordered: Vec<_> = definitions
        .iter()
        .filter(|d| !is_file(d))
        .chain(definitions.iter().filter(is_file))
        .collect();
    let scans: Vec<_> = ordered
        .par_iter()
        .map(|definition| {
            let definitions = std::slice::from_ref(*definition);
            if checks::FILE_CHECKS.contains(&definition.id.as_str()) {
                file_checks::run(ctx, definitions)
            } else {
                checks::run_definitions(ctx, definitions)
            }
        })
        .collect();
    let mut result = Scan::default();
    for mut scan in scans {
        result.findings.append(&mut scan.findings);
        result.coverage.append(&mut scan.coverage);
    }
    result
}

fn enriched(ctx: &Context, profile: &Profile, raw: &[Finding]) -> Vec<Finding> {
    let mut findings = raw.to_vec();
    findings.par_iter_mut().for_each(|finding| {
        finding.computer.clone_from(&ctx.computer);
        resolver::enrich(ctx, finding);
        profile.classify(finding);
    });
    findings
}

/// The volume and paths a resolver lookup tries for a target it did not find.
fn target_candidates(ctx: &Context, target: &str) -> Vec<(char, String)> {
    use super::engine::context::{explicit_drive, normalize_windows};
    let Ok(normalized) = normalize_windows(target) else {
        return Vec::new();
    };
    let volume = match explicit_drive(target) {
        Some(drive) => match ctx.captured_drive(drive) {
            Some(volume) => volume,
            None => return Vec::new(),
        },
        None => ctx.system_drive(),
    };
    if normalized.contains('/') {
        vec![(volume, normalized)]
    } else {
        vec![
            (volume, format!("Windows/System32/{normalized}")),
            (volume, format!("Windows/{normalized}")),
        ]
    }
}

/// Hunt persistence on the sources of one computer. `work` is a new private directory
/// on the destination; the caller removes it.
pub(crate) fn hunt(
    sources: &[Source],
    settings: &Settings,
    copies: &Copies,
    work: &Path,
) -> Result<Hunt> {
    // Historical snapshots are earlier states of the same volumes, not other drives.
    let sources: Vec<Source> = sources
        .iter()
        .filter(|s| {
            !s.metadata_only
                && !s
                    .snapshot
                    .as_ref()
                    .is_some_and(|v| v.owned_by_collector == Some(false))
        })
        .cloned()
        .collect();
    let volumes = volumes(&sources);
    let letter_of = |id: &str| {
        sources
            .iter()
            .position(|s| s.id == id)
            .map(|i| volumes[i].letter)
    };
    let mut hunt = Hunt::default();
    let rules = Rules::load(INPUTS)?;
    let timeline = settings.timeline;
    let families: Vec<String> = rules
        .catalog
        .artifacts
        .iter()
        .map(|a| a.id.clone())
        .filter(|id| id != CATALOGS && (timeline || id != EVENT_LOGS))
        .collect();
    let plan = discovery::build_plan(sources.clone(), &rules, &families, false)?;
    hunt.issues
        .extend(plan.issues.iter().cloned().map(|mut issue| {
            issue.reason = format!("Persistence input discovery: {}", issue.reason);
            issue
        }));

    // Stage the inputs.
    let stage = work.join("stage");
    fs::create_dir_all(&stage)?;
    let oversized_page = |f: &PlannedFile| {
        f.artifacts.iter().any(|id| id == "persistence.aspnet")
            && f.before.as_ref().is_none_or(|b| b.size > 2 * MIB)
    };
    let skipped_pages = plan.files.iter().filter(|f| oversized_page(f)).count();
    let large_log = |f: &PlannedFile| {
        f.artifacts.iter().all(|a| a == EVENT_LOGS)
            && f.before.as_ref().is_some_and(|b| b.size > MAX_EVENT_LOG)
    };
    for item in plan.files.iter().filter(|f| large_log(f)) {
        hunt.coverage.push(Coverage::new(
            "timestamp_correlation",
            "partial",
            format!(
                "Event log {} is larger than {} MiB and was not read",
                paths::source_label(&item.source_path),
                MAX_EVENT_LOG / MIB
            ),
        ));
    }
    let staged: Vec<_> = plan
        .files
        .par_iter()
        .filter(|f| f.stream.is_none() && !f.app_exec_link && !large_log(f) && !oversized_page(f))
        .map_init(HashMap::new, |cache, item| {
            let index = sources
                .iter()
                .position(|s| s.id == item.source_id)
                .expect("planned source");
            let destination = stage
                .join(volumes[index].letter.to_string())
                .join(&item.relative_path);
            let copy = copies.get(&(item.source_id.clone(), item.relative_path.clone()));
            let result = read_into(&sources[index], item, copy, &destination, cache);
            (item, destination, result)
        })
        .collect();
    let mut inputs: HashMap<PathBuf, (String, PathBuf, Option<Fingerprint>)> = HashMap::new();
    for (item, destination, result) in staged {
        match result {
            Ok(()) => {
                hunt.inputs += 1;
                inputs.insert(
                    destination,
                    (
                        item.source_id.clone(),
                        item.relative_path.clone(),
                        item.before.clone(),
                    ),
                );
            }
            Err(e) => {
                let _ = fs::remove_file(&destination);
                hunt.issues.push(issue(
                    &item.source_id,
                    &item.relative_path,
                    format!("Persistence input could not be read: {e:#}"),
                ));
            }
        }
    }
    let computer = sources
        .first()
        .map(|s| s.computer.clone())
        .unwrap_or_default();
    if !computer.is_empty() {
        crate::collect::write_json_new(
            &stage.join("client_info.json"),
            &serde_json::json!({ "hostname": computer }),
        )?;
    }
    let mut ctx = Context::open(&stage, false).map_err(anyhow::Error::msg)?;
    // Inventory paths are canonical; map them back to the source spellings.
    let canonical_stage = fs::canonicalize(&stage)?;
    let inputs: HashMap<PathBuf, _> = inputs
        .into_iter()
        .filter_map(|(path, value)| {
            let relative = path.strip_prefix(&stage).ok()?;
            Some((canonical_stage.join(relative), value))
        })
        .collect();
    hunt.computer.clone_from(&ctx.computer);

    // Stream the signing catalog inventory into one index. Image paths are logical
    // and cannot be opened as files on the examiner's machine.
    let catalog_plan = discovery::build_plan(sources.clone(), &rules, &[CATALOGS.into()], false)?;
    let mut catalogs = resolver::CatalogIndex::default();
    hunt.issues.extend(
        catalog_plan
            .issues
            .into_iter()
            .filter(|i| i.status != "Excluded"),
    );
    for item in catalog_plan.files.iter().filter(|f| f.stream.is_none()) {
        let source = sources
            .iter()
            .find(|s| s.id == item.source_id)
            .context("Unknown catalog source")?;
        let copy = copies.get(&(item.source_id.clone(), item.relative_path.clone()));
        match read_catalog(source, item, copy) {
            Ok(bytes) => {
                catalogs.add(Some(&bytes));
                hunt.catalogs += 1;
            }
            Err(e) => {
                catalogs.add(None);
                hunt.issues.push(issue(
                    &item.source_id,
                    &item.relative_path,
                    format!("Cannot read signing catalog: {e:#}"),
                ));
            }
        }
    }
    ctx.catalogs
        .set(catalogs)
        .map_err(|_| anyhow::anyhow!("Catalog index already initialized"))?;

    let definitions = checks::catalogue();
    let profile =
        Profile::load(settings.profile.as_deref(), definitions).map_err(anyhow::Error::msg)?;
    let enabled: Vec<_> = definitions
        .iter()
        .filter(|d| profile.enabled(&d.id))
        .cloned()
        .collect();
    let Scan {
        findings: mut raw,
        coverage: mut host_coverage,
    } = run_checks(&ctx, &enabled);
    if skipped_pages > 0
        && let Some(row) = host_coverage
            .iter_mut()
            .find(|row| row.check_id == "aspnet_command_page")
    {
        if row.status != "failed" {
            row.status = "partial".into();
        }
        row.detail.push_str(&format!(
            ". Skipped {skipped_pages} ASP.NET inputs of unknown size or larger than 2 MiB"
        ));
    }
    for definition in definitions.iter().filter(|d| !profile.enabled(&d.id)) {
        host_coverage.push(Coverage::new(
            &definition.id,
            "disabled",
            "Disabled by the selected profile",
        ));
    }

    // The running WMI service holds the complete subscriptions.
    let live_findings = raw.len();
    if settings.wmi_query
        && cfg!(windows)
        && sources.iter().any(|s| s.live)
        && let Some(check) = enabled.iter().find(|d| d.id == "wmi_event_subscription")
    {
        match wmi::query(WMI_TIMEOUT) {
            Ok(inventory) => {
                raw.extend(inventory.findings(check, &ctx.computer));
                let mut detail = format!(
                    "{} WMI objects in {} namespaces, {} query error(s)",
                    inventory.objects.len(),
                    inventory.namespaces,
                    inventory.errors.len()
                );
                if !inventory.complete {
                    detail.push_str(". Query ended before completion");
                }
                if let Some((namespace, class, message)) = inventory.errors.first() {
                    detail.push_str(&format!(". {namespace} {class} {message}"));
                }
                let mut row = Coverage::new(
                    "wmi_live_query",
                    if !inventory.complete {
                        "failed"
                    } else if inventory.errors.is_empty() {
                        "complete"
                    } else {
                        "partial"
                    },
                    detail,
                );
                row.input_error = !inventory.errors.is_empty();
                row.computer.clone_from(&ctx.computer);
                host_coverage.push(row);
                hunt.wmi = Some(inventory);
            }
            Err(e) => {
                let mut row = Coverage::new("wmi_live_query", "failed", format!("{e:#}"));
                row.computer.clone_from(&ctx.computer);
                host_coverage.push(row);
            }
        }
    }

    // First pass: which started programs did the stage not contain?
    let first = enriched(&ctx, &profile, &raw);
    let mut wanted: BTreeMap<(char, String), ()> = BTreeMap::new();
    for finding in &first {
        if finding.resolution_status == "not_collected" && !finding.resolved_target.is_empty() {
            for candidate in target_candidates(&ctx, &finding.resolved_target) {
                wanted.insert((candidate.0, candidate.1.to_lowercase()), ());
            }
        }
    }
    let mut externals: HashMap<PathBuf, (String, PathBuf, Option<Fingerprint>)> = HashMap::new();
    let patterns: BTreeSet<String> = wanted
        .keys()
        .filter_map(|(_, path)| literal_pattern(path))
        .collect();
    if !patterns.is_empty() {
        let target_rules = catalog_rules(
            TARGETS,
            "Files that persistence entries start",
            patterns.into_iter().collect(),
        )?;
        let targets = discovery::build_plan(sources.clone(), &target_rules, &[], false)?;
        hunt.issues.extend(
            targets
                .issues
                .into_iter()
                .filter(|i| i.status != "Excluded"),
        );
        let copied = work.join("targets");
        let mut cache = HashMap::new();
        for item in targets.files.iter().filter(|f| f.stream.is_none()) {
            let (Some(letter), Ok(logical)) = (
                letter_of(&item.source_id),
                paths::relative_text(&item.relative_path),
            ) else {
                continue;
            };
            if !wanted.contains_key(&(letter, logical.to_lowercase())) {
                continue;
            }
            let index = sources
                .iter()
                .position(|s| s.id == item.source_id)
                .expect("planned source");
            let source = &sources[index];
            let copy = copies.get(&(item.source_id.clone(), item.relative_path.clone()));
            let mut streamed = None;
            let physical = if let Some(copy) = copy {
                copy.path.clone()
            } else if source.image.is_none() && File::open(&item.source_path).is_ok() {
                item.source_path.clone()
            } else if item
                .before
                .as_ref()
                .is_some_and(|b| b.size <= MAX_TARGET_COPY)
            {
                let destination = copied.join(letter.to_string()).join(&item.relative_path);
                match read_into(source, item, None, &destination, &mut cache) {
                    Ok(()) => destination,
                    Err(e) => {
                        let _ = fs::remove_file(&destination);
                        hunt.issues.push(issue(
                            &item.source_id,
                            &item.relative_path,
                            format!("Program started by persistence could not be read: {e:#}"),
                        ));
                        continue;
                    }
                }
            } else {
                match stream_hash(source, item, &mut cache) {
                    Ok(result) => {
                        streamed = Some(result);
                        item.source_path.clone()
                    }
                    Err(e) => {
                        hunt.issues.push(issue(
                            &item.source_id,
                            &item.relative_path,
                            format!("Cannot stream persistence target: {e:#}"),
                        ));
                        continue;
                    }
                }
            };
            match ctx.add_external(&logical, &physical, letter, streamed) {
                Ok(canonical) => {
                    externals.insert(
                        canonical,
                        (
                            item.source_id.clone(),
                            item.relative_path.clone(),
                            item.before.clone(),
                        ),
                    );
                }
                Err(e) => hunt.issues.push(issue(
                    &item.source_id,
                    &item.relative_path,
                    format!("Cannot register persistence target: {e}"),
                )),
            }
        }
    }

    // Second pass with the started programs available.
    let mut findings = enriched(&ctx, &profile, &raw);
    if timeline {
        for detail in timeline::enrich(&ctx, &mut findings, None) {
            let mut row = Coverage::new("timestamp_correlation", "partial", detail);
            row.computer.clone_from(&ctx.computer);
            hunt.coverage.push(row);
        }
    }
    for finding in findings.iter_mut().skip(live_findings) {
        // The live query has no change times.
        finding.last_change.clear();
        finding.change_source.clear();
        finding.change_evidence = "NOT_APPLICABLE".into();
    }
    for row in &mut host_coverage {
        row.computer.clone_from(&ctx.computer);
    }
    for (status, detail) in ctx
        .issues
        .iter()
        .map(|d| ("failed", d))
        .chain(ctx.notices.iter().map(|d| ("partial", d)))
    {
        let mut row = Coverage::new("context", status, detail);
        row.computer.clone_from(&ctx.computer);
        host_coverage.push(row);
    }
    hunt.coverage.splice(0..0, host_coverage);

    // The files that entries are or start, located on their sources.
    let mut payloads: BTreeMap<(String, PathBuf), Payload> = BTreeMap::new();
    let mut add =
        |found: &(String, PathBuf, Option<Fingerprint>), sha256: &str, finding: &Finding| {
            let payload = payloads
                .entry((found.0.clone(), found.1.clone()))
                .or_insert_with(|| Payload {
                    source_id: found.0.clone(),
                    relative: found.1.clone(),
                    before: found.2.clone(),
                    sha256: sha256.to_string(),
                    severity: Severity::Info,
                    checks: BTreeSet::new(),
                });
            payload.severity = payload.severity.max(Severity::of(&finding.severity));
            payload.checks.insert(finding.check_id.clone());
            if payload.sha256.is_empty() {
                payload.sha256 = sha256.to_string();
            }
        };
    let mut targets = Vec::with_capacity(findings.len());
    for finding in &mut findings {
        let target = if finding.resolution_status == "collected"
            && let super::engine::context::Resolution::Found(file) =
                ctx.resolve(&finding.resolved_target)
            && let Some(found) = externals
                .get(&file.physical)
                .or_else(|| inputs.get(&file.physical))
        {
            finding.target_source_id.clone_from(&found.0);
            Some(found)
        } else {
            None
        };
        super::triage::assess(finding, settings.profile.is_none());
        targets.push(target);
    }
    super::triage::corroborate_mechanisms(&mut findings);
    for (finding, target) in findings.iter().zip(targets) {
        if let Some(found) = target {
            add(found, &finding.sha256, finding);
        }
        if PAYLOAD_FILE_CHECKS.contains(&finding.check_id.as_str())
            && let Some(found) = inputs.get(Path::new(&finding.source_file))
        {
            add(found, "", finding);
        }
    }
    hunt.payloads = payloads.into_values().collect();

    // Show source paths instead of the stage.
    let replacements: Vec<(String, String)> = volumes
        .iter()
        .map(|v| {
            let mut prefix = canonical_stage
                .join(v.letter.to_string())
                .to_string_lossy()
                .into_owned();
            prefix.push(std::path::MAIN_SEPARATOR);
            (prefix, v.display.clone())
        })
        .collect();
    let rewrite = |text: &mut String| {
        for (stage, display) in &replacements {
            if text.contains(stage.as_str()) {
                *text = text.replace(stage.as_str(), display);
            }
        }
        let stage_root = canonical_stage.to_string_lossy();
        if text.contains(stage_root.as_ref()) {
            *text = text.replace(stage_root.as_ref(), "<stage>");
        }
    };
    for finding in &mut findings {
        rewrite(&mut finding.source_file);
        rewrite(&mut finding.change_source);
        rewrite(&mut finding.description);
    }
    for row in &mut hunt.coverage {
        rewrite(&mut row.detail);
    }
    findings.sort_by(|a, b| {
        a.computer
            .cmp(&b.computer)
            .then_with(|| a.check_id.cmp(&b.check_id))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.value.cmp(&b.value))
    });
    findings.dedup_by(|a, b| {
        a.computer == b.computer
            && a.check_id == b.check_id
            && a.path == b.path
            && a.value == b.value
            && a.source_file == b.source_file
    });
    hunt.findings = findings;
    Ok(hunt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_patterns_escape_glob_syntax_and_reject_unsafe_paths() {
        assert_eq!(
            literal_pattern("Program Files/A [1]/b*.exe").unwrap(),
            "Program Files/A [[]1[]]/b[*].exe"
        );
        assert!(literal_pattern("a/../b").is_none());
        assert!(literal_pattern("a/b:stream").is_none());
        let rules =
            catalog_rules(TARGETS, "t", vec![literal_pattern("x/{y}.exe").unwrap()]).unwrap();
        assert!(rules.files[0][0].matches("x/{y}.exe"));
        assert!(!rules.files[0][0].matches("x/y.exe"));
    }

    #[test]
    fn a_streamed_target_supplies_its_hash_without_opening_a_staged_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("C");
        let relative = "ProgramData/sample.exe";
        fs::create_dir_all(root.join("ProgramData")).unwrap();
        fs::write(root.join(relative), b"test program").unwrap();
        let source = discovery::directory_source(
            &crate::platform::canonicalize(&root).unwrap(),
            "C",
            "TEST",
        )
        .unwrap();
        let rules = catalog_rules(TARGETS, "t", vec![relative.into()]).unwrap();
        let mut plan = discovery::build_plan(vec![source.clone()], &rules, &[], false).unwrap();
        let target = &mut plan.files[0];
        target.before = None;
        let streamed = stream_hash(&source, target, &mut HashMap::new()).unwrap();
        assert_eq!(streamed, (12, crate::model::sha256(b"test program")));
        let stage = dir.path().join("stage");
        fs::create_dir(&stage).unwrap();
        let mut ctx = Context::open(&stage, true).unwrap();
        ctx.add_external(relative, &stage.join("virtual"), 'C', Some(streamed))
            .unwrap();
        let mut finding = Finding::new("run_keys", "", "", "", r"C:\ProgramData\sample.exe", "");
        resolver::enrich(&ctx, &mut finding);
        assert_eq!(finding.resolution_status, "collected");
        assert_eq!(finding.signer_status, "streamed_hash_only");
        assert_eq!(finding.sha256, crate::model::sha256(b"test program"));
        assert!(!stage.join("virtual").exists());
    }

    #[test]
    fn live_and_offline_volumes_keep_their_letters_and_others_take_free_ones() {
        let mut c = discovery::directory_source(Path::new("/"), "C", "HOST").unwrap();
        c.live = false;
        let other = discovery::directory_source(Path::new("/"), "mnt", "HOST").unwrap();
        let assigned = volumes(&[other.clone(), c]);
        assert_eq!(assigned[0].letter, 'D');
        assert_eq!(assigned[1].letter, 'C');
        assert_eq!(drive_letter(Path::new(r"\\?\E:\")), Some('E'));
        assert_eq!(drive_letter(Path::new("/mnt")), None);
    }
}
