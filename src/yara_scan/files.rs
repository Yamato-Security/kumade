// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//! Standalone file hunting and the late file-selection pass of collection.
use super::{Format, MAX_SAMPLES, Prepared, RuleSet, compile_rules, rule_metadata};
use crate::{
    collect,
    discovery::{self, CopyInput},
    model::{self, Fingerprint, Issue, Plan, Source, SourceDiscovery},
    paths, platform,
    raw::{RawVolume, ReadSeek},
    ui, yara_rules,
};
use anyhow::{Context, Result, ensure};
use boreal::{Scanner, scanner::ScanParams};
use clap::Args;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};

#[path = "file_report.rs"]
mod report;
#[cfg(test)]
#[path = "file_tests.rs"]
mod tests;

pub const ARTIFACT: &str = "windows.files.yara";
pub const REPORT_FILES: [&str; 2] = ["YaraFileDetections.csv", "YaraFileSummary.json"];
pub const DEFAULT_MAX_MIB: u64 = 256;
const MIB: u64 = 1024 * 1024;
type Copies = HashMap<(String, PathBuf), CopyInput>;

#[derive(Args, Debug)]
#[command(group(clap::ArgGroup::new("path_input").args(["file","directory"])))]
pub struct Options {
    /// Run without stdout and wait for completion
    #[arg(short = 'b', long)]
    pub background: bool,
    /// Suppress progress and routine messages
    #[arg(short, long)]
    pub quiet: bool,
    /// Scan a directory recursively
    #[arg(help_heading="Input",long,short='d',value_name="DIR",conflicts_with_all=["volumes","include_recovery_partitions"])]
    pub directory: Option<PathBuf>,
    /// Scan one regular file
    #[arg(help_heading="Input",long,short='f',value_name="FILE",conflicts_with_all=["volumes","include_recovery_partitions"])]
    pub file: Option<PathBuf>,
    /// Select a live Windows volume such as C: (repeatable, default: local fixed volumes)
    #[cfg_attr(not(windows), arg(hide = true))]
    #[arg(
        help_heading = "Input",
        short = 'D',
        long = "volume",
        value_name = "VOLUME"
    )]
    pub volumes: Vec<String>,
    /// Include Windows recovery partitions in live discovery
    #[cfg_attr(not(windows), arg(hide = true))]
    #[arg(help_heading = "Input", long)]
    pub include_recovery_partitions: bool,
    /// Identify the computer for an explicit file or directory
    #[arg(help_heading = "Input", short = 'c', long, requires = "path_input")]
    pub computer: Option<String>,
    /// Permit writing reports on a live volume being scanned
    #[cfg_attr(not(windows), arg(hide = true))]
    #[arg(
        help_heading = "Output",
        short = 'X',
        long,
        conflicts_with = "path_input"
    )]
    pub allow_same_volume_output: bool,
    /// Use a local Forge ZIP, YARA file or directory of .yar/.yara files offline
    #[arg(help_heading = "YARA Rules", short = 'r', long, value_name = "PATH")]
    pub rules: Option<PathBuf>,
    /// YARA Forge package (bundled selection by default, otherwise core)
    #[arg(
        help_heading = "YARA Rules",
        short = 'R',
        long,
        value_enum,
        default_value_t,
        conflicts_with = "rules"
    )]
    pub ruleset: RuleSet,
    /// Forge release tag YYYYMMDD, or latest
    #[arg(
        help_heading = "YARA Rules",
        long,
        default_value = "latest",
        value_parser = yara_rules::parse_release,
        conflicts_with = "rules"
    )]
    pub rules_release: String,
    /// Parallel file scans
    #[arg(help_heading="Scan Limits",short='T',long,default_value_t=2,value_parser=clap::value_parser!(u64).range(1..=128))]
    pub threads: u64,
    /// YARA evaluation deadline per file in seconds
    #[arg(help_heading="Scan Limits",long,default_value_t=60,value_parser=clap::value_parser!(u64).range(1..=3600))]
    pub timeout: u64,
    /// Skip and report larger files instead of scanning a prefix
    #[arg(help_heading="Scan Limits",long,default_value_t=DEFAULT_MAX_MIB,value_parser=parse_mib)]
    pub max_file_mib: u64,
    /// Skip a source-relative path glob (repeatable, case-insensitive)
    #[arg(help_heading = "Scan Limits", long, value_name = "GLOB")]
    pub exclude: Vec<String>,
    /// New result directory outside the input
    #[arg(help_heading = "Output", short, long, value_name = "DIR")]
    pub output: PathBuf,
    /// Result table format
    #[arg(
        help_heading = "Output",
        short = 't',
        long,
        value_enum,
        default_value = "csv"
    )]
    pub format: Format,
}

pub fn parse_mib(value: &str) -> std::result::Result<u64, String> {
    value
        .parse::<u64>()
        .ok()
        .filter(|&n| n > 0 && n <= (isize::MAX as u64) / MIB)
        .ok_or_else(|| {
            "Expected a positive whole number of MiB within the process address space".into()
        })
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub rules: Option<PathBuf>,
    pub ruleset: RuleSet,
    pub release: String,
    pub timeout: u64,
    pub max_file_mib: u64,
    pub excludes: Vec<String>,
    /// Physical destination(s) outside the collection workspace, e.g. a VHDX.
    pub outputs: Vec<PathBuf>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Report {
    pub status: String,
    pub started_utc: String,
    pub finished_utc: String,
    pub rule_source: Option<yara_rules::Provenance>,
    pub rules: usize,
    pub public_rules: usize,
    pub compilation_warnings: Vec<String>,
    pub threads: usize,
    pub timeout_seconds: u64,
    #[serde(rename = "MaxFileMiB")]
    pub max_file_mib: u64,
    pub excludes: Vec<String>,
    pub scanned: u64,
    pub excluded: u64,
    pub size_limited: u64,
    pub incomplete: u64,
    pub matched_files: u64,
    pub detections: u64,
    pub selected_new: u64,
    pub selected_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error: Option<String>,
    #[serde(skip)]
    matches: Vec<Outcome>,
    #[serde(skip)]
    issues: Vec<Issue>,
}

pub(crate) struct MatchedTarget<'a> {
    pub computer: &'a str,
    pub source_id: &'a str,
    pub path: &'a str,
    pub sha256: &'a str,
    pub level: &'static str,
    pub rule: &'a str,
}

impl Report {
    pub(crate) fn matched_targets(&self) -> impl Iterator<Item = MatchedTarget<'_>> {
        self.matches
            .iter()
            .filter(|r| r.file.status == "Scanned")
            .flat_map(|row| {
                row.hits.iter().map(|hit| MatchedTarget {
                    computer: &row.file.computer,
                    source_id: &row.file.source_id,
                    path: &row.file.file_path,
                    sha256: &row.file.sha256,
                    level: hit.rating.level,
                    rule: &hit.rule,
                })
            })
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
struct FileRow {
    computer: String,
    source_id: String,
    file_path: String,
    size: Option<u64>,
    #[serde(rename = "SHA256")]
    sha256: String,
    method: String,
    status: &'static str,
    matches: usize,
    elapsed_ms: u128,
    note: String,
}

#[derive(Debug, Clone)]
struct Hit {
    rule: String,
    namespace: String,
    tags: String,
    metadata: String,
    match_locations: String,
    rating: super::Rating,
}

impl Hit {
    fn from_rule(scanner: &Scanner, rule: &boreal::scanner::EvaluatedRule<'_>) -> Self {
        let samples: Vec<_> = rule
            .matches
            .iter()
            .filter_map(|pattern| {
                let m = pattern.matches.first()?;
                Some(serde_json::json!({
                    "Pattern": format!("${}", pattern.name),
                    "Offset": m.offset,
                    "Length": m.length,
                    "XorKey": m.xor_key,
                }))
            })
            .take(MAX_SAMPLES)
            .collect();
        let (metadata, rating) = rule_metadata(scanner, rule);
        Self {
            rule: rule.name.into(),
            namespace: rule.namespace.into(),
            tags: rule
                .tags
                .iter()
                .map(|tag| scanner.get_string_symbol(*tag))
                .collect::<Vec<_>>()
                .join(" "),
            metadata,
            rating,
            match_locations: serde_json::Value::Array(samples).to_string(),
        }
    }
}

#[derive(Debug, Clone)]
struct Outcome {
    details: super::image::Details,
    file: FileRow,
    hits: Vec<Hit>,
    before: Option<Fingerprint>,
    observation_id: Option<String>,
    policy_excluded: bool,
}

impl Outcome {
    fn new(source: &Source, path: String, status: &'static str, note: impl Into<String>) -> Self {
        Self {
            details: Default::default(),
            file: FileRow {
                computer: source.computer.clone(),
                source_id: source.id.clone(),
                file_path: path,
                size: None,
                sha256: String::new(),
                method: String::new(),
                status,
                matches: 0,
                elapsed_ms: 0,
                note: note.into(),
            },
            hits: Vec::new(),
            before: None,
            observation_id: None,
            policy_excluded: false,
        }
    }
}

// Mapping live files is unsafe if a writer truncates them. Read complete files
// into owned memory, sharing one budget across workers. Splitting the input
// into fragments would change offsets, filesize and PE conditions.
struct Buffers {
    available: Mutex<u64>,
    ready: Condvar,
}
struct Permit<'a> {
    buffers: &'a Buffers,
    size: u64,
}
impl Buffers {
    fn acquire(&self, size: u64) -> Permit<'_> {
        let mut left = self
            .ready
            .wait_while(self.available.lock().unwrap(), |n| *n < size)
            .unwrap();
        *left -= size;
        Permit {
            buffers: self,
            size,
        }
    }
}
impl Drop for Permit<'_> {
    fn drop(&mut self) {
        *self.buffers.available.lock().unwrap() += self.size;
        self.buffers.ready.notify_all();
    }
}

struct Engine {
    catalogs: std::sync::OnceLock<crate::pe_signature::Catalogs>,
    excluded_paths: Vec<String>,
    scanner: Scanner,
    excludes: globset::GlobSet,
    buffers: Buffers,
    max_bytes: u64,
}

struct Evaluation {
    details: super::image::Details,
    sha256: String,
    error: Option<String>,
    hits: Vec<Hit>,
}

impl Engine {
    fn evaluate(
        &self,
        source: &Source,
        reader: &mut dyn ReadSeek,
        size: u64,
    ) -> Result<Option<Evaluation>> {
        if size > self.max_bytes {
            return Ok(None);
        }
        let _permit = self.buffers.acquire(size);
        let len = usize::try_from(size)?;
        let mut data = Vec::new();
        data.try_reserve_exact(len)
            .context("Cannot allocate YARA file buffer")?;
        data.resize(len, 0);
        reader.read_exact(&mut data)?;
        ensure!(reader.read(&mut [0])? == 0, "File grew during YARA read");
        let sha256 = model::sha256(&data);
        let (result, error) = match self.scanner.scan_mem(&data) {
            Ok(r) => (r, None),
            Err((e, r)) => (r, Some(e.to_string())),
        };
        let hits: Vec<_> = result
            .rules
            .iter()
            .filter(|r| r.matched)
            .map(|rule| Hit::from_rule(&self.scanner, rule))
            .collect();
        // Bind signatures to precisely the bytes scanned, including saved
        // copies and locked files. No second open of a changing file.
        let details = if hits.is_empty() {
            Default::default()
        } else {
            super::image::inspect(&data, || {
                self.catalogs
                    .get_or_init(|| crate::unsigned_pe::yara_catalogs(source, &self.excluded_paths))
            })
        };
        Ok(Some(Evaluation {
            details,
            sha256,
            error,
            hits,
        }))
    }

    fn inspect(
        &self,
        source: &Source,
        relative: &Path,
        copy: Option<&CopyInput>,
        cache: &mut HashMap<PathBuf, RawVolume>,
    ) -> Outcome {
        let started = Instant::now();
        let path = match paths::relative_text(relative) {
            Ok(t) => t,
            Err(e) => {
                return Outcome::new(
                    source,
                    paths::source_label(relative).into_owned(),
                    "ReadError",
                    e.to_string(),
                );
            }
        };
        let mut row = Outcome::new(source, path, "Scanned", "");
        let evaluate = |r: &mut dyn ReadSeek, n| self.evaluate(source, r, n);
        let inspected = if let Some(copy) = copy {
            let mut preserved = source.clone();
            preserved.root = copy.root.clone();
            preserved.raw_device = None;
            discovery::inspect_file(&preserved, &copy.path, relative, cache, evaluate)
        } else {
            discovery::inspect_file(
                source,
                &source.root.join(relative),
                relative,
                cache,
                evaluate,
            )
        };
        row.file.elapsed_ms = started.elapsed().as_millis();
        let (evaluation, before, method) = match inspected {
            Ok(v) => v,
            Err(e) => {
                row.file.status = "ReadError";
                row.file.note = format!("{e:#}");
                return row;
            }
        };
        row.file.method = if copy.is_some() {
            "CollectedCopy".into()
        } else {
            method
        };
        row.file.size = Some(before.size);
        let Some(result) = evaluation else {
            row.file.status = "SizeLimit";
            row.file.note = format!("File exceeds {} MiB", self.max_bytes / MIB);
            return row;
        };
        if copy.is_some_and(|c| c.sha256 != result.sha256) {
            row.file.status = "ReadError";
            row.file.note = "Collected copy differs from its acquisition SHA-256".into();
            return row;
        }
        if let Some(e) = result.error {
            row.file.status = "ScanError";
            row.file.note = e;
        }
        row.details = result.details;
        row.file.sha256 = result.sha256;
        row.file.matches = result.hits.len();
        row.hits = result.hits;
        row.before = Some(before);
        row
    }
}

// Project exclusions into each snapshot's namespace without suppressing a
// same-named file on another volume. Canonical Windows paths can differ in case.
fn key(path: &Path) -> PathBuf {
    if cfg!(windows) {
        path.as_os_str().to_ascii_lowercase().into()
    } else {
        path.to_owned()
    }
}

/// Look only at sibling runs under the selected output parent. Metadata names
/// on a live source are untrusted and must never grant a scan exclusion.
pub fn previous_collection(
    sources: &[Source],
    output: &Path,
    excludes: &globset::GlobSet,
) -> Option<PathBuf> {
    let parent = key(output);
    let relative = sources.iter().find_map(|source| {
        if !source.live || source.metadata_only {
            return None;
        }
        let root = key(&platform::canonicalize(source.live_root()).ok()?);
        parent.strip_prefix(root).ok()
    })?;
    if relative.ancestors().any(|p| excludes.is_match(p)) {
        return None;
    }
    // Collections from Kumade 1.1 and earlier keep their records at the root.
    let layouts = [
        ["Kumade/Run.json", "client_info.json", "Kumade/Seal.json"],
        ["Run.json", "client_info.json", "Seal.json"],
    ];
    for entry in fs::read_dir(output).ok()?.flatten() {
        if !entry.file_type().is_ok_and(|t| t.is_dir())
            || platform::is_reparse_directory(&entry.path())
        {
            continue;
        }
        let dir = relative.join(entry.file_name());
        if excludes.is_match(&dir) {
            continue;
        }
        for markers in &layouts {
            if markers.iter().all(|m| excludes.is_match(dir.join(m))) {
                continue;
            }
            if markers.iter().all(|name| {
                let marker = entry.path().join(name);
                marker.symlink_metadata().is_ok_and(|m| m.is_file())
                    && !platform::is_reparse_directory(&marker)
                    && marker
                        .parent()
                        .is_none_or(|parent| !platform::is_reparse_directory(parent))
            }) {
                return Some(dir);
            }
        }
    }
    None
}

struct Scope<'a> {
    source: &'a Source,
    exclude_paths: HashSet<PathBuf>,
    copies: HashMap<&'a Path, &'a CopyInput>,
    engine: &'a Engine,
}

enum Work<'a> {
    File(PathBuf, Option<&'a CopyInput>),
    Note(Box<Outcome>),
}

impl Work<'_> {
    fn note(row: Outcome) -> Self {
        Self::Note(Box::new(row))
    }
}

impl<'a> Scope<'a> {
    fn excluded(&self, relative: &Path) -> bool {
        self.engine.excludes.is_match(relative) || self.exclude_paths.contains(&key(relative))
    }

    fn entries(&'a self, only: Option<&'a Path>) -> impl Iterator<Item = Work<'a>> + 'a {
        let source = self.source;
        let input = only.unwrap_or(&source.root);
        let mut walker = walkdir::WalkDir::new(input)
            .follow_links(false)
            .follow_root_links(false)
            .into_iter();
        let entries = std::iter::from_fn(move || {
            loop {
                let entry = match walker.next()? {
                    Err(err) => {
                        let path = err
                            .path()
                            .and_then(|p| p.strip_prefix(&source.root).ok())
                            .map_or_else(
                                || ".".to_owned(),
                                |p| paths::source_label(p).into_owned(),
                            );
                        return Some(Work::note(Outcome::new(
                            source,
                            path,
                            "EnumerationError",
                            err.to_string(),
                        )));
                    }
                    Ok(e) => e,
                };
                let Ok(relative) = entry.path().strip_prefix(&source.root) else {
                    return Some(Work::note(Outcome::new(
                        source,
                        paths::source_label(entry.path()).into_owned(),
                        "EnumerationError",
                        "Entry is outside the source",
                    )));
                };
                if relative.as_os_str().is_empty() {
                    continue;
                }
                let ty = entry.file_type();
                if self.copies.contains_key(relative) {
                    if ty.is_dir() {
                        walker.skip_current_dir();
                    }
                    continue;
                }
                let reason = if self.excluded(relative) {
                    "Rule input, collector output or excluded path"
                } else if ty.is_symlink() || platform::is_reparse_directory(entry.path()) {
                    "Link or reparse point"
                } else if ty.is_dir() {
                    continue;
                } else if ty.is_file() {
                    return Some(Work::File(relative.to_owned(), None));
                } else {
                    "Special file"
                };
                if ty.is_dir() {
                    walker.skip_current_dir()
                }
                return Some(Work::note(Outcome::new(
                    source,
                    paths::source_label(relative).into_owned(),
                    "Excluded",
                    reason,
                )));
            }
        });
        // Include already captured versions even after a rename or deletion.
        entries.chain(self.copies.iter().map(|(&relative, &copy)| {
            if relative.ancestors().any(|p| self.excluded(p)) {
                Work::note(Outcome::new(
                    source,
                    paths::source_label(relative).into_owned(),
                    "Excluded",
                    "Rule input or excluded path",
                ))
            } else {
                Work::File(relative.to_owned(), Some(copy))
            }
        }))
    }
}

impl Report {
    fn record(&mut self, result: Outcome, tables: Option<&mut report::Tables>) -> Result<()> {
        let row = &result.file;
        match row.status {
            "Scanned" => self.scanned += 1,
            "Excluded" => self.excluded += 1,
            "SizeLimit" => self.size_limited += 1,
            _ => self.incomplete += 1,
        }
        // Standalone scans already stream every result, including failures.
        // A collection also needs a durable reason for each skipped large file.
        if tables.is_none() && !matches!(row.status, "Scanned" | "Excluded") {
            self.issues.push(Issue {
                source_id: row.source_id.clone(),
                path: row.file_path.clone(),
                status: if row.status == "SizeLimit" {
                    "Excluded"
                } else {
                    "Failed"
                }
                .into(),
                reason: format!("File YARA ({}): {}", row.status, row.note),
            });
        }
        if !result.hits.is_empty() {
            self.matched_files += 1;
            self.detections += result.hits.len() as u64;
        }
        if let Some(t) = tables {
            t.write(&result)?;
        } else if !result.hits.is_empty() {
            self.matches.push(result);
        }
        Ok(())
    }

    fn print(&self) {
        ui::field("Files scanned", ui::count(self.scanned));
        ui::field("Excluded", ui::count(self.excluded));
        ui::field("Over size limit", ui::count(self.size_limited));
        ui::field("Incomplete", ui::count(self.incomplete));
        ui::field("Matched files", ui::count(self.matched_files));
        ui::field("Rule/file matches", ui::count(self.detections));
    }
}

struct Input<'a> {
    sources: &'a [Source],
    issues: &'a [Issue],
    only: Option<&'a Path>,
    copies: &'a Copies,
    prepared: Option<Prepared>,
}

fn file_rules(settings: &Settings, prepared: Option<Prepared>) -> Result<Prepared> {
    let params =
        ScanParams::default().timeout_duration(Some(Duration::from_secs(settings.timeout)));
    if let Some(mut prepared) = prepared {
        // Do not carry over process address space or virtual PE semantics.
        prepared
            .scanner
            .set_scan_params(params.compute_full_matches(true).match_max_length(0));
        return Ok(prepared);
    }
    let loaded = yara_rules::load(
        settings.rules.as_deref(),
        settings.ruleset,
        &settings.release,
    )?;
    let (scanner, warnings) = compile_rules(&loaded.source, params)?;
    Ok(Prepared {
        scanner,
        warnings,
        provenance: loaded.provenance,
        local_paths: loaded.local_paths,
    })
}

pub fn exclusion_set(patterns: &[String]) -> Result<globset::GlobSet> {
    let mut excludes = globset::GlobSetBuilder::new();
    for pattern in patterns {
        excludes.add(
            globset::GlobBuilder::new(pattern)
                .case_insensitive(true)
                .build()?,
        );
    }
    Ok(excludes.build()?)
}

fn scan(
    settings: &Settings,
    input: Input<'_>,
    threads: usize,
    quiet: bool,
    tables: Option<&mut report::Tables>,
) -> Result<Report> {
    ensure!(
        (1..=128).contains(&threads) && (1..=3600).contains(&settings.timeout),
        "Invalid YARA worker count or timeout"
    );
    let max_bytes = settings
        .max_file_mib
        .checked_mul(MIB)
        .filter(|&n| n > 0 && n <= isize::MAX as u64)
        .context("Invalid YARA file size limit")?;
    let excludes = exclusion_set(&settings.excludes)?;
    let started_utc = model::utc_now();
    if !quiet {
        ui::status(if input.prepared.is_some() {
            "Reusing compiled YARA rules from the process scan…"
        } else {
            "Loading and compiling file YARA rules…"
        });
        ui::blank_line();
    }
    let Prepared {
        scanner,
        warnings,
        provenance,
        local_paths: mut skip,
    } = file_rules(settings, input.prepared)?;
    if let Ok(binary) = std::env::current_exe().and_then(|p| platform::canonicalize(&p)) {
        skip.push(binary);
    }
    for path in &settings.outputs {
        skip.push(paths::resolve_future(path)?);
    }
    let mut summary = Report {
        started_utc,
        rule_source: Some(provenance),
        rules: scanner.rules().count(),
        public_rules: scanner.rules().filter(|r| !r.is_private).count(),
        compilation_warnings: warnings,
        threads,
        timeout_seconds: settings.timeout,
        max_file_mib: settings.max_file_mib,
        excludes: settings.excludes.clone(),
        ..Default::default()
    };
    let mut tables = tables;
    for issue in input.issues {
        let mut source = path_source(PathBuf::new(), String::new());
        source.id = issue.source_id.clone();
        summary.record(
            Outcome::new(
                &source,
                issue.path.clone(),
                if issue.status == "Excluded" {
                    "Excluded"
                } else {
                    "EnumerationError"
                },
                &issue.reason,
            ),
            tables.as_deref_mut(),
        )?;
    }
    if !quiet {
        ui::field("Rules", ui::count(summary.rules as u64));
        ui::field("Threads", threads);
        ui::field("Maximum file size", collect::human_bytes(max_bytes));
        ui::blank_line();
    }
    let mut engine = Engine {
        catalogs: Default::default(),
        excluded_paths: settings.excludes.clone(),
        scanner,
        excludes,
        buffers: Buffers {
            available: Mutex::new(max_bytes),
            ready: Condvar::new(),
        },
        max_bytes,
    };
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()?;
    let progress = ui::scan_spinner(quiet);
    let state = Mutex::new((summary, tables));
    for source in input.sources {
        // A snapshot/volume must never inherit another source’s catalogs.
        engine.catalogs.take();
        if source.metadata_only {
            continue;
        }
        ensure!(
            source.image.is_none(),
            "File YARA scanning requires a filesystem directory or live volume"
        );
        let root = key(&platform::canonicalize(source.live_root())?);
        let exclude_paths = skip
            .iter()
            .filter_map(|p| key(p).strip_prefix(&root).ok().map(Path::to_owned))
            .filter(|p| !p.as_os_str().is_empty())
            .collect();
        let copies = input
            .copies
            .iter()
            .filter(|((id, _), _)| id == &source.id)
            .map(|((_, relative), copy)| (relative.as_path(), copy))
            .collect();
        let scope = Scope {
            source,
            exclude_paths,
            copies,
            engine: &engine,
        };
        pool.install(|| {
            scope
                .entries(input.only)
                .par_bridge()
                .map_init(HashMap::new, |cache, item| match item {
                    Work::Note(row) => *row,
                    Work::File(path, copy) => {
                        progress.inc(1);
                        if !progress.is_hidden() {
                            progress
                                .set_message(ui::progress_message(&path.to_string_lossy(), None));
                        }
                        engine.inspect(source, &path, copy, cache)
                    }
                })
                .try_for_each(|outcome| {
                    let mut locked = state.lock().expect("file YARA report state");
                    let (report, tables) = &mut *locked;
                    report.record(outcome, tables.as_deref_mut())
                })
        })?;
    }
    progress.finish_and_clear();
    let (mut report, _) = state.into_inner().expect("file YARA report state");
    report.status = if report.incomplete > 0 || report.scanned == 0 {
        "Partial"
    } else {
        "Success"
    }
    .into();
    report.finished_utc = model::utc_now();
    Ok(report)
}

pub(super) fn path_source(root: PathBuf, computer: String) -> Source {
    Source {
        id: "Input".into(),
        root,
        computer,
        live: false,
        raw_device: None,
        image: None,
        profile_roots: vec![],
        excluded_profiles: vec![],
        metadata_only: false,
        snapshot: None,
    }
}

fn targets(options: &Options, output: &Path) -> Result<(SourceDiscovery, Option<PathBuf>)> {
    let Some(input) = options.directory.as_ref().or(options.file.as_ref()) else {
        ensure!(
            cfg!(windows),
            "Specify -d DIR or -f FILE for offline YARA scanning"
        );
        let mut discovered = platform::discover_live_sources(
            &[output],
            options.include_recovery_partitions || !options.volumes.is_empty(),
        )?;
        crate::vss::select_sources(&mut discovered, &options.volumes)?;
        if !options.allow_same_volume_output
            && let Some(source) = platform::source_on_output_volume(output, &discovered.sources)?
        {
            anyhow::bail!(
                "Results would be written on source {}. Choose another drive. To accept the risk, pass -X or --allow-same-volume-output.",
                source.id
            );
        }
        return Ok((discovered, None));
    };
    let meta = input
        .symlink_metadata()
        .context("Cannot inspect YARA scan input")?;
    ensure!(
        !meta.is_symlink() && !platform::is_reparse_directory(input),
        "Refusing a link or reparse point as a scan root"
    );
    let path = platform::canonicalize(input)?;
    let (root, only) = if options.file.is_some() {
        ensure!(meta.is_file(), "--file requires a regular file");
        (
            path.parent().context("File has no parent")?.to_owned(),
            Some(path),
        )
    } else {
        ensure!(meta.is_dir(), "--directory requires a directory");
        ensure!(
            !key(output).starts_with(key(&path)),
            "Choose an output directory outside the input tree"
        );
        (path, None)
    };
    let computer = options
        .computer
        .clone()
        .unwrap_or_else(platform::computer_name);
    ensure!(
        !computer.is_empty() && !computer.chars().any(char::is_control),
        "Invalid computer label"
    );
    Ok((
        SourceDiscovery {
            sources: vec![path_source(root, computer)],
            issues: vec![],
        },
        only,
    ))
}

pub fn run(options: &Options) -> Result<u8> {
    ui::set_background(options.background);
    let quiet = options.quiet || options.background;
    let started = Instant::now();
    let output = paths::resolve_future(&options.output)?;
    let (discovered, only) = targets(options, &output)?;
    let settings = Settings {
        rules: options.rules.clone(),
        ruleset: options.ruleset,
        release: options.rules_release.clone(),
        timeout: options.timeout,
        max_file_mib: options.max_file_mib,
        excludes: options.exclude.clone(),
        outputs: vec![output.clone()],
    };
    fs::create_dir(&output).with_context(|| {
        format!(
            "Cannot create new result directory '{}' (parent must exist, existing results are never overwritten)",
            output.display()
        )
    })?;
    platform::protect_output_root(&output)?;
    if !quiet {
        ui::banner();
        ui::field("Start time", model::utc_now());
        ui::field("Sources", discovered.sources.len());
        ui::blank_line();
    }
    collect::write_json_new(
        &output.join("RunStarted.json"),
        &serde_json::json!({
            "Status":"Started","CompletionMarker":"Summary.json","StartedUtc":model::utc_now(),
            "Version":env!("CARGO_PKG_VERSION"),"InputFile":only.as_deref().map(paths::source_label),
            "Sources":discovered.sources.iter().map(|s|serde_json::json!({"Computer":s.computer,"SourceId":s.id,"Root":paths::source_label(&s.root)})).collect::<Vec<_>>()
        }),
    )?;
    let mut tables = report::Tables::new(&output, options.format)?;
    let summary = scan(
        &settings,
        Input {
            sources: &discovered.sources,
            issues: &discovered.issues,
            copies: &Copies::new(),
            only: only.as_deref(),
            prepared: None,
        },
        options.threads as usize,
        quiet,
        Some(&mut tables),
    )?;
    tables.finish()?;
    collect::write_json_new(&output.join("Summary.json"), &summary)?;
    if !quiet {
        ui::blank_line();
        ui::heading("Results Summary:");
        summary.print();
        ui::field("Results saved", output.display());
        ui::field("Completeness", &summary.status);
        ui::field(
            "Elapsed",
            format_args!("{}s", started.elapsed().as_secs_f64().round()),
        );
    }
    Ok(if summary.status == "Success" { 0 } else { 3 })
}

// Add each matching unnamed stream once. Acquisition and remote delivery use
// the normal planned task, including its scanned content hash.
pub fn augment_plan(
    plan: &mut Plan,
    settings: &Settings,
    threads: usize,
    quiet: bool,
) -> Result<()> {
    augment_with_copies(plan, settings, &Copies::new(), None, threads, quiet)
}

pub(crate) fn augment_with_copies(
    plan: &mut Plan,
    settings: &Settings,
    copies: &Copies,
    prepared: Option<Prepared>,
    threads: usize,
    quiet: bool,
) -> Result<()> {
    let started_utc = model::utc_now();
    let mut report = match scan(
        settings,
        Input {
            sources: &plan.sources,
            issues: &[],
            only: None,
            copies,
            prepared,
        },
        threads,
        quiet,
        None,
    ) {
        Ok(r) => r,
        Err(e) => {
            // Keep earlier, more volatile evidence sealable on a rules/setup failure.
            let reason = format!("File YARA scan failed: {e:#}");
            if !quiet {
                ui::diagnostic(&reason)
            }
            Report {
                status: "Failed".into(),
                started_utc,
                finished_utc: model::utc_now(),
                error: Some(reason.clone()),
                incomplete: 1,
                issues: vec![Issue {
                    source_id: "YaraFiles".into(),
                    path: ".".into(),
                    status: "Failed".into(),
                    reason,
                }],
                ..Default::default()
            }
        }
    };
    report.matches.sort_by(|a, b| {
        (&a.file.source_id, &a.file.file_path).cmp(&(&b.file.source_id, &b.file.file_path))
    });
    let mut existing: HashMap<_, _> = plan
        .files
        .iter()
        .enumerate()
        .filter(|(_, f)| f.stream.is_none())
        .map(|(i, f)| ((f.source_id.clone(), f.relative_path.clone()), i))
        .collect();
    let mut counts = HashMap::new();
    for row in &mut report.matches {
        let f = &row.file;
        let relative = PathBuf::from(f.file_path.replace('/', std::path::MAIN_SEPARATOR_STR));
        let key = (f.source_id.clone(), relative.clone());
        *counts.entry(&f.source_id).or_insert(0u64) += 1;
        if let Some(&index) = existing.get(&key) {
            let item = &mut plan.files[index];
            if !item.artifacts.iter().any(|a| a == ARTIFACT) {
                item.artifacts.push(ARTIFACT.into());
            }
            row.observation_id = Some(item.id.clone());
            if let Some(prior) = &item.expected_sha256
                && prior != &f.sha256
            {
                report.issues.push(Issue {
                    source_id: f.source_id.clone(),
                    path: f.file_path.clone(),
                    status: "Failed".into(),
                    reason: "YARA and the earlier analysis saw different SHA-256 values".into(),
                });
                report.status = "Partial".into();
                report.incomplete += 1;
            } else {
                item.expected_sha256 = Some(f.sha256.clone());
            }
            continue;
        }
        let source = plan
            .sources
            .iter()
            .find(|s| s.id == f.source_id)
            .context("Unknown YARA source")?;
        let id = uuid::Uuid::new_v4().to_string();
        let size = f.size.context("Missing matched file size")?;
        let mut file = model::PlannedFile {
            id: id.clone(),
            source_id: f.source_id.clone(),
            source_path: source.root.join(&relative),
            relative_path: relative,
            stream: None,
            artifacts: vec![ARTIFACT.into()],
            before: row.before.clone(),
            app_exec_link: false,
            max_bytes: None,
            expected_sha256: Some(f.sha256.clone()),
        };
        if !crate::selection::allow_extra(plan, &mut file)? {
            row.policy_excluded = true;
            *counts.get_mut(&f.source_id).unwrap() -= 1;
            continue;
        }
        existing.insert(key, plan.files.len());
        plan.files.push(file);
        row.observation_id = Some(id);
        report.selected_new += 1;
        report.selected_bytes = report
            .selected_bytes
            .checked_add(size)
            .context("YARA selection size overflow")?;
    }
    plan.known_bytes = plan
        .known_bytes
        .checked_add(report.selected_bytes)
        .context("YARA plan size overflow")?;
    if report.scanned == 0 && report.incomplete == 0 {
        report.issues.push(Issue {
            source_id: "YaraFiles".into(),
            path: ".".into(),
            status: "Failed".into(),
            reason: "No eligible files scanned with YARA".into(),
        });
    }
    for source in &plan.sources {
        let failed = report.issues.iter().any(|i| {
            i.status == "Failed" && (i.source_id == source.id || i.source_id == "YaraFiles")
        });
        plan.coverage.push(model::Coverage {
            source_id:source.id.clone(),
            artifact_id:ARTIFACT.into(),
            discovered:counts.get(&source.id).copied().unwrap_or_default(),
            status:if source.metadata_only{"NotSelected"}else if failed{"Partial"}else{"Discovered"}.into(),
            reason:"YARA file matches within the configured scope. See YaraFileSummary.json for exclusions.".into()
        });
    }
    plan.issues.append(&mut report.issues);
    if !quiet {
        report.print();
        ui::field("Additional files", ui::count(report.selected_new));
    }
    plan.file_scan = Some(report);
    Ok(())
}
