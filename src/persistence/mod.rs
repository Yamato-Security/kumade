// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//! `kumade hunt-persistence` and the persistence step of `collect`. The checks,
//! severity profile and resolver are Juntei's `persistence-hunter` (see `engine`);
//! this module finds their inputs on live volumes, VSS snapshots, mounted
//! directories and disk images, queries the running WMI service and, during a
//! collection, adds the files that persistence entries are or start.

pub mod engine;
pub(crate) mod hunt;
pub(crate) mod triage;
pub(crate) mod wmi;
#[cfg(windows)]
mod wmi_native;
#[cfg(windows)]
#[doc(hidden)]
pub use {wmi::WORKER_ARG, wmi_native::run_worker};

use crate::{
    collect,
    discovery::{self, CopyInput},
    model::{self, Issue, Plan, Source, SourceDiscovery},
    paths, platform, ui,
};
use anyhow::{Context as _, Result, ensure};
use clap::Args;
use engine::{Coverage, Disposition, Finding};
pub use hunt::Severity;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Files added to a collection because a persistence entry is or starts them.
pub const ARTIFACT: &str = "windows.persistence.files";
/// The reports a collection seals when its persistence step ran.
pub const REPORT_FILES: [&str; 3] = [
    "Persistence.csv",
    "PersistenceCoverage.csv",
    "PersistenceSummary.json",
];
/// The live WMI query, saved when it shows WMI persistence.
pub const WMI_FILE: &str = "WmiSubscriptions.txt";
const OFFLINE_COMPUTER: &str = "OfflineComputer";
/// Free space kept on the destination beyond the staged inputs.
const STAGE_MARGIN: u64 = 256 * 1024 * 1024;

#[derive(Args, Debug)]
#[command(group(clap::ArgGroup::new("offline").args(["sources", "image"])))]
pub struct Options {
    /// Run without stdout and wait for completion
    #[arg(short = 'b', long)]
    pub background: bool,
    /// Suppress progress and routine messages
    #[arg(short, long)]
    pub quiet: bool,
    /// Mounted Windows volume directory; repeat for additional volumes
    #[arg(help_heading = "Input", short = 'd', long = "source", value_name = "DIR", conflicts_with_all = ["image", "volumes"])]
    pub sources: Vec<PathBuf>,
    /// Read a raw .dd image or the first .E01 segment without mounting it
    #[arg(
        help_heading = "Input",
        short = 'i',
        long,
        value_name = "FILE",
        conflicts_with = "volumes"
    )]
    pub image: Option<PathBuf>,
    /// Assign an image drive letter, e.g. D=Volume-3 (repeatable)
    // clap counts `requires` as met when a conflicting option is present, so also
    // conflict with the live-only options that conflict with --image.
    #[arg(help_heading = "Input", long, value_name = "LETTER=VOLUME", requires = "image", conflicts_with_all = ["sources","volumes","list_checks","no_wmi_query","allow_same_volume_output"])]
    pub map_drive: Vec<ys_vhdx_mount::drives::DriveOverride>,
    /// Select a live Windows volume such as C: (repeatable, default: local fixed volumes)
    #[cfg_attr(not(windows), arg(hide = true))]
    #[arg(
        help_heading = "Input",
        short = 'D',
        long = "volume",
        value_name = "VOLUME"
    )]
    pub volumes: Vec<String>,
    /// Computer name for offline evidence
    #[arg(help_heading = "Input", short = 'c', long, requires = "offline")]
    pub computer: Option<String>,
    /// Replace the built-in allow/block profile with a YAML profile
    #[arg(help_heading = "Analysis", long, value_name = "FILE")]
    pub profile: Option<PathBuf>,
    /// Lowest severity written to the findings table
    #[arg(help_heading = "Analysis", long, value_enum, default_value = "info")]
    pub min_severity: Severity,
    /// Skip dating changes from event logs
    #[arg(help_heading = "Analysis", long)]
    pub no_timeline: bool,
    /// Do not query the running WMI service for event subscriptions
    #[cfg_attr(not(windows), arg(hide = true))]
    #[arg(help_heading = "Analysis", long, conflicts_with = "offline")]
    pub no_wmi_query: bool,
    /// List the persistence checks and exit
    #[arg(long, exclusive = true)]
    pub list_checks: bool,
    /// Worker threads
    #[arg(help_heading = "Analysis", short = 'T', long, default_value_t = 4, value_parser = clap::value_parser!(u64).range(1..=128))]
    pub threads: u64,
    /// New result directory (its parent must exist)
    #[arg(
        help_heading = "Output",
        short,
        long,
        value_name = "DIR",
        required_unless_present = "list_checks"
    )]
    pub output: Option<PathBuf>,
    /// Findings table format
    #[arg(
        help_heading = "Output",
        short = 't',
        long,
        value_enum,
        default_value = "csv"
    )]
    pub format: crate::yara_scan::Format,
    /// Permit writing the results on a live volume being hunted
    #[cfg_attr(not(windows), arg(hide = true))]
    #[arg(help_heading = "Output", short = 'X', long, conflicts_with = "offline")]
    pub allow_same_volume_output: bool,
}

impl Options {
    fn live_input(&self) -> bool {
        self.sources.is_empty() && self.image.is_none()
    }
}

/// The settings of `collect`'s persistence step.
#[derive(Clone, Debug)]
pub struct CollectSettings {
    /// Collect the files of entries at or above this severity.
    pub min_severity: Severity,
    pub profile: Option<PathBuf>,
    /// Query the running WMI service (live Windows collections).
    pub wmi_query: bool,
}

/// Counts and state of one persistence hunt, saved as `Summary.json` or
/// `PersistenceSummary.json` and embedded in a collection's final plan.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Report {
    pub status: String,
    pub started_utc: String,
    pub finished_utc: String,
    pub computer: String,
    pub inputs_read: u64,
    pub catalogs: u64,
    pub findings: u64,
    pub by_severity: BTreeMap<String, u64>,
    pub alerts: u64,
    #[serde(default)]
    pub needs_review: u64,
    #[serde(default)]
    pub inventory: u64,
    pub checks: BTreeMap<String, u64>,
    pub wmi_query: String,
    pub wmi_persistence: bool,
    pub payload_files: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collect_min_severity: Option<String>,
    #[serde(default)]
    pub selected_new: u64,
    #[serde(default)]
    pub selected_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip)]
    findings_rows: Vec<Finding>,
    #[serde(skip)]
    coverage_rows: Vec<Coverage>,
    #[serde(skip)]
    wmi_text: Option<String>,
}

impl Report {
    fn from_hunt(hunt: &hunt::Hunt, started_utc: String) -> Self {
        let mut checks = BTreeMap::new();
        for row in &hunt.coverage {
            *checks.entry(row.status.clone()).or_default() += 1;
        }
        let wmi_query = match &hunt.wmi {
            Some(inventory) if inventory.complete && inventory.errors.is_empty() => "Complete",
            Some(_) => "Partial",
            None if hunt.coverage.iter().any(|c| c.check_id == "wmi_live_query") => "Failed",
            None => "NotRun",
        };
        let failed = hunt.issues.iter().any(|i| i.status != "Excluded")
            || hunt.coverage.iter().any(Coverage::incomplete)
            || matches!(wmi_query, "Failed" | "Partial");
        let wmi_persistence = hunt.wmi_persistence();
        let mut report = Self {
            status: if failed { "Partial" } else { "Complete" }.into(),
            started_utc,
            finished_utc: model::utc_now(),
            computer: hunt.computer.clone(),
            inputs_read: hunt.inputs,
            catalogs: hunt.catalogs,
            checks,
            wmi_query: wmi_query.into(),
            wmi_persistence,
            payload_files: hunt.payloads.len() as u64,
            findings_rows: hunt.findings.clone(),
            coverage_rows: hunt.coverage.clone(),
            wmi_text: hunt
                .wmi
                .as_ref()
                .filter(|_| wmi_persistence)
                .map(|inventory| inventory.text(&hunt.computer)),
            ..Default::default()
        };
        report.recount();
        report
    }

    fn recount(&mut self) {
        self.findings = self.findings_rows.len() as u64;
        self.alerts = 0;
        self.needs_review = 0;
        self.inventory = 0;
        self.by_severity = [
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ]
        .into_iter()
        .map(|s| (s.label().to_string(), 0))
        .collect();
        for row in &self.findings_rows {
            match row.disposition {
                Disposition::Alert => self.alerts += 1,
                Disposition::Review => self.needs_review += 1,
                Disposition::Inventory => self.inventory += 1,
            }
            *self.by_severity.entry(row.severity.clone()).or_default() += 1;
        }
    }

    pub(crate) fn corroborate(
        &mut self,
        evidence: &triage::YaraEvidence,
        sources: &[Source],
        files: Option<&crate::yara_scan::files::Report>,
    ) {
        evidence.apply(&mut self.findings_rows, sources, files, &self.computer);
        self.recount();
    }

    fn failed(reason: String, started_utc: String) -> Self {
        Self {
            status: "Failed".into(),
            started_utc,
            finished_utc: model::utc_now(),
            wmi_query: "NotRun".into(),
            error: Some(reason),
            ..Default::default()
        }
    }

    /// Verification reads the serialized plan, which deliberately omits the text.
    /// An offline carved finding alone never produces a live WMI report.
    pub fn has_wmi_text(&self) -> bool {
        self.wmi_persistence && matches!(self.wmi_query.as_str(), "Complete" | "Partial")
    }

    /// The report files of a collection, created through `create`.
    pub(crate) fn write_reports(&self, mut create: impl FnMut(&str) -> Result<File>) -> Result<()> {
        write_findings(
            create(REPORT_FILES[0])?,
            crate::yara_scan::Format::Csv,
            &self.findings_rows,
            Severity::Info,
        )?;
        write_coverage(create(REPORT_FILES[1])?, &self.coverage_rows)?;
        collect::write_json(create(REPORT_FILES[2])?, self)?;
        if let Some(text) = &self.wmi_text {
            let mut file = create(WMI_FILE)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
        }
        Ok(())
    }

    /// Bytes to reserve in a container for the reports.
    #[cfg(any(test, windows))]
    pub(crate) fn metadata_reserve(&self) -> u64 {
        let rows: usize = self
            .findings_rows
            .iter()
            .map(|f| {
                f.path.len()
                    + f.value.len()
                    + f.description.len()
                    + f.source_file.len()
                    + f.change_source.len()
                    + f.references.len()
                    + f.target_source_id.len()
                    + f.triage_reason.len()
                    + 1024
            })
            .sum::<usize>()
            + self
                .coverage_rows
                .iter()
                .map(|c| c.detail.len() + 256)
                .sum::<usize>()
            + self.wmi_text.as_ref().map_or(0, String::len);
        (2 * rows as u64).saturating_add(1024 * 1024)
    }

    pub(crate) fn print(&self) {
        ui::field("Persistence entries", ui::count(self.findings));
        ui::field(
            "Triage",
            format!(
                "{} suspicious / {} to review / {} inventory",
                ui::count(self.alerts),
                ui::count(self.needs_review),
                ui::count(self.inventory)
            ),
        );
        ui::field(
            "Severity",
            format!(
                "{} high / {} medium / {} low / {} info",
                self.by_severity.get("HIGH").copied().unwrap_or_default(),
                self.by_severity.get("MEDIUM").copied().unwrap_or_default(),
                self.by_severity.get("LOW").copied().unwrap_or_default(),
                self.by_severity.get("INFO").copied().unwrap_or_default()
            ),
        );
        ui::field(
            "Checks",
            format!(
                "{} complete / {} partial / {} not collected / {} failed / {} disabled",
                self.checks.get("complete").copied().unwrap_or_default(),
                self.checks.get("partial").copied().unwrap_or_default(),
                self.checks
                    .get("not_collected")
                    .copied()
                    .unwrap_or_default(),
                self.checks.get("failed").copied().unwrap_or_default(),
                self.checks.get("disabled").copied().unwrap_or_default()
            ),
        );
        ui::field("WMI query", &self.wmi_query);
        if self.wmi_persistence {
            ui::field("WMI persistence", "Found");
        }
    }
}

fn write_findings(
    file: File,
    format: crate::yara_scan::Format,
    findings: &[Finding],
    min: Severity,
) -> Result<()> {
    let rows = findings.iter().filter(|f| Severity::of(&f.severity) >= min);
    match format {
        crate::yara_scan::Format::Csv => {
            let mut writer = csv::WriterBuilder::new()
                .has_headers(false)
                .from_writer(BufWriter::new(file));
            writer.write_record(&finding_fields()?)?;
            for finding in rows {
                writer.serialize(finding)?;
            }
            let file = writer
                .into_inner()
                .map_err(|e| e.into_error())?
                .into_inner()
                .map_err(|e| e.into_error())?;
            file.sync_all()?;
        }
        crate::yara_scan::Format::Jsonl => {
            let mut writer = BufWriter::new(file);
            for finding in rows {
                serde_json::to_writer(&mut writer, finding)?;
                writer.write_all(b"\n")?;
            }
            writer
                .into_inner()
                .map_err(|e| e.into_error())?
                .sync_all()?;
        }
    }
    Ok(())
}

/// The findings table's header in field order, also when there are no findings. A
/// serde_json map would sort the names unless its preserve_order feature is on.
fn finding_fields() -> Result<csv::StringRecord> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer.serialize(Finding::default())?;
    let bytes = writer.into_inner().map_err(|e| e.into_error())?;
    Ok(csv::Reader::from_reader(bytes.as_slice())
        .headers()?
        .clone())
}

fn write_coverage(file: File, coverage: &[Coverage]) -> Result<()> {
    let mut writer = csv::Writer::from_writer(BufWriter::new(file));
    writer.write_record(["Comp", "CheckID", "Status", "Detail"])?;
    for row in coverage {
        writer.write_record([&row.computer, &row.check_id, &row.status, &row.detail])?;
    }
    writer
        .into_inner()
        .map_err(|e| e.into_error())?
        .into_inner()
        .map_err(|e| e.into_error())?
        .sync_all()?;
    Ok(())
}

fn list_checks() -> Result<u8> {
    let mut out = BufWriter::new(std::io::stdout().lock());
    for check in engine::checks::catalogue() {
        if let Err(e) = writeln!(out, "{}\t{}\t{}", check.id, check.mitre_id, check.technique) {
            if e.kind() == std::io::ErrorKind::BrokenPipe {
                return Ok(0);
            }
            return Err(e.into());
        }
    }
    if let Err(e) = out.flush()
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        return Err(e.into());
    }
    Ok(0)
}

fn offline_sources(options: &Options) -> Result<SourceDiscovery> {
    let computer = options.computer.as_deref().unwrap_or(OFFLINE_COMPUTER);
    if let Some(image) = &options.image {
        return crate::disk_image::sources_with_drives(image, computer, &options.map_drive);
    }
    let mut sources: Vec<Source> = Vec::new();
    for (i, input) in options.sources.iter().enumerate() {
        let root = platform::canonicalize(input)
            .with_context(|| format!("Cannot open {}", input.display()))?;
        ensure!(root.is_dir(), "Not a directory: {}", input.display());
        ensure!(
            !sources
                .iter()
                .any(|s| s.root.starts_with(&root) || root.starts_with(&s.root)),
            "Source directory trees overlap"
        );
        let basename = input
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Volume");
        // A drive folder (`C` or a collected `C%3A`) keeps its drive letter.
        let label = if basename.len() == 4
            && basename.as_bytes()[0].is_ascii_alphabetic()
            && basename[1..].eq_ignore_ascii_case("%3A")
        {
            basename[..1].to_ascii_uppercase()
        } else {
            paths::encode_component(basename)
        };
        let mut id = label.clone();
        let mut suffix = i + 1;
        while sources.iter().any(|s| s.id == id) || paths::is_run_root_name(&id) {
            id = format!("{label}-{suffix}");
            suffix += 1;
        }
        sources.push(discovery::directory_source(&root, &id, computer)?);
    }
    Ok(SourceDiscovery {
        sources,
        issues: Vec::new(),
    })
}

fn stage_dir(parent: &Path) -> Result<tempfile::TempDir> {
    let dir = tempfile::Builder::new()
        .prefix(".kumade-persistence-")
        .tempdir_in(parent)
        .with_context(|| format!("Cannot create a working directory in {}", parent.display()))?;
    platform::protect_output_root(dir.path())?;
    ensure!(
        fs2::available_space(dir.path())? >= STAGE_MARGIN,
        "Less than {} MiB free for persistence inputs at {}",
        STAGE_MARGIN / 1024 / 1024,
        parent.display()
    );
    Ok(dir)
}

fn run_hunt(
    sources: &[Source],
    settings: &hunt::Settings,
    copies: &hunt::Copies,
    work: &Path,
    threads: usize,
) -> Result<hunt::Hunt> {
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .thread_name(|i| format!("persistence-{i}"))
        .build()?
        .install(|| hunt::hunt(sources, settings, copies, work))
}

pub fn run(options: &Options) -> Result<u8> {
    if options.list_checks {
        return list_checks();
    }
    ui::set_background(options.background);
    let quiet = options.quiet || options.background;
    let started = Instant::now();
    let output = paths::resolve_future(options.output.as_deref().context("Missing -o")?)?;
    let discovered = if options.live_input() {
        ensure!(
            options.computer.is_none(),
            "--computer applies to offline inputs"
        );
        ensure!(
            cfg!(windows),
            "Live hunting requires Windows. Use -d DIR or --image FILE for offline evidence."
        );
        // WOW64 shows a 32-bit process SysWOW64 in place of System32 and its hives.
        #[cfg(windows)]
        platform::require_native_build("Live persistence hunting")?;
        let mut discovered =
            platform::discover_live_sources(&[output.as_path()], !options.volumes.is_empty())?;
        crate::vss::select_sources(&mut discovered, &options.volumes)?;
        if !options.allow_same_volume_output
            && let Some(source) = platform::source_on_output_volume(&output, &discovered.sources)?
        {
            anyhow::bail!(
                "Results would be written on source {}. Choose another drive. To accept the risk, pass -X or --allow-same-volume-output.",
                source.id
            );
        }
        discovered
    } else {
        let discovered = offline_sources(options)?;
        for source in &discovered.sources {
            ensure!(
                source.permits_output(&output),
                "Choose an output directory outside the evidence"
            );
        }
        discovered
    };
    if let Some(profile) = &options.profile {
        engine::profile::Profile::load(Some(profile), engine::checks::catalogue())
            .map_err(anyhow::Error::msg)?;
    }
    fs::create_dir(&output).with_context(|| {
        format!(
            "Cannot create new result directory '{}' (parent must exist, existing results are never overwritten)",
            output.display()
        )
    })?;
    platform::protect_output_root(&output)?;
    let started_utc = model::utc_now();
    if !quiet {
        ui::banner();
        ui::field("Start time", &started_utc);
        ui::field("Sources", discovered.sources.len());
        ui::blank_line();
        ui::status("Hunting persistence…");
        ui::blank_line();
    }
    collect::write_json_new(
        &output.join("RunStarted.json"),
        &serde_json::json!({
            "Status": "Started", "CompletionMarker": "Summary.json", "StartedUtc": started_utc,
            "Version": env!("CARGO_PKG_VERSION"),
            "Sources": discovered.sources.iter().map(|s| serde_json::json!({
                "Computer": s.computer, "SourceId": s.id, "Root": paths::source_label(&s.root)
            })).collect::<Vec<_>>()
        }),
    )?;
    let settings = hunt::Settings {
        profile: options.profile.clone(),
        timeline: !options.no_timeline,
        wmi_query: options.live_input() && !options.no_wmi_query,
    };
    let work = stage_dir(&output)?;
    let mut hunt = run_hunt(
        &discovered.sources,
        &settings,
        &HashMap::new(),
        work.path(),
        options.threads as usize,
    )?;
    work.close()?;
    if hunt.inputs == 0 && hunt.wmi.is_none() && hunt.issues.is_empty() {
        hunt.coverage.push(Coverage::new(
            "input", "failed", "No persistence inputs were read. Check that the source points to the root of a Windows volume.",
        ));
    }
    hunt.issues.extend(
        discovered
            .issues
            .iter()
            .filter(|i| i.status != "Excluded")
            .cloned(),
    );
    for issue in hunt.issues.iter().filter(|i| i.status != "Excluded") {
        let mut row = Coverage::new(
            "input",
            "partial",
            format!("{} {}: {}", issue.source_id, issue.path, issue.reason),
        );
        row.computer.clone_from(&hunt.computer);
        hunt.coverage.push(row);
    }
    let report = Report::from_hunt(&hunt, started_utc);
    let extension = match options.format {
        crate::yara_scan::Format::Csv => "csv",
        crate::yara_scan::Format::Jsonl => "jsonl",
    };
    let findings_path = output.join(format!("Persistence.{extension}"));
    write_findings(
        File::create_new(&findings_path)?,
        options.format,
        &hunt.findings,
        options.min_severity,
    )?;
    write_coverage(
        File::create_new(output.join("PersistenceCoverage.csv"))?,
        &hunt.coverage,
    )?;
    if let Some(text) = &report.wmi_text {
        let mut file = File::create_new(output.join(WMI_FILE))?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
    }
    collect::write_json_new(&output.join("Summary.json"), &report)?;
    if !quiet {
        print_alerts(&hunt.findings, options.min_severity);
        ui::heading("Results Summary:");
        report.print();
        ui::field("Results saved", output.display());
        ui::field("Completeness", &report.status);
        ui::field(
            "Elapsed",
            format_args!("{}s", started.elapsed().as_secs_f64().round()),
        );
    }
    Ok(if report.status == "Complete" { 0 } else { 3 })
}

/// Only entries with a suspicious indicator, most severe first.
fn print_alerts(findings: &[Finding], minimum: Severity) {
    const SHOWN: usize = 25;
    let alerts = triage::alert_groups(findings, minimum);
    if alerts.is_empty() {
        return;
    }
    ui::heading("Alerts:");
    for &(finding, n) in alerts.iter().take(SHOWN) {
        let total = if n > 1 {
            format!(" ({n} registrations)")
        } else {
            String::new()
        };
        let value: String = finding.value.chars().take(160).collect();
        ui::diagnostic(format_args!(
            "{}{total} | {} | {} | {}",
            finding.severity, finding.check_id, finding.path, value
        ));
    }
    if alerts.len() > SHOWN {
        ui::diagnostic(format_args!(
            "{} more alert groups. Check the findings table for individual entries.",
            alerts.len() - SHOWN
        ));
    }
    ui::blank_line();
}

/// Hunt persistence after the catalog artifacts are acquired, and add the files that
/// persistence entries are or start. Already collected inputs are read from their
/// verified copies. A failure keeps the earlier evidence sealable and the run partial.
pub(crate) fn augment_with_copies(
    plan: &mut Plan,
    settings: &CollectSettings,
    copies: &HashMap<(String, PathBuf), CopyInput>,
    work_parent: &Path,
    threads: usize,
    quiet: bool,
) -> Result<()> {
    let started_utc = model::utc_now();
    if !quiet {
        ui::status("Hunting persistence after catalog acquisition…");
    }
    let live = plan.sources.iter().any(|s| s.live);
    let hunt_settings = hunt::Settings {
        profile: settings.profile.clone(),
        timeline: true,
        wmi_query: settings.wmi_query && live,
    };
    let native = if live && cfg!(windows) {
        #[cfg(windows)]
        let check = platform::require_native_build("Live persistence hunting");
        #[cfg(not(windows))]
        let check = Ok(());
        check
    } else {
        Ok(())
    };
    let result = native
        .and_then(|()| stage_dir(work_parent))
        .and_then(|work| {
            let hunt = run_hunt(&plan.sources, &hunt_settings, copies, work.path(), threads)?;
            work.close()?;
            Ok(hunt)
        });
    let mut report = match result {
        Ok(hunt) => {
            let mut report = Report::from_hunt(&hunt, started_utc);
            report.collect_min_severity = Some(settings.min_severity.label().into());
            add_payloads(plan, &hunt, settings.min_severity, &mut report)?;
            // Exclusions repeat the catalog's own discovery issues.
            plan.issues.extend(
                hunt.issues
                    .iter()
                    .filter(|i| i.status != "Excluded")
                    .cloned(),
            );
            for row in hunt.coverage.iter().filter(|c| c.incomplete()) {
                plan.issues.push(Issue {
                    source_id: "Persistence".into(),
                    path: row.check_id.clone(),
                    status: "Failed".into(),
                    reason: format!("Persistence check failed: {}", row.detail),
                });
            }
            report
        }
        Err(e) => {
            let reason = format!("Persistence hunt failed: {e:#}");
            if !quiet {
                ui::diagnostic(&reason);
            }
            plan.issues.push(Issue {
                source_id: "Persistence".into(),
                path: ".".into(),
                status: "Failed".into(),
                reason: reason.clone(),
            });
            Report::failed(reason, started_utc)
        }
    };
    report.finished_utc = model::utc_now();
    if !quiet {
        ui::field("Additional files", ui::count(report.selected_new));
    }
    plan.persistence = Some(report);
    Ok(())
}

fn add_payloads(
    plan: &mut Plan,
    hunt: &hunt::Hunt,
    min: Severity,
    report: &mut Report,
) -> Result<()> {
    let mut existing: HashMap<_, _> = plan
        .files
        .iter()
        .enumerate()
        .filter(|(_, f)| f.stream.is_none())
        .map(|(i, f)| ((f.source_id.clone(), f.relative_path.clone()), i))
        .collect();
    let mut counts: HashMap<String, u64> = HashMap::new();
    for payload in hunt.payloads.iter().filter(|p| p.severity >= min) {
        *counts.entry(payload.source_id.clone()).or_default() += 1;
        let key = (payload.source_id.clone(), payload.relative.clone());
        if let Some(&index) = existing.get(&key) {
            let item = &mut plan.files[index];
            if !item.artifacts.iter().any(|a| a == ARTIFACT) {
                item.artifacts.push(ARTIFACT.into());
            }
            match &item.expected_sha256 {
                Some(prior) if !payload.sha256.is_empty() && prior != &payload.sha256 => {
                    plan.issues.push(Issue {
                        source_id: payload.source_id.clone(),
                        path: paths::relative_text(&payload.relative)?,
                        status: "Failed".into(),
                        reason: "The persistence hunt and an earlier analysis saw different SHA-256 values".into(),
                    });
                }
                None if !payload.sha256.is_empty() => {
                    item.expected_sha256 = Some(payload.sha256.clone());
                }
                _ => {}
            }
            continue;
        }
        let source = plan
            .sources
            .iter()
            .find(|s| s.id == payload.source_id)
            .context("Unknown persistence source")?;
        let size = payload.before.as_ref().map(|b| b.size);
        let mut file = model::PlannedFile {
            id: uuid::Uuid::new_v4().to_string(),
            source_id: payload.source_id.clone(),
            source_path: source.root.join(&payload.relative),
            relative_path: payload.relative.clone(),
            stream: None,
            artifacts: vec![ARTIFACT.into()],
            before: payload.before.clone(),
            app_exec_link: false,
            max_bytes: None,
            expected_sha256: (!payload.sha256.is_empty()).then(|| payload.sha256.clone()),
        };
        if !crate::selection::allow_extra(plan, &mut file)? {
            *counts.get_mut(&payload.source_id).unwrap() -= 1;
            continue;
        }
        existing.insert(key, plan.files.len());
        plan.files.push(file);
        report.selected_new += 1;
        match size {
            Some(size) => {
                report.selected_bytes = report.selected_bytes.saturating_add(size);
                plan.known_bytes = plan.known_bytes.saturating_add(size);
            }
            None => plan.unknown_sizes += 1,
        }
    }
    for source in &plan.sources {
        let failed = plan.issues.iter().any(|i| {
            i.status == "Failed" && (i.source_id == source.id || i.source_id == "Persistence")
        });
        plan.coverage.push(model::Coverage {
            source_id: source.id.clone(),
            artifact_id: ARTIFACT.into(),
            discovered: counts.get(&source.id).copied().unwrap_or_default(),
            status: if source.metadata_only {
                "NotSelected"
            } else if failed {
                "Partial"
            } else {
                "Discovered"
            }
            .into(),
            reason: "Files that persistence entries are or start. See Persistence.csv and PersistenceSummary.json.".into(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
