// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//! `kumade sigma-scan`: Sigma rules over artifacts that are not Windows event logs.
//! It scans IIS W3C and HTTPERR logs found by the same discovery as `collect`
//! (catalog paths plus the folders that applicationHost.config names), so live
//! volumes, offline directories and disk images all work. The parser and rule
//! engine are ported from Juntei's `parse-file iis --sigma`.

mod kept_rows;
pub(crate) mod report;
mod sigma;
mod w3c;

use crate::{
    collect, discovery,
    model::{Issue, PlannedFile, Source, SourceDiscovery},
    paths::source_label,
    raw::RawVolume,
};
use anyhow::{Context, Result, bail, ensure};
use clap::{Args, ValueEnum};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File},
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
};
use walkdir::WalkDir;

const IIS_FAMILY: &str = "windows.iis";
/// Logs with other names must declare their W3C fields within this many bytes.
const SNIFF_BYTES: usize = 4096;
const OFFLINE_COMPUTER: &str = "OfflineComputer";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum Format {
    #[default]
    Csv,
    Jsonl,
}

impl Format {
    fn extension(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Jsonl => "jsonl",
        }
    }
}

#[derive(Args, Debug, Clone)]
pub struct Options {
    /// Suppress progress and routine console messages
    #[arg(short, long)]
    pub quiet: bool,
    /// Offline Windows volume or directory tree to scan (repeatable)
    #[arg(
        help_heading = "Input",
        short = 'd',
        long = "source",
        value_name = "DIR"
    )]
    pub sources: Vec<PathBuf>,
    /// Scan a raw DD file or physical E01 segment set
    #[arg(help_heading = "Input", short = 'i', long, value_name = "FILE", conflicts_with_all = ["sources", "volumes", "logs"])]
    pub image: Option<PathBuf>,
    /// Assign an image drive letter, e.g. D=Volume-3 (repeatable)
    #[arg(help_heading = "Input", long, value_name = "LETTER=VOLUME", requires = "image", conflicts_with_all = ["sources","volumes","logs","rule_notices"])]
    pub map_drive: Vec<ys_vhdx_mount::drives::DriveOverride>,
    /// Live volume to scan, such as C: (repeatable; default: all fixed volumes)
    #[arg(help_heading = "Input", short = 'D', long = "volume", value_name = "VOLUME", conflicts_with_all = ["sources", "logs"])]
    pub volumes: Vec<String>,
    /// IIS W3C or HTTPERR .log file or folder of logs with #Fields headers
    #[arg(
        help_heading = "Input",
        short = 'l',
        long,
        value_name = "PATH",
        conflicts_with = "sources"
    )]
    pub logs: Option<PathBuf>,
    /// Computer name for offline evidence, used when a log does not record one
    #[arg(help_heading = "Input", short = 'c', long)]
    pub computer: Option<String>,
    /// Windows ANSI code page for log lines that are not UTF-8
    #[arg(help_heading = "Input", long, default_value_t = 1252)]
    pub code_page: u16,
    /// Also load webserver Sigma rules from a YAML file or directory
    #[arg(help_heading = "Sigma Rules", short = 'r', long, value_name = "PATH")]
    pub rules: Option<PathBuf>,
    /// Print the sources and licenses of the built-in rules
    #[arg(help_heading = "Sigma Rules", long, exclusive = true)]
    pub rule_notices: bool,
    /// New result directory (existing directories are refused)
    #[arg(
        help_heading = "Output",
        short,
        long,
        value_name = "DIR",
        required_unless_present = "rule_notices"
    )]
    pub output: Option<PathBuf>,
    /// Save a standalone, filterable HTML report of the Sigma results
    #[arg(help_heading = "Output", short = 'H', long, value_name = "FILE")]
    pub html_summary: Option<PathBuf>,
    /// Result table format
    #[arg(help_heading = "Output", short = 't', long, value_enum, default_value_t = Format::Csv)]
    pub format: Format,
}

impl Options {
    fn live_input(&self) -> bool {
        self.sources.is_empty() && self.image.is_none() && self.logs.is_none()
    }
}

pub fn rule_notices() -> &'static str {
    concat!(
        include_str!("../../THIRD_PARTY_NOTICES/sigma/README.md"),
        "\n",
        include_str!("../../THIRD_PARTY_NOTICES/sigma/sigmahq.txt"),
        "\n",
        include_str!("../../THIRD_PARTY_NOTICES/sigma/bluefox.txt"),
        "\n",
        include_str!("../../THIRD_PARTY_NOTICES/sigma/uniqu3.txt"),
        "\n",
        include_str!("../../THIRD_PARTY_NOTICES/sigma/offseq.txt"),
        "\n",
        include_str!("../../THIRD_PARTY_NOTICES/sigma/iis2heal.txt"),
        "\n"
    )
}

fn has_log_suffix(name: &std::ffi::OsStr) -> bool {
    name.as_encoded_bytes()
        .last_chunk::<4>()
        .is_some_and(|s| s.eq_ignore_ascii_case(b".log"))
}

/// The nearest IIS site folder. A service name without an ID denotes its central log.
fn service_folder(path: &Path) -> Option<(&str, w3c::Service)> {
    path.ancestors()
        .filter_map(|p| p.file_name()?.to_str())
        .find_map(|name| Some((name, w3c::site_service(name)?)))
}

fn site(path: &Path) -> Option<&str> {
    path.parent()
        .and_then(service_folder)
        .filter(|(_, service)| *service == w3c::Service::Web)
        .map(|(name, _)| name)
}

/// Discovery failures can name the service folder itself, not just a log in it.
pub(crate) fn non_web_tree(path: &Path) -> bool {
    service_folder(path).is_some_and(|(_, service)| service == w3c::Service::Other)
}

fn in_non_web_folder(path: &Path) -> bool {
    path.parent().is_some_and(non_web_tree)
}

/// A web site's log folder or a standard IIS log name. Other `.log` files are read
/// only if they declare W3C fields near the start.
fn is_log_path(path: &Path) -> bool {
    let Some(name) = path.file_name() else {
        return false;
    };
    if !has_log_suffix(name) {
        return false;
    }
    match path.parent().and_then(service_folder) {
        Some((_, service)) => service == w3c::Service::Web,
        None => {
            let name = name.as_encoded_bytes();
            // Standard HTTPERR logs may have a long preamble. The parser still
            // requires a supported #Fields declaration before reading any rows.
            let stem = &name[..name.len() - 4];
            stem.split_at_checked(7).is_some_and(|(kind, n)| {
                kind.eq_ignore_ascii_case(b"httperr")
                    && !n.is_empty()
                    && n.iter().all(u8::is_ascii_digit)
            }) || name
                .get(..4)
                .is_some_and(|s| s.eq_ignore_ascii_case(b"u_ex"))
                || name.get(..2).is_some_and(|s| s.eq_ignore_ascii_case(b"ex"))
                    && name.get(2).is_some_and(u8::is_ascii_digit)
        }
    }
}

fn encoding(code_page: u16) -> Result<&'static encoding_rs::Encoding> {
    let label = match code_page {
        932 => "shift_jis".to_string(),
        936 => "gbk".into(),
        949 => "euc-kr".into(),
        950 => "big5".into(),
        65001 => "utf-8".into(),
        n => format!("windows-{n}"),
    };
    encoding_rs::Encoding::for_label(label.as_bytes())
        .with_context(|| format!("Unsupported code page {code_page}"))
}

enum Location {
    Collected {
        observation: String,
        snapshot: Option<String>,
    },
    File(PathBuf),
    Planned {
        source: usize,
        file: Box<PlannedFile>,
    },
}

struct Candidate {
    /// Where the log is, as shown in the result tables.
    display: String,
    /// Path used for site folders and the IIS2Bleed log scope. Sources stay distinct.
    scope: PathBuf,
    /// An actual host label, never the default offline display name.
    computer: Option<String>,
    location: Location,
}

#[derive(Default)]
struct Inputs {
    sources: Vec<Source>,
    candidates: Vec<Candidate>,
    issues: Vec<Issue>,
}

fn plan_sources(options: &Options) -> Result<SourceDiscovery> {
    if options.live_input() {
        ensure!(
            options.computer.is_none(),
            "--computer applies to offline inputs"
        );
        if !cfg!(windows) {
            bail!("Live scanning requires Windows. Use -d DIR, --image FILE or --logs PATH.");
        }
        let mut discovered =
            crate::platform::discover_live_sources(&[], !options.volumes.is_empty())?;
        crate::vss::select_sources(&mut discovered, &options.volumes)?;
        return Ok(discovered);
    }
    let computer = options.computer.as_deref().unwrap_or(OFFLINE_COMPUTER);
    if let Some(image) = &options.image {
        return crate::disk_image::sources_with_drives(image, computer, &options.map_drive);
    }
    let mut sources: Vec<Source> = Vec::new();
    for (i, input) in options.sources.iter().enumerate() {
        let root = crate::platform::canonicalize(input)
            .with_context(|| format!("Cannot open {}", input.display()))?;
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
        // A drive folder (`C` or a collected `C%3A`) keeps the drive letter, so the drive
        // paths in applicationHost.config resolve within it, as in `collect`.
        let label = if basename.len() == 4
            && basename.as_bytes()[0].is_ascii_alphabetic()
            && basename[1..].eq_ignore_ascii_case("%3A")
        {
            basename[..1].to_ascii_uppercase()
        } else {
            crate::paths::encode_component(basename)
        };
        let mut id = label.clone();
        let mut suffix = i + 1;
        while sources.iter().any(|s| s.id == id) {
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

/// Every IIS log the catalog discovers, plus the discovery issues for the result table.
fn planned_candidates(options: &Options) -> Result<Inputs> {
    let discovered = plan_sources(options)?;
    let rules = crate::catalog::Rules::load(crate::catalog::DEFAULT_CATALOG)?;
    let mut plan =
        discovery::build_plan(discovered.sources, &rules, &[IIS_FAMILY.to_owned()], false)?;
    // Unreadable volumes and E01 acquisition gaps precede file discovery.
    plan.issues.extend(discovered.issues);
    let mut candidates = Vec::new();
    for file in plan.files {
        if file.stream.is_some()
            || !file.artifacts.iter().any(|a| a == IIS_FAMILY)
            || !file.relative_path.file_name().is_some_and(has_log_suffix)
        {
            continue;
        }
        let source = plan
            .sources
            .iter()
            .position(|s| s.id == file.source_id)
            .context("Planned file has no source")?;
        candidates.push(Candidate {
            display: source_label(&file.source_path).into_owned(),
            scope: Path::new(&file.source_id).join(&file.relative_path),
            computer: if options.live_input() {
                let host = &plan.sources[source].computer;
                (!host.is_empty()).then(|| host.clone())
            } else {
                options.computer.clone()
            },
            location: Location::Planned {
                source,
                file: Box::new(file),
            },
        });
    }
    Ok(Inputs {
        sources: plan.sources,
        candidates,
        issues: plan.issues,
    })
}

/// `--logs`: one named file, or every `.log` file under a folder.
fn log_candidates(options: &Options, path: &Path) -> Result<Inputs> {
    let mut inputs = Inputs::default();
    // Include the supplied directory itself (or the parent of a named file) when
    // identifying W3SVC/FTPSVC sites. Keep the user-supplied path in SourceFile.
    let root = crate::platform::canonicalize(path)
        .with_context(|| format!("Cannot open {}", path.display()))?;
    let mut add = |file: PathBuf, scope: PathBuf| {
        inputs.candidates.push(Candidate {
            display: source_label(&file).into_owned(),
            scope,
            computer: options.computer.clone(),
            location: Location::File(file),
        });
    };
    if fs::metadata(&root)?.is_file() {
        ensure!(
            path.file_name().is_some_and(has_log_suffix),
            "Expected an IIS W3C or HTTPERR .log file with a #Fields header"
        );
        add(path.to_owned(), root);
    } else {
        for item in WalkDir::new(path).sort_by_file_name() {
            let item = match item {
                Ok(item) => item,
                Err(e) if e.depth() > 0 => {
                    inputs.issues.push(Issue {
                        source_id: String::new(),
                        path: source_label(e.path().unwrap_or(path)).into_owned(),
                        status: "Failed".into(),
                        reason: e.to_string(),
                    });
                    continue;
                }
                Err(e) => return Err(e).with_context(|| format!("Searching {}", path.display())),
            };
            if item.file_type().is_file() && has_log_suffix(item.file_name()) {
                let scope = root.join(item.path().strip_prefix(path)?);
                add(item.into_path(), scope);
            }
        }
    }
    Ok(inputs)
}

const ALERT_COLUMNS: &[&str] = &[
    "Comp",
    "Timestamp",
    "SourceFile",
    "SourceLine",
    "Site",
    "ClientIP",
    "ServerIP",
    "Method",
    "URIStem",
    "URIQuery",
    "Status",
    "Substatus",
    "Win32Status",
    "UserAgent",
    "RuleTitle",
    "RuleID",
    "Level",
    "RuleAuthor",
    "RuleSource",
    "LogType",
    "ErrorReason",
    "QueueName",
    "SiteID",
    "StreamID",
    "ClientPort",
    "HTTPVersion",
    "LoggedURI",
];
const LOG_COLUMNS: &[&str] = &[
    "SourceFile",
    "Status",
    "Requests",
    "MalformedRows",
    "Reason",
    "HTTPERRRecords",
];

enum Writer {
    Csv(Box<csv::Writer<File>>),
    Jsonl(BufWriter<File>),
    Report,
}

struct Table {
    writer: Writer,
    columns: &'static [&'static str],
    report: Option<report::Rows>,
}

impl Table {
    fn create(
        dir: &Path,
        name: &str,
        format: Format,
        columns: &'static [&'static str],
    ) -> Result<Self> {
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(format!("{name}.{}", format.extension())))?;
        let writer = match format {
            Format::Csv => {
                let mut w = csv::Writer::from_writer(file);
                w.write_record(columns)?;
                Writer::Csv(Box::new(w))
            }
            Format::Jsonl => Writer::Jsonl(BufWriter::new(file)),
        };
        Ok(Self {
            writer,
            columns,
            report: None,
        })
    }

    fn row(&mut self, row: &Map<String, Value>) -> Result<()> {
        match &mut self.writer {
            Writer::Csv(w) => w.write_record(self.columns.iter().map(|k| match row.get(*k) {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(s)) => s.clone(),
                Some(v) => v.to_string(),
            }))?,
            Writer::Jsonl(w) => {
                let ordered: Map<_, _> = self
                    .columns
                    .iter()
                    .map(|k| ((*k).to_owned(), row.get(*k).cloned().unwrap_or(Value::Null)))
                    .collect();
                serde_json::to_writer(&mut *w, &ordered)?;
                w.write_all(b"\n")?;
            }
            Writer::Report => {}
        }
        Ok(())
    }

    fn alert(&mut self, row: Map<String, Value>, index: usize) -> Result<()> {
        self.row(&row)?;
        if let Some(report) = self.report.as_mut() {
            report.push(row, index)?;
        }
        Ok(())
    }

    fn finish(self) -> Result<()> {
        match self.writer {
            Writer::Csv(mut w) => {
                w.flush()?;
                w.into_inner()?.sync_all()?;
            }
            Writer::Jsonl(w) => w.into_inner()?.sync_all()?,
            Writer::Report => {}
        }
        Ok(())
    }
}

/// Stops reading a file without a supported IIS or HTTPERR header.
#[derive(Debug)]
struct UnsupportedFormat;
impl std::fmt::Display for UnsupportedFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("No supported IIS W3C or HTTPERR #Fields declaration in the first 4 KiB")
    }
}
impl std::error::Error for UnsupportedFormat {}

struct Scan<'a> {
    rules: &'a sigma::RuleSet,
    detections: Vec<(&'a sigma_rust::Rule, &'a sigma::Detection)>,
    alerts: Table,
    excluded: sigma::HttpErrorExclusions,
    hits: BTreeMap<(String, String), u64>,
    /// Matches of rules that correlations refer to, and the alert columns of their requests.
    kept: Vec<sigma_rust::TimestampedEvent<'a>>,
    kept_rows: kept_rows::KeptRows,
}

impl<'a> Scan<'a> {
    fn alert(&mut self, mut row: Map<String, Value>, i: usize) -> Result<()> {
        let (rule, d) = self.detections[i];
        for (key, v) in [
            ("RuleTitle", json!(rule.title)),
            ("RuleID", json!(rule.id)),
            ("Level", json!(d.level)),
            ("RuleAuthor", json!(rule.author)),
            ("RuleSource", json!(d.source)),
        ] {
            row.insert(key.into(), v);
        }
        self.alerts.alert(row, i)?;
        *self
            .hits
            .entry((d.level.clone(), rule.title.clone()))
            .or_default() += 1;
        Ok(())
    }

    fn request(&mut self, r: w3c::Record<'_>, log: &Candidate) -> Result<()> {
        let event = r.event();
        let hits = matching(&self.detections, &event);
        if hits.is_empty() {
            return Ok(());
        }
        self.matches(r, log, event, &hits)
    }

    fn matches(
        &mut self,
        r: w3c::Record<'_>,
        log: &Candidate,
        event: sigma_rust::Event,
        hits: &[usize],
    ) -> Result<()> {
        let web_site = site(&log.scope);
        let mut row = Map::new();
        for (out, key) in [
            ("Site", "s-sitename"),
            ("ClientIP", "c-ip"),
            ("ServerIP", "s-ip"),
            ("Method", "cs-method"),
            ("URIStem", "cs-uri-stem"),
            ("URIQuery", "cs-uri-query"),
            ("Status", "sc-status"),
            ("Substatus", "sc-substatus"),
            ("Win32Status", "sc-win32-status"),
            ("UserAgent", "cs-user-agent"),
        ] {
            row.insert(out.into(), r.fields.get(key).cloned().unwrap_or_default());
        }
        r.add_log_fields(&mut row);
        if !r.is_http_error() && row["Site"].is_null() {
            row.insert("Site".into(), json!(web_site));
        }
        let comp = r
            .fields
            .get("s-computername")
            .and_then(Value::as_str)
            .or(log.computer.as_deref());
        // An anonymous offline volume still has a display label. Do not use
        // that placeholder as evidence that two logs came from the same host.
        let display_comp = comp
            .or_else(|| (!matches!(log.location, Location::File(_))).then_some(OFFLINE_COMPUTER));
        row.insert("Comp".into(), json!(display_comp));
        row.insert("Timestamp".into(), json!(r.timestamp()));
        row.insert("SourceFile".into(), json!(log.display));
        row.insert("SourceLine".into(), json!(r.line));
        if let Location::Collected { observation, .. } = &log.location {
            row.insert("ObservationId".into(), json!(observation));
        }
        // Every base-rule hit for this physical source line shares one identity,
        // even if another line has identical content and time.
        let mut request = None;
        for &i in hits {
            let (rule, d) = self.detections[i];
            // HTTP.sys errors can describe connections that never reached a site.
            // Do not turn them into stages of an IIS request correlation.
            if r.is_http_error() {
                self.excluded.record(d);
            } else if d.referenced
                && let Some(timestamp) = r.datetime()
            {
                let id = match request {
                    Some(id) => id,
                    None => *request.insert(self.kept_rows.push(&row)?),
                };
                let mut kept = sigma::correlation_event(d, &event);
                if d.correlation_fields.iter().any(|f| f == sigma::LOG_SCOPE)
                    && let Some(scope) = sigma::log_scope(&r, comp, web_site, &log.scope)?
                {
                    // Never assemble an incident from different points in time.
                    let scope = match &log.location {
                        Location::Collected {
                            snapshot: Some(id), ..
                        } => json!([id, scope]).to_string(),
                        _ => scope,
                    };
                    kept.insert(sigma::LOG_SCOPE, scope);
                }
                kept.insert(sigma::REQUEST_ID, id as i64);
                self.kept.push(sigma_rust::TimestampedEvent {
                    event: kept,
                    timestamp,
                    rule,
                });
            }
            if d.standalone {
                self.alert(row.clone(), i)?;
            }
        }
        Ok(())
    }

    /// One alert per request that took part in a correlation, in request order.
    fn correlations(&mut self) -> Result<()> {
        let rules = self.rules;
        if self.kept.is_empty() || rules.correlations.is_empty() {
            return Ok(());
        }
        let evaluate = || rules.fired(&self.kept, |i| self.kept_rows.stem(i));
        let fired = if rayon::current_thread_index().is_some() {
            // collect -H already runs this step in the acquisition pool.
            evaluate()
        } else {
            // Standalone scans have no acquisition pool. Avoid Rayon's infallible
            // global initialization and retry with one worker on constrained hosts.
            let threads = std::thread::available_parallelism()
                .map_or(1, usize::from)
                .min(rules.correlations.len());
            let build = |n| rayon::ThreadPoolBuilder::new().num_threads(n).build();
            let pool = build(threads)
                .or_else(|_| {
                    // A partial pool releases its OS thread slots asynchronously.
                    std::thread::sleep(std::time::Duration::from_millis(25));
                    build(1)
                })
                .map_err(|e| {
                    anyhow::anyhow!("Could not start a worker for Sigma correlations: {e}")
                })?;
            pool.install(evaluate)
        }
        .context("Evaluating Sigma correlations")?;
        for (i, c) in fired {
            let correlation = &rules.correlations[c];
            let mut row = self.kept_rows.row(i)?;
            for (key, v) in [
                ("RuleTitle", json!(correlation.rule.title)),
                ("RuleID", json!(correlation.rule.id)),
                ("Level", json!(correlation.rule.level)),
                ("RuleAuthor", json!(correlation.rule.author)),
                ("RuleSource", json!(correlation.source)),
            ] {
                row.insert(key.into(), v);
            }
            self.alerts.alert(row, self.detections.len() + c)?;
            let level = correlation
                .rule
                .level
                .as_ref()
                .map(|l| json!(l).as_str().unwrap_or_default().to_owned())
                .unwrap_or_default();
            *self
                .hits
                .entry((level, correlation.rule.title.clone()))
                .or_default() += 1;
        }
        Ok(())
    }
}

fn matching(
    detections: &[(&sigma_rust::Rule, &sigma::Detection)],
    event: &sigma_rust::Event,
) -> Vec<usize> {
    detections
        .iter()
        .enumerate()
        .filter_map(|(i, (rule, _))| rule.is_match(event).then_some(i))
        .collect()
}

struct Outcome {
    status: &'static str,
    requests: u64,
    http_errors: u64,
    rejected: u64,
    reason: String,
}

#[derive(Default)]
struct Totals {
    web_logs: u64,
    requests: u64,
    http_errors: u64,
    rejected: u64,
    non_web: u64,
    read_errors: u64,
    unsupported: u64,
}

fn scan_log(
    scan: &mut Scan<'_>,
    log: &Candidate,
    sources: &[Source],
    raw_cache: &mut HashMap<PathBuf, RawVolume>,
    encoding: &'static encoding_rs::Encoding,
) -> Result<Outcome> {
    let mut stats = w3c::Stats::default();
    let outcome = |status, stats: &w3c::Stats, reason: String| Outcome {
        status,
        requests: stats.requests,
        http_errors: stats.http_errors,
        rejected: stats.rejected,
        reason,
    };
    if in_non_web_folder(&log.scope) {
        return Ok(outcome(
            "NotWeb",
            &stats,
            "FTP, SMTP and NNTP logs are not supported".into(),
        ));
    }
    let standard = is_log_path(&log.scope);
    let mut parser = w3c::Parser::new(encoding, site(&log.scope).is_some());
    let mut lines = w3c::Lines::new(|line, valid| {
        parser.line(line, valid, &mut stats, &mut |r| scan.request(r, log))
    });
    if !standard {
        lines.require_field_header(SNIFF_BYTES);
    }
    let read = match &log.location {
        Location::Collected { .. } => bail!("A collected log must never be reopened"),
        Location::File(path) => File::open(path)
            .map_err(anyhow::Error::from)
            .and_then(|mut f| Ok(io::copy(&mut f, &mut lines).map(drop)?)),
        Location::Planned { source, file } => {
            let mut record = crate::pagefile::failure(&sources[*source].computer, String::new());
            collect::copy_source(
                &sources[*source],
                file,
                raw_cache,
                false,
                &mut record,
                &mut lines,
                |_, _| Ok(()),
            )
            .map(drop)
        }
    };
    let read = match lines.finish(read.is_ok()) {
        Ok(()) => Some(read),
        Err(e) if e.is::<UnsupportedFormat>() => None,
        // Results could not be written: stop the scan.
        Err(e) => return Err(e),
    };
    let (web, records) = (parser.is_web_log(), parser.records());
    Ok(match read {
        None => outcome("UnsupportedFormat", &stats, UnsupportedFormat.to_string()),
        Some(Err(e)) => outcome(
            if records > 0 { "Partial" } else { "ReadError" },
            &stats,
            format!("{e:#}"),
        ),
        Some(Ok(())) if web => outcome("Scanned", &stats, String::new()),
        Some(Ok(())) if stats.non_web > 0 => outcome(
            "NotWeb",
            &stats,
            "FTP, SMTP and NNTP logs are not supported".into(),
        ),
        Some(Ok(())) => outcome(
            "UnsupportedFormat",
            &stats,
            "No supported IIS W3C or HTTPERR #Fields declaration".into(),
        ),
    })
}

/// Exit code 0 when every discovered log was read, or 3 when coverage is incomplete.
/// Matches alone do not change the exit code.
pub fn run(options: &Options) -> Result<u8> {
    if options.rule_notices {
        let mut stdout = io::stdout().lock();
        if let Err(err) = stdout
            .write_all(rule_notices().as_bytes())
            .and_then(|_| stdout.flush())
            && err.kind() != io::ErrorKind::BrokenPipe
        {
            return Err(err.into());
        }
        return Ok(0);
    }
    if let Some(computer) = &options.computer {
        ensure!(
            !computer.trim().is_empty() && !computer.chars().any(char::is_control),
            "Invalid computer label"
        );
    }
    let output = options
        .output
        .as_deref()
        .context("Missing result directory")?;
    let encoding = encoding(options.code_page)?;
    let html = options
        .html_summary
        .as_deref()
        .map(crate::html_summary::output_path)
        .transpose()?;
    let started = crate::model::utc_now();
    // Compile every rule before discovery so that a rule error leaves nothing behind.
    let rules = sigma::load(options.rules.as_deref())?;
    if !options.quiet {
        crate::ui::banner();
        crate::ui::field("Start time", crate::model::utc_now());
        crate::ui::field("Sigma rules", rules.len());
        crate::ui::blank_line();
        crate::ui::status("Finding IIS logs…");
        crate::ui::blank_line();
    }
    let Inputs {
        sources,
        candidates,
        mut issues,
    } = match &options.logs {
        Some(path) => log_candidates(options, path)?,
        None => planned_candidates(options)?,
    };
    // Skipped recovery partitions and similar exclusions are not gaps in coverage.
    issues.retain(|i| i.status == "Failed" || i.status == "Unsupported");
    fs::create_dir(output).context(
        "Cannot create new output directory (parent must exist; existing results are never overwritten)",
    )?;
    let mut scan = Scan {
        rules: &rules,
        detections: rules.detections(),
        alerts: Table::create(output, "SigmaAlerts", options.format, ALERT_COLUMNS)?,
        hits: BTreeMap::new(),
        excluded: sigma::HttpErrorExclusions::default(),
        kept: Vec::new(),
        kept_rows: kept_rows::KeptRows::new(output),
    };
    scan.alerts.report = html.as_ref().map(|_| report::Rows::default());
    let mut logs = Table::create(output, "ScannedLogs", options.format, LOG_COLUMNS)?;
    let mut totals = Totals::default();
    let mut raw_cache = HashMap::new();
    for log in &candidates {
        let outcome = scan_log(&mut scan, log, &sources, &mut raw_cache, encoding)
            .with_context(|| format!("Writing results for {}", log.display))?;
        match outcome.status {
            "Scanned" => totals.web_logs += 1,
            "Partial" => {
                totals.web_logs += 1;
                totals.read_errors += 1;
            }
            "ReadError" => totals.read_errors += 1,
            "NotWeb" => totals.non_web += 1,
            _ => {}
        }
        totals.requests += outcome.requests;
        totals.http_errors += outcome.http_errors;
        totals.rejected += outcome.rejected;
        // Other `.log` files under inetpub are web content, not evidence of a scan gap.
        if outcome.status == "UnsupportedFormat"
            && options.logs.is_none()
            && !is_log_path(&log.scope)
        {
            continue;
        }
        if outcome.status == "UnsupportedFormat" {
            totals.unsupported += 1;
        }
        if matches!(outcome.status, "ReadError" | "Partial") {
            crate::ui::diagnostic_field(
                "Could not read",
                &format!("{}: {}", log.display, outcome.reason),
            );
        }
        logs.row(&Map::from_iter([
            ("SourceFile".into(), json!(log.display)),
            ("Status".into(), json!(outcome.status)),
            ("Requests".into(), json!(outcome.requests)),
            ("HTTPERRRecords".into(), json!(outcome.http_errors)),
            ("MalformedRows".into(), json!(outcome.rejected)),
            ("Reason".into(), json!(outcome.reason)),
        ]))?;
    }
    for issue in &issues {
        logs.row(&Map::from_iter([
            (
                "SourceFile".into(),
                if issue.source_id.is_empty() {
                    json!(issue.path)
                } else {
                    json!(format!("{}: {}", issue.source_id, issue.path))
                },
            ),
            ("Status".into(), json!(issue.status)),
            ("Reason".into(), json!(issue.reason)),
        ]))?;
    }
    let correlation_warning = scan.excluded.warning();
    if let Some(warning) = &correlation_warning {
        crate::ui::diagnostic_field("Warning", warning);
    }
    scan.correlations()?;
    let Scan {
        mut alerts, hits, ..
    } = scan;
    let rows = alerts.report.take();
    alerts.finish()?;
    logs.finish()?;
    let matches: u64 = hits.values().sum();
    if let (Some(path), Some(rows)) = (html.as_deref(), rows) {
        let mut summary = report::Summary::new(&totals, &rules, issues.len(), rows);
        summary.correlation_warning = correlation_warning;
        crate::html_summary::publish_sigma(path, &started, &summary)?;
        if !options.quiet {
            crate::ui::field("HTML summary", path.display());
        }
    }
    if !options.quiet {
        crate::ui::blank_line();
        crate::ui::heading("Results Summary:");
        let label = if totals.http_errors > 0 {
            "IIS and HTTPERR logs"
        } else {
            "IIS web logs"
        };
        crate::ui::field(label, crate::ui::count(totals.web_logs));
        crate::ui::field("Requests", crate::ui::count(totals.requests));
        if totals.http_errors > 0 {
            crate::ui::field("HTTPERR records", crate::ui::count(totals.http_errors));
        }
        crate::ui::field("Malformed rows skipped", crate::ui::count(totals.rejected));
        if totals.non_web > 0 {
            crate::ui::field("FTP/SMTP/NNTP logs skipped", totals.non_web);
        }
        if !issues.is_empty() {
            crate::ui::field("Discovery errors", issues.len());
        }
        crate::ui::field("Rule matches", crate::ui::count(matches));
        let mut by_count: Vec<_> = hits.iter().collect();
        by_count.sort_by(|a, b| {
            level_rank(&b.0.0)
                .cmp(&level_rank(&a.0.0))
                .then(b.1.cmp(a.1))
                .then(a.0.1.cmp(&b.0.1))
        });
        for ((level, title), count) in by_count.into_iter().take(10) {
            crate::ui::field(
                &format!("  {level}"),
                format!("{} × {title}", crate::ui::count(*count)),
            );
        }
        crate::ui::field("Results saved", output.display());
    }
    if totals.read_errors > 0 || !issues.is_empty() {
        crate::ui::red_message(format_args!(
            "Incomplete scan: {} unreadable IIS log(s) and {} discovery issue(s). See ScannedLogs.{}.",
            totals.read_errors,
            issues.len(),
            options.format.extension()
        ));
        return Ok(3);
    }
    ensure!(
        totals.web_logs > 0,
        "No supported IIS W3C or HTTPERR logs were found. Supply files with a supported #Fields header. FTP, SMTP and NNTP logs are not supported. Results: {}",
        output.display()
    );
    Ok(0)
}

fn level_rank(level: &str) -> u8 {
    match level {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}
