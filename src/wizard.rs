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

//! Acquisition planning, bounded copying and evidence verification.

//! Interactive planning; no snapshots, scans or evidence output are created until confirmation.
use crate::{
    catalog::Rules,
    discovery,
    model::*,
    raw::RawVolume,
    ui::{GREEN, ORANGE, RED, WHITE},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    io::{BufRead, Write},
    path::PathBuf,
};

#[derive(Debug)]
pub struct Cancelled;

impl fmt::Display for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Wizard cancelled; collection was not started")
    }
}

impl std::error::Error for Cancelled {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Output {
    Directory,
    Sftp,
    S3,
    Zip,
    Vhdx,
    E01,
}
#[derive(Clone, Debug)]
pub struct Choices {
    pub memory: bool,
    /// Save RAM as DumpIt's compressed Memory.zdmp; only asked when RAM capture is on.
    pub memory_compress: bool,
    pub memory_bytes: Option<u64>,
    pub artifacts: Vec<String>,
    pub restrict_artifacts: bool,
    pub excluded_artifacts: Vec<String>,
    pub local_yara: bool,
    /// Why RAM capture cannot be enabled (completes "because ..."), or None.
    pub memory_unavailable: Option<String>,
    /// Why a VSS snapshot cannot be created, or None.
    pub vss_unavailable: Option<String>,
    /// Why the process-memory YARA scan cannot run, or None.
    pub yara_unavailable: Option<String>,
    pub live_info: bool,
    pub vss: bool,
    pub vss_snapshots: Option<crate::vss_history::Selection>,
    pub entropy: bool,
    pub unsigned_pe: bool,
    pub yara: bool,
    pub file_yara: bool,
    /// Hunt persistence and collect the files its entries are or start.
    pub persistence: bool,
    pub yara_ruleset: crate::yara_scan::RuleSet,
    pub output: Output,
    pub output_explicit: bool,
    pub threads: usize,
}
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Estimate {
    pub bytes: u64,
    pub unknown: u64,
    pub files: u64,
}
impl Estimate {
    pub fn add_file(&mut self, size: Option<u64>) -> Result<()> {
        self.files += 1;
        match size {
            Some(n) => {
                self.bytes = self
                    .bytes
                    .checked_add(n)
                    .context("Transfer size estimate overflow")?
            }
            None => self.unknown += 1,
        }
        Ok(())
    }

    pub fn category_label(self, name: &str) -> String {
        format!("{name} ({}; {} files/streams)", self.label(), self.files)
    }

    pub fn label(self) -> String {
        let size = crate::collect::human_bytes(self.bytes);
        if self.unknown == 1 {
            format!("{size} known + 1 unknown-size item")
        } else if self.unknown > 1 {
            format!("{size} known + {} unknown-size items", self.unknown)
        } else {
            size
        }
    }
}
/// File identities, not artifact totals, are counted once in the combined estimate.
pub struct Sizes(HashMap<String, Option<u64>>);
impl Sizes {
    pub fn discover(plan: &Plan) -> Self {
        let mut devices = HashMap::<PathBuf, Option<RawVolume>>::new();
        let mut sizes = HashMap::new();
        for file in &plan.files {
            let mut size = file.before.as_ref().map(|v| v.size);
            if size.is_none()
                && let Some(device) = plan
                    .sources
                    .iter()
                    .find(|s| s.id == file.source_id)
                    .and_then(|s| s.raw_device.as_ref())
            {
                let raw = devices
                    .entry(device.clone())
                    .or_insert_with(|| RawVolume::open(device).ok());
                if let Some(raw) = raw {
                    match raw.stat(&file.relative_path, file.stream.as_deref()) {
                        Ok(stat) => size = Some(stat.size),
                        // A confirmed missing raw candidate is not a zero-byte file.
                        Err(e) if crate::raw::is_missing(&e) => continue,
                        Err(_) => {}
                    }
                }
            }
            sizes.insert(file.id.clone(), size);
        }
        Self(sizes)
    }
    pub fn selected(&self, plan: &Plan, ids: &HashSet<String>) -> Result<Estimate> {
        let mut out = Estimate::default();
        for file in plan
            .files
            .iter()
            .filter(|f| f.artifacts.iter().any(|id| ids.contains(id)))
        {
            if let Some(&size) = self.0.get(&file.id) {
                out.add_file(size)?;
            }
        }
        Ok(out)
    }
}

pub fn default_artifacts(rules: &Rules, explicit: &[String]) -> Vec<String> {
    let ids: Vec<String> = if explicit.is_empty() {
        rules
            .catalog
            .artifacts
            .iter()
            .filter(|d| d.id != "windows.paging")
            .map(|d| d.id.clone())
            .collect()
    } else {
        explicit.to_vec()
    };
    rules.expand_selection(&ids)
}
/// An empty explicit selection means no artifacts, whereas discovery's [] means all.
pub fn build_plan(
    sources: Vec<Source>,
    rules: &Rules,
    ids: &[String],
    memory: bool,
) -> Result<Plan> {
    if !ids.is_empty() {
        return discovery::build_plan(sources, rules, ids, memory);
    }
    let coverage = sources
        .iter()
        .flat_map(|source| {
            rules.catalog.artifacts.iter().map(move |d| Coverage {
                source_id: source.id.clone(),
                artifact_id: d.id.clone(),
                discovered: 0,
                status: "Excluded".into(),
                reason: "Not selected for collection".into(),
            })
        })
        .collect();
    Ok(Plan {
        schema_version: SCHEMA_VERSION,
        created_utc: utc_now(),
        catalog_sha256: rules.sha256.clone(),
        sources,
        files: vec![],
        coverage,
        issues: vec![],
        known_bytes: 0,
        unknown_sizes: 0,
        memory_requested: memory,
        source_volume_used_bytes: None,
        live_acquisition: None,
        file_scan: None,
        persistence: None,
        entropy_scan: None,
        unsigned_pe: None,
    })
}

pub struct Prompt<R, W> {
    input: R,
    output: W,
    colors: bool,
}
impl<R: BufRead, W: Write> Prompt<R, W> {
    pub fn new(input: R, output: W) -> Self {
        Self {
            input,
            output,
            colors: false,
        }
    }
    /// Enable terminal colors for prompts and status messages.
    pub fn colored(mut self, enabled: bool) -> Self {
        self.colors = enabled;
        self
    }
    fn paint(&self, text: &str, color: console::Color) -> String {
        crate::ui::paint(text, color, self.colors)
    }
    fn say(&mut self, text: &str, color: console::Color) -> Result<()> {
        let text = self.paint(text, color);
        writeln!(self.output, "{text}")?;
        Ok(())
    }
    fn error(&mut self, text: &str) -> Result<()> {
        self.say(text, RED)
    }
    fn line(&mut self, label: &str, choices: Option<&str>) -> Result<String> {
        // Catalog descriptions and volume labels are data, never terminal controls.
        let label: String = label
            .chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect();
        let label = self.paint(&label, GREEN);
        write!(self.output, "{label}")?;
        if let Some(choices) = choices {
            let choices = self.paint(choices, WHITE);
            write!(self.output, " {choices} ")?;
        }
        self.output.flush()?;
        let mut line = String::new();
        ensure!(
            std::io::Read::take(&mut self.input, 4097).read_line(&mut line)? > 0,
            "Wizard input ended; collection was not started. Use --no-wizard for unattended collection"
        );
        ensure!(line.len() <= 4096, "Wizard answer is too long");
        let value = line.trim();
        ensure!(
            !matches!(value.to_ascii_lowercase().as_str(), "q" | "quit"),
            Cancelled
        );
        Ok(value.to_owned())
    }
    pub fn yes(&mut self, label: &str, default: bool) -> Result<bool> {
        let choices = if default { "(Y/n):" } else { "(y/N):" };
        loop {
            let value = self.line(&format!("{label}?"), Some(choices))?;
            match value.to_ascii_lowercase().as_str() {
                "" => return Ok(default),
                "y" | "yes" => return Ok(true),
                "n" | "no" => return Ok(false),
                _ => self.error("Enter y, n, or q to cancel.")?,
            }
        }
    }
    fn number(&mut self, label: &str, default: usize, max: usize) -> Result<usize> {
        loop {
            let value = self.line(&format!("{label} [{default}]: "), None)?;
            if value.is_empty() {
                return Ok(default);
            }
            if let Ok(n) = value.parse::<usize>()
                && (1..=max).contains(&n)
            {
                return Ok(n);
            }
            self.error(&format!("Enter a number from 1 through {max}."))?;
        }
    }
    /// Ask about a feature, or explain in red why it cannot be enabled and move on.
    fn feature(&mut self, label: &str, unavailable: Option<&str>, default: bool) -> Result<bool> {
        match unavailable {
            Some(reason) => {
                self.error(&format!("{label} cannot be enabled because {reason}."))?;
                Ok(false)
            }
            None => self.yes(label, default),
        }
    }
}

/// Turn a host-check error into the end of "... cannot be enabled because <reason>".
pub fn unavailable_reason(error: &anyhow::Error) -> String {
    let text = format!("{error:#}");
    if text.contains("native-architecture build") {
        return match text
            .split("use Kumade's ")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
        {
            Some(build) => format!(
                "this Kumade build does not match the Windows architecture; use the {build} build"
            ),
            None => "this Kumade build does not match the Windows architecture".into(),
        };
    }
    if text.contains("elevated Administrator") {
        return "Kumade is not running as Administrator".into();
    }
    if text.contains("Cannot find") && text.contains("DumpIt") {
        return "DumpIt.exe was not found".into();
    }
    if text.contains("Unrecognized DumpIt SHA-256") {
        return "DumpIt.exe is not a recognized DumpIt release".into();
    }
    if text.contains("DumpIt executable does not match") {
        return "DumpIt.exe does not match the Windows architecture".into();
    }
    let line = text
        .lines()
        .next()
        .unwrap_or_default()
        .trim_end_matches('.');
    let mut chars = line.chars();
    match chars.next() {
        Some(first) => first.to_lowercase().chain(chars).collect(),
        None => "it is unavailable".into(),
    }
}
fn display_category(s: &str) -> &str {
    match s {
        "EventLogs" => "Windows event logs",
        "Registry" => "Registry hives",
        "FileExistence" => "File existence artifacts",
        "FileSystem" => "NTFS and file system artifacts",
        "ProcessExecution" => "Process execution artifacts",
        "FileAndFolderOpening" => "File and folder opening artifacts",
        "SecurityProducts" => "Security product artifacts",
        "Credentials" => "DPAPI keys and saved credentials",
        "BrowserActivity" => "Browser artifacts",
        "ServerRoles" => "Server role artifacts",
        "OperatingSystem" => "Operating system logs",
        "Paging" => "Custom paging artifacts",
        "Hibernation" => "Hibernation file only (hiberfil.sys)",
        "Swapfile" => "Disk swapfile (swapfile.sys)",
        "CrashDump" => "Existing Windows crash dump (MEMORY.DMP)",
        "Minidumps" => "Existing Windows minidumps",
        "CrashDumps" => "Existing Windows crash dumps and minidumps",
        "Memory" => "Other memory artifacts",
        _ => s,
    }
}

/// Catalog categories in acquisition order, with the earliest disk group of each.
pub fn ordered_categories(
    rules: &Rules,
    include: impl Fn(&str) -> bool,
) -> Vec<(&str, Vec<String>, usize)> {
    let mut categories: Vec<(&str, Vec<String>, usize)> = Vec::new();
    for d in &rules.catalog.artifacts {
        if !include(&d.id) {
            continue;
        }
        let category = match d.id.as_str() {
            "windows.paging" => "Paging",
            "windows.hibernation" => "Hibernation",
            _ => &d.category,
        };
        let priority = crate::ordering::artifact_priority(&d.id);
        match categories.iter_mut().find(|(name, _, _)| *name == category) {
            Some((_, ids, earliest)) => {
                ids.push(d.id.clone());
                *earliest = (*earliest).min(priority);
            }
            None => categories.push((category, vec![d.id.clone()], priority)),
        }
    }
    // Stable: categories in the same group keep their catalog order.
    categories.sort_by_key(|(_, _, priority)| *priority);
    for (name, _, _) in &mut categories {
        *name = display_category(name);
    }
    categories
}

/// Discovery failures can leave a selected family with no known matches.
pub fn incomplete_artifacts(plan: &Plan) -> HashSet<&str> {
    let sources: HashSet<_> = plan
        .issues
        .iter()
        .filter(|issue| matches!(issue.status.as_str(), "Failed" | "Unsupported"))
        .map(|issue| &issue.source_id)
        .collect();
    plan.coverage
        .iter()
        .filter(|row| {
            row.status != "Excluded"
                && (row.status == "Unknown" || sources.contains(&row.source_id))
        })
        .map(|row| row.artifact_id.as_str())
        .collect()
}

/// The last disk group acquired before the process-memory YARA scan.
const HOT_DISK_GROUPS: usize = 5;

pub fn run<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    preflight: impl FnOnce(&Choices) -> Result<Plan>,
    rules: &Rules,
    choices: Choices,
    windows: bool,
    live: bool,
) -> Result<Choices> {
    Ok(run_with_preview(prompt, preflight, rules, choices, windows, live)?.0)
}

/// Return the metadata preview so callers can budget the confirmed selection before live capture.
pub fn run_with_preview<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    preflight: impl FnOnce(&Choices) -> Result<Plan>,
    rules: &Rules,
    mut choices: Choices,
    windows: bool,
    live: bool,
) -> Result<(Choices, Plan)> {
    ask_volatile_options(prompt, &mut choices, windows && live)?;
    finish_with_preview(prompt, preflight, rules, choices, windows, live)
}

/// Ask the two questions that decide whether volatile staging will be written.
pub fn ask_volatile_options<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    choices: &mut Choices,
    live_windows: bool,
) -> Result<()> {
    let title = prompt.paint("\nCollection wizard:", GREEN);
    writeln!(prompt.output, "{title}")?;
    if live_windows {
        let label = match choices.memory_bytes {
            Some(bytes) => format!("RAM capture ({})", crate::collect::human_bytes(bytes)),
            None => "RAM capture".into(),
        };
        let unavailable = choices.memory_unavailable.clone();
        choices.memory = prompt.feature(&label, unavailable.as_deref(), choices.memory)?;
        choices.memory_compress =
            choices.memory && prompt.yes("Compress RAM dump", choices.memory_compress)?;
        choices.live_info = prompt.yes("Live system inventory", choices.live_info)?;
    } else {
        // Offline acquisition keeps an explicit RAM request to report it as unavailable.
        choices.live_info = false;
    }
    Ok(())
}

/// Continue after the caller has checked the selected volatile staging path.
pub fn finish_with_preview<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    preflight: impl FnOnce(&Choices) -> Result<Plan>,
    rules: &Rules,
    mut choices: Choices,
    windows: bool,
    live: bool,
) -> Result<(Choices, Plan)> {
    let live_windows = windows && live;
    if live_windows {
        if let Some(reason) = &choices.vss_unavailable {
            prompt.error(&format!(
                "VSS snapshot options are unavailable because {reason}."
            ))?;
            choices.vss = false;
            choices.vss_snapshots = None;
        } else {
            use crate::vss_history::Selection;
            choices.vss = prompt.yes("Copy from new VSS snapshot", choices.vss)?;
            let selection = choices.vss_snapshots.take();
            if let Some(scope) = &selection {
                prompt.say(
                    &format!("Historical scope from --vss-snapshots: {scope}"),
                    WHITE,
                )?;
            }
            if prompt.yes("Historical VSS snapshots", selection.is_some())? {
                choices.vss_snapshots = Some(selection.unwrap_or(Selection::All));
            }
        }
    } else {
        choices.vss = false;
        choices.vss_snapshots = None;
        choices.yara = false;
    }

    let plan = preflight(&choices)?;
    let sizes = Sizes::discover(&plan);
    let selected: HashSet<_> = choices.artifacts.iter().cloned().collect();
    let categories = ordered_categories(rules, |id| {
        !choices
            .excluded_artifacts
            .iter()
            .any(|excluded| excluded == id)
            && (!choices.restrict_artifacts || selected.contains(id))
    });
    let incomplete = incomplete_artifacts(&plan);
    choices.artifacts.clear();
    let mut yara_asked = !live_windows;
    for (category, ids, priority) in categories {
        if !yara_asked && priority > HOT_DISK_GROUPS {
            ask_yara(prompt, &mut choices)?;
            yara_asked = true;
        }
        let set = ids.iter().cloned().collect();
        let estimate = sizes.selected(&plan, &set)?;
        let mut label = estimate.category_label(category);
        if estimate.files == 0 {
            if !ids.iter().any(|id| incomplete.contains(id.as_str())) {
                prompt.say(&format!("{label} skipped"), ORANGE)?;
                continue;
            }
            label.push_str(" [discovery incomplete]");
        }
        if prompt.yes(&label, ids.iter().any(|id| selected.contains(id)))? {
            choices.artifacts.extend(ids);
        }
    }
    if !yara_asked {
        ask_yara(prompt, &mut choices)?;
    }
    let image_input = plan.sources.iter().any(|source| source.image.is_some());
    if !image_input {
        choices.entropy = prompt.yes("High-entropy PE scan", choices.entropy)?;
        choices.file_yara = prompt.yes(
            "Scan files with YARA and collect matches",
            choices.file_yara,
        )?;
        if choices.file_yara && !choices.yara && !choices.local_yara {
            ask_ruleset(prompt, &mut choices)?;
        }
        if choices.file_yara {
            prompt.say("Additional YARA matches are unknown until scanning and excluded from the size estimate.", WHITE)?;
        }
    }
    choices.unsigned_pe = prompt.yes("Collect unsigned EXE candidates", choices.unsigned_pe)?;
    if choices.unsigned_pe {
        prompt.say("Signature checks read the selected .exe files and Windows catalogs. Additional files are excluded from the size estimate.", WHITE)?;
    }
    choices.persistence = prompt.yes(
        "Hunt persistence and collect the files it starts",
        choices.persistence,
    )?;
    if windows && !choices.output_explicit {
        choices.output = if !image_input && prompt.yes("VHDX output", false)? {
            Output::Vhdx
        } else if !image_input && prompt.yes("E01 output", false)? {
            Output::E01
        } else if prompt.yes("ZIP output", false)? {
            Output::Zip
        } else {
            Output::Directory
        };
    }
    choices.threads = prompt.number("Acquisition workers", choices.threads, 128)?;
    let disk = sizes.selected(&plan, &choices.artifacts.iter().cloned().collect())?;
    if live_windows && choices.memory {
        let mut total = disk;
        total.add_file(choices.memory_bytes)?;
        let mut ram = choices
            .memory_bytes
            .map_or_else(|| "size unknown".to_owned(), crate::collect::human_bytes);
        if choices.memory_compress {
            ram.push_str(" before compression");
        }
        prompt.say(
            &format!(
                "Estimated transfer: {} (disk: {} across {} files/streams, RAM: {ram})",
                total.label(),
                disk.label(),
                disk.files
            ),
            WHITE,
        )?;
    } else {
        prompt.say(
            &format!(
                "Estimated transfer: {} ({} files/streams)",
                disk.label(),
                disk.files
            ),
            WHITE,
        )?;
    }
    ensure!(
        !choices.artifacts.is_empty()
            || choices.entropy
            || choices.unsigned_pe
            || choices.live_info
            || choices.yara
            || choices.file_yara
            || choices.memory,
        "Nothing selected for collection"
    );
    ensure!(prompt.yes("Start collection", true)?, Cancelled);
    Ok((choices, plan))
}

fn ask_yara<R: BufRead, W: Write>(prompt: &mut Prompt<R, W>, choices: &mut Choices) -> Result<()> {
    let unavailable = choices.yara_unavailable.clone();
    choices.yara = prompt.feature(
        "Process-memory YARA scan",
        unavailable.as_deref(),
        choices.yara,
    )?;
    if choices.yara && !choices.local_yara {
        ask_ruleset(prompt, choices)?;
    }
    Ok(())
}

fn ask_ruleset<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    choices: &mut Choices,
) -> Result<()> {
    let default = match choices.yara_ruleset {
        crate::yara_scan::RuleSet::Core => 1,
        crate::yara_scan::RuleSet::Extended => 2,
        crate::yara_scan::RuleSet::Full => 3,
    };
    choices.yara_ruleset =
        match prompt.number("YARA Forge rules (1 Core, 2 Extended, 3 Full)", default, 3)? {
            1 => crate::yara_scan::RuleSet::Core,
            2 => crate::yara_scan::RuleSet::Extended,
            _ => crate::yara_scan::RuleSet::Full,
        };
    Ok(())
}
