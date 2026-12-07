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
    ui::{GREEN, RED, WHITE},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{HashMap, HashSet},
    io::{BufRead, Write},
    path::PathBuf,
};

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
    pub entropy: bool,
    pub yara: bool,
    pub yara_ruleset: crate::yara_scan::RuleSet,
    pub output: Output,
    pub output_explicit: bool,
    pub threads: usize,
    pub image_source: Option<usize>,
    pub image_hash: bool,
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

    pub fn label(self) -> String {
        let size = crate::collect::human_bytes(self.bytes).replace(' ', "");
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

pub fn default_artifacts(rules: &Rules, explicit: &[String], paging: bool) -> Vec<String> {
    let mut ids: Vec<String> = if explicit.is_empty() {
        rules
            .catalog
            .artifacts
            .iter()
            .filter(|d| paging || d.id != "windows.paging")
            .map(|d| d.id.clone())
            .collect()
    } else {
        explicit.to_vec()
    };
    if paging
        && (rules.has_family("windows.paging")
            || crate::catalog::DISK_MEMORY_FAMILIES
                .iter()
                .any(|id| rules.has_family(id)))
    {
        ids.push("windows.paging".into());
    }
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
        live_acquisition: None,
        entropy_scan: None,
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
    /// Color the wizard like the rest of Kumade's output: a green title, white
    /// questions and red errors.
    pub fn colored(mut self, enabled: bool) -> Self {
        self.colors = enabled;
        self
    }
    fn paint(&self, text: &str, color: console::Color) -> String {
        crate::ui::paint(text, color, self.colors)
    }
    fn say(&mut self, text: &str) -> Result<()> {
        let text = self.paint(text, WHITE);
        writeln!(self.output, "{text}")?;
        Ok(())
    }
    fn error(&mut self, text: &str) -> Result<()> {
        let text = self.paint(text, RED);
        writeln!(self.output, "{text}")?;
        Ok(())
    }
    fn line(&mut self, label: &str) -> Result<String> {
        // Catalog descriptions and volume labels are data, never terminal controls.
        let label: String = label
            .chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect();
        let label = self.paint(&label, WHITE);
        write!(self.output, "{label}")?;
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
            "Wizard cancelled; collection was not started"
        );
        Ok(value.to_owned())
    }
    pub fn yes(&mut self, label: &str, default: bool) -> Result<bool> {
        loop {
            let value = self.line(&format!(
                "{label}? ({}): ",
                if default { "Y/n" } else { "y/N" }
            ))?;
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
            let value = self.line(&format!("{label} [{default}]: "))?;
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
                self.error(&format!(
                    "Error: {label} cannot be enabled because {reason}."
                ))?;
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
fn ordered_categories(choices: &Choices, rules: &Rules) -> Vec<(String, Vec<String>, usize)> {
    let selected: HashSet<_> = choices.artifacts.iter().collect();
    let mut categories: Vec<(String, Vec<String>, usize)> = Vec::new();
    for d in &rules.catalog.artifacts {
        if choices.excluded_artifacts.contains(&d.id)
            || (choices.restrict_artifacts && !selected.contains(&d.id))
        {
            continue;
        }
        let category = match d.id.as_str() {
            "windows.paging" => "Paging".to_string(),
            "windows.hibernation" => "Hibernation".to_string(),
            _ => d.category.clone(),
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
    categories
}

/// The last disk group acquired before the process-memory YARA scan.
const HOT_DISK_GROUPS: usize = 5;

pub fn run<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    plan: &Plan,
    rules: &Rules,
    sizes: &Sizes,
    mut choices: Choices,
    windows: bool,
    live: bool,
) -> Result<Choices> {
    let title = prompt.paint("\nCollection wizard:", GREEN);
    writeln!(prompt.output, "{title}")?;
    if windows && live && !choices.output_explicit && prompt.yes("Full partition imaging", false)? {
        // Historical copies contribute artifact sizes, but are not live partition
        // choices. Keep the original plan index separate from the menu number.
        let image_sources: Vec<_> = plan
            .sources
            .iter()
            .enumerate()
            .filter(|(_, source)| source.snapshot.is_none())
            .collect();
        for (i, (_, source)) in image_sources.iter().enumerate() {
            let label = fs2::total_space(&source.root)
                .map(|b| crate::collect::human_bytes(b).replace(' ', ""))
                .unwrap_or_else(|_| "unknown size".into());
            prompt.say(&format!("  {}. {} ({label})", i + 1, source.id))?;
        }
        ensure!(
            !image_sources.is_empty(),
            "No source volumes available for imaging"
        );
        let menu_index = prompt.number("Source volume", 1, image_sources.len())? - 1;
        let index = image_sources[menu_index].0;
        let vss_unavailable = choices.vss_unavailable.clone();
        choices.vss = prompt.feature("VSS snapshot", vss_unavailable.as_deref(), choices.vss)?;
        choices.image_hash = prompt.yes("SHA-256 verification", false)?;
        choices.image_source = Some(index);
        let size = fs2::total_space(&plan.sources[index].root)
            .map(|b| crate::collect::human_bytes(b).replace(' ', ""))
            .unwrap_or_else(|_| "unknown size".into());
        prompt.say(&format!("Estimated transfer: {size}"))?;
        ensure!(
            prompt.yes("Start partition imaging", true)?,
            "Wizard cancelled; collection was not started"
        );
        return Ok(choices);
    }

    let live_windows = windows && live;
    if live_windows {
        let label = match choices.memory_bytes {
            Some(bytes) => format!(
                "RAM capture ({})",
                crate::collect::human_bytes(bytes).replace(' ', "")
            ),
            None => "RAM capture".into(),
        };
        let unavailable = choices.memory_unavailable.clone();
        choices.memory = prompt.feature(&label, unavailable.as_deref(), choices.memory)?;
        choices.live_info = prompt.yes("Live system inventory", choices.live_info)?;
        let unavailable = choices.vss_unavailable.clone();
        choices.vss = prompt.feature("VSS snapshot", unavailable.as_deref(), choices.vss)?;
    } else {
        // Offline sources have no live inventory, snapshots or processes. An explicit
        // --memory request stays as given; acquisition records it as unavailable.
        choices.live_info = false;
        choices.vss = false;
        choices.yara = false;
    }

    let categories = ordered_categories(&choices, rules);
    let selected: HashSet<_> = choices.artifacts.iter().cloned().collect();
    let incomplete_sources: HashSet<_> = plan
        .issues
        .iter()
        .filter(|issue| matches!(issue.status.as_str(), "Failed" | "Unsupported"))
        .map(|issue| &issue.source_id)
        .collect();
    choices.artifacts.clear();
    let mut yara_asked = !live_windows;
    for (category, ids, priority) in categories {
        if !yara_asked && priority > HOT_DISK_GROUPS {
            ask_yara(prompt, &mut choices)?;
            yara_asked = true;
        }
        let set = ids.iter().cloned().collect();
        let estimate = sizes.selected(plan, &set)?;
        let mut label = format!(
            "{} ({}; {} files/streams)",
            display_category(&category),
            estimate.label(),
            estimate.files
        );
        if estimate.files == 0 {
            // Discovery failures are recorded per source. Keep affected families
            // eligible so acquisition can retry and report any remaining gaps.
            let incomplete = plan.coverage.iter().any(|row| {
                set.contains(&row.artifact_id)
                    && row.status != "Excluded"
                    && incomplete_sources.contains(&row.source_id)
            });
            if !incomplete {
                prompt.say(&format!("{label} skipped"))?;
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
    choices.entropy = prompt.yes("High-entropy PE scan", choices.entropy)?;
    if windows && !choices.output_explicit {
        choices.output = if prompt.yes("VHDX output", false)? {
            Output::Vhdx
        } else if prompt.yes("E01 output", false)? {
            Output::E01
        } else if prompt.yes("ZIP output", false)? {
            Output::Zip
        } else {
            Output::Directory
        };
    }
    choices.threads = prompt.number("Acquisition workers", choices.threads, 128)?;
    let disk = sizes.selected(plan, &choices.artifacts.iter().cloned().collect())?;
    if live_windows && choices.memory {
        let mut total = disk;
        total.add_file(choices.memory_bytes)?;
        let ram = choices.memory_bytes.map_or_else(
            || "size unknown".to_owned(),
            |b| crate::collect::human_bytes(b).replace(' ', ""),
        );
        prompt.say(&format!(
            "Estimated transfer: {} (disk: {} across {} files/streams, RAM: {ram})",
            total.label(),
            disk.label(),
            disk.files
        ))?;
    } else {
        prompt.say(&format!(
            "Estimated transfer: {} ({} files/streams)",
            disk.label(),
            disk.files
        ))?;
    }
    ensure!(
        !choices.artifacts.is_empty()
            || choices.entropy
            || choices.live_info
            || choices.yara
            || choices.memory,
        "Nothing selected for collection"
    );
    ensure!(
        prompt.yes("Start collection", true)?,
        "Wizard cancelled; collection was not started"
    );
    Ok(choices)
}

fn ask_yara<R: BufRead, W: Write>(prompt: &mut Prompt<R, W>, choices: &mut Choices) -> Result<()> {
    let unavailable = choices.yara_unavailable.clone();
    choices.yara = prompt.feature(
        "Process-memory YARA scan",
        unavailable.as_deref(),
        choices.yara,
    )?;
    if choices.yara && !choices.local_yara {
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
    }
    Ok(())
}
