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

/// The wizard stopped before anything was started; the text says what did not happen.
#[derive(Debug)]
pub struct Cancelled(pub &'static str);

impl Cancelled {
    pub const COLLECTION: Self = Self("collection was not started");
    pub const SHORTCUT: Self = Self("no shortcut was created");
}

impl fmt::Display for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Wizard cancelled; {}", self.0)
    }
}

impl std::error::Error for Cancelled {}

/// What `?` prints for each question. Keep these in step with the collection wizard guide.
pub(crate) mod help {
    pub const RAM: &str =
        "Acquire physical memory first, before later steps change it. Kumade runs a separately
supplied DumpIt toolkit from tools\\DumpIt beside kumade.exe and also copies the active
pagefiles and the swapfile. It needs an elevated, native-architecture build.
The dump is about the size of the installed RAM.";
    pub const COMPRESS_RAM: &str =
        "Save RAM as DumpIt's compressed Memory.zdmp instead of Memory.dmp. It is usually
much smaller and can finish sooner on a slow destination, but most memory analyzers,
including Volatility and MemProcFS, need it decompressed first.";
    pub const LIVE_INFO: &str =
        "Record volatile state with read-only queries: processes, network connections,
accounts, services, security settings and more, saved in the LiveInfo folder.
The fast queries run right after RAM and the slower ones after the hot disk artifacts.";
    pub const NEW_VSS: &str =
        "Create a temporary Volume Shadow Copy after you confirm and read the current disk
artifacts from it, so they come from one point in time. The snapshot is
crash-consistent, does not coordinate application writers and is released after
collection.";
    pub const OLD_VSS: &str =
        "Also copy matching artifacts from the snapshots that already exist, to recover earlier
versions of files. Yes means all existing snapshots. Their files are saved
separately, even when the content is identical.";
    pub const PROCESS_YARA: &str =
        "Scan the memory of running processes with YARA rules after the hot disk artifacts
are saved. Results go to the ScanResults/YaraScan folder. Matches are hunting
leads, not malware verdicts. It needs an elevated, native-architecture build.
Rules come from the binary's bundled pack, --yara-rules or a YARA Forge download.";
    pub const RULESET: &str =
        "YARA Forge packages: 1 Core has the rules with the fewest false positives,
2 Extended adds more rules and 3 Full has every rule. A larger package finds more
but takes longer and gives more matches to review.";
    pub const ENTROPY: &str =
        "Look through the selected volumes for executable (PE) files whose content looks
packed, encrypted or obfuscated, and collect them. It reads many files and can take
a long time. The results are packing candidates, not malware verdicts.";
    pub const FILE_YARA: &str =
        "After the selected artifacts are saved, scan the files on the selected sources with
YARA. Matching files outside the artifact catalog are eligible for collection.
Exclusions and size budgets still apply. The scan skips and reports files larger
than 256 MiB by default. Choose the file bundle separately from the process scan.";
    pub const UNSIGNED_PE: &str =
        "Check .exe files for a missing or unverifiable signature, including Windows catalog
signatures, and collect the candidates for review. An unsigned file is not proof of
malware.";
    pub const PERSISTENCE: &str =
        "Check Run keys, services, scheduled tasks, startup folders, WMI subscriptions and
other autostart locations, rate each entry and collect the files that entries rated
LOW or higher are or start. The results include ScanResults/Persistence.csv.";
    pub const VHDX: &str =
        "Save the collection in an NTFS VHDX virtual disk. It keeps NTFS streams and
metadata in one image file. Answer No to all three formats for a plain folder.";
    pub const E01: &str =
        "Save the collection as compressed, segmented E01 files with the same NTFS layout as
VHDX. Answer No to all three formats for a plain folder.";
    pub const ZIP: &str =
        "Save the collection as one compressed ZIP archive. Kumade reads it back to check the
SHA-256 of every file. Answer No for a plain folder.";
    pub const ZIP_RECIPIENT: &str =
        "Encrypt the ZIP, including file names and reports, for the analyst's age public key.
On the analyst computer, run kumade create-encryption-keys -o keys.
Use encryption-key.pub or its age1pq1… public key. Shortcuts store the public key.
Keep private-encryption-key on the analyst computer for kumade decrypt.
Back it up. If you lose the private key, you cannot recover the ZIP.";
    pub const LOW_PRIORITY: &str =
        "Ask the operating system to give other work priority for CPU and disk access.
Limit acquisition to two workers. Collection can take longer on a busy computer.";
    pub const WORKERS: &str =
        "How many files Kumade copies at the same time (1-128). More workers can be faster
on SSDs but add load to the computer being collected. The default is the number of
logical CPUs, up to 4. Low priority limits both the default and the maximum to 2.";
    pub const CASE: &str = "Add an optional case ID, examiner name and notes to the sealed records.
Kumade also sends them in the SFTP delivery details. Leave a field blank to skip it.
Enter one note per line and finish with a blank line. Do not enter passwords or keys.";
    pub const SHORTCUT_CASE: &str =
        "Add an optional case ID, examiner name and notes to every collection the shortcut makes.
The shortcut stores them in its command line, so anyone who can read the shortcut or
see the target's process list can read them. Leave a field blank to skip it. Enter one
note per line and finish with a blank line. Do not enter passwords or keys.";
    pub const CASE_NAME: &str =
        "Append the case ID after the computer name and UTC timestamp. Anyone who can
see the file name can read the ID, even when the ZIP is encrypted.";
    pub const START: &str =
        "Nothing has been written, snapshotted or scanned yet. Yes starts the collection
with these answers. No exits without changing anything.";
}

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
    pub case: crate::case_metadata::CaseOptions,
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
    pub no_yara_file_scan: bool,
    pub file_ruleset: crate::yara_scan::RuleSet,
    /// Hunt persistence and collect the files its entries are or start.
    pub persistence: bool,
    pub yara_ruleset: crate::yara_scan::RuleSet,
    pub output: Output,
    pub output_explicit: bool,
    pub zip_image: bool,
    pub zip_recipient: Option<crate::zip_output::Recipient>,
    pub low_priority: bool,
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

    pub fn category_label(self, name: &str, added: Estimate) -> String {
        let label = format!("{name} ({}; {} files/streams)", self.label(), self.files);
        if added.files == self.files {
            label
        } else {
            format!(
                "[adds {} / {} files/streams] {label}",
                added.label(),
                added.files
            )
        }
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
    pub(crate) fn size(&self, file: &crate::model::PlannedFile) -> Option<u64> {
        self.0.get(&file.id).copied().flatten()
    }
    pub fn selected(&self, plan: &Plan, ids: &HashSet<String>) -> Result<Estimate> {
        self.with_overlap(plan, ids, &[]).map(|(total, _)| total)
    }

    /// Count a stream once even if more than one definition in this choice
    /// matches. Show how much accepting the choice would add to prior answers.
    pub fn with_overlap(
        &self,
        plan: &Plan,
        ids: &HashSet<String>,
        prior: &[String],
    ) -> Result<(Estimate, Estimate)> {
        let prior: HashSet<_> = prior.iter().collect();
        let mut out = Estimate::default();
        let mut additional = Estimate::default();
        for file in plan
            .files
            .iter()
            .filter(|f| f.artifacts.iter().any(|id| ids.contains(id)))
        {
            if let Some(&size) = self.0.get(&file.id) {
                out.add_file(size)?;
                if !file.artifacts.iter().any(|id| prior.contains(id)) {
                    additional.add_file(size)?;
                }
            }
        }
        Ok((out, additional))
    }
}

pub use crate::collection_groups::{DPAPI, THUNDERBIRD};

pub fn default_artifacts(rules: &Rules, explicit: &[String]) -> Vec<String> {
    let ids: Vec<String> = if explicit.is_empty() {
        // windows.paging is a legacy alias for the separate disk memory families.
        rules
            .catalog
            .artifacts
            .iter()
            .filter(|d| d.activation().is_none())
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
        iis_discovery_issues: 0,
        issues: vec![],
        known_bytes: 0,
        unknown_sizes: 0,
        memory_requested: memory,
        source_volume_used_bytes: None,
        policy: None,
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
    shortcut: bool,
}
impl<R: BufRead, W: Write> Prompt<R, W> {
    pub fn new(input: R, output: W) -> Self {
        Self {
            input,
            output,
            colors: false,
            shortcut: false,
        }
    }
    /// Word cancellation and missing answers for the shortcut wizard, which collects nothing.
    pub fn for_shortcut(mut self) -> Self {
        self.shortcut = true;
        self
    }
    pub(crate) fn cancelled(&self) -> Cancelled {
        if self.shortcut {
            Cancelled::SHORTCUT
        } else {
            Cancelled::COLLECTION
        }
    }
    /// Enable terminal colors for prompts and status messages.
    pub fn colored(mut self, enabled: bool) -> Self {
        self.colors = enabled;
        self
    }
    pub(crate) fn paint(&self, text: &str, color: console::Color) -> String {
        crate::ui::paint(text, color, self.colors)
    }
    pub(crate) fn say(&mut self, text: &str, color: console::Color) -> Result<()> {
        let text = self.paint(text, color);
        writeln!(self.output, "{text}")?;
        Ok(())
    }
    pub(crate) fn error(&mut self, text: &str) -> Result<()> {
        self.say(text, RED)
    }
    /// Print a question's explanation, indented under it, before asking again.
    pub(crate) fn explain(&mut self, help: &str) -> Result<()> {
        for line in help.lines() {
            let line = self.paint(line, WHITE);
            writeln!(self.output, "  {line}")?;
        }
        Ok(())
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
        // Allow a complete 4 KiB answer followed by either LF or CRLF.
        if std::io::Read::take(&mut self.input, 4099).read_line(&mut line)? == 0 {
            anyhow::bail!(if self.shortcut {
                "Wizard input ended; no shortcut was created"
            } else {
                "Wizard input ended; collection was not started. Use --no-wizard for unattended collection"
            });
        }
        let line = line
            .strip_suffix("\r\n")
            .or_else(|| line.strip_suffix('\n'))
            .unwrap_or(&line);
        ensure!(line.len() <= 4096, "Wizard answer is too long");
        let value = line.trim();
        ensure!(
            !matches!(value.to_ascii_lowercase().as_str(), "q" | "quit"),
            self.cancelled()
        );
        Ok(value.to_owned())
    }
    /// Ask a yes/no question. `?` prints `help` and asks again.
    pub fn yes(&mut self, label: &str, default: bool, help: &str) -> Result<bool> {
        let choices = if default { "(Y/n/?):" } else { "(y/N/?):" };
        loop {
            let value = self.line(&format!("{label}?"), Some(choices))?;
            match value.to_ascii_lowercase().as_str() {
                "" => return Ok(default),
                "y" | "yes" => return Ok(true),
                "n" | "no" => return Ok(false),
                "?" => self.explain(help)?,
                _ => self.error("Enter y, n, ? for an explanation, or q to cancel.")?,
            }
        }
    }
    pub(crate) fn number(
        &mut self,
        label: &str,
        default: usize,
        max: usize,
        help: &str,
    ) -> Result<usize> {
        loop {
            let value = self.line(&format!("{label} [{default}, ?]: "), None)?;
            if value.is_empty() {
                return Ok(default);
            }
            if value == "?" {
                self.explain(help)?;
                continue;
            }
            if let Ok(n) = value.parse::<usize>()
                && (1..=max).contains(&n)
            {
                return Ok(n);
            }
            self.error(&format!(
                "Enter a number from 1 through {max}, or ? for an explanation."
            ))?;
        }
    }
    /// Ask for text. An empty answer takes `default`; without one, an answer is required.
    pub(crate) fn text(
        &mut self,
        label: &str,
        default: Option<&str>,
        help: &str,
    ) -> Result<String> {
        let shown = match default {
            Some(value) => format!("{label} [{value}, ?]: "),
            None => format!("{label} [?]: "),
        };
        loop {
            let value = self.line(&shown, None)?;
            match (value.as_str(), default) {
                ("?", _) => self.explain(help)?,
                ("", Some(value)) => return Ok(value.to_owned()),
                ("", None) => self.error("Enter a value, ? for an explanation, or q to cancel.")?,
                _ => return Ok(value),
            }
        }
    }
    /// Ask about a feature, or explain in red why it cannot be enabled and move on.
    fn feature(
        &mut self,
        label: &str,
        unavailable: Option<&str>,
        default: bool,
        help: &str,
    ) -> Result<bool> {
        match unavailable {
            Some(reason) => {
                self.error(&format!("{label} cannot be enabled because {reason}."))?;
                Ok(false)
            }
            None => self.yes(label, default, help),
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
/// Each question represents one independent choice. Display topics can span
/// both default and opt-in groups and never determine what the user selects.
#[derive(serde::Serialize)]
pub struct ChoiceGroup<'a> {
    pub label: &'a str,
    pub topic: &'a str,
    pub option: Option<&'static str>,
    pub cautions: &'static [crate::collection_groups::Caution],
    pub ids: Vec<String>,
    #[serde(skip)]
    pub priority: usize,
}

impl ChoiceGroup<'_> {
    pub fn title(&self) -> String {
        if self
            .label
            .get(..self.topic.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(self.topic))
        {
            self.label.to_owned()
        } else {
            format!("[{}] {}", self.topic, self.label)
        }
    }
}

/// Keep version 1 custom labels and their own groups. A custom default and
/// an opt-in bundle with the same display name must never share a question.
pub fn ordered_categories(rules: &Rules, include: impl Fn(&str) -> bool) -> Vec<ChoiceGroup<'_>> {
    let mut categories: Vec<ChoiceGroup<'_>> = Vec::new();
    let mut indices = HashMap::new();
    for d in &rules.catalog.artifacts {
        if !include(&d.id) {
            continue;
        }
        let group = d.group();
        let option = d.activation_hint(rules);
        let key = group.map_or(d.category.as_str(), |g| g.category.as_str());
        let position = *indices
            .entry((key, option, group.is_some()))
            .or_insert_with(|| {
                let label = match d.id.as_str() {
                    "windows.paging" => "Custom paging artifacts",
                    _ => group.map_or(
                        match key {
                            "Memory" => "Other memory artifacts",
                            "CrashDumps" => "Existing Windows crash dumps and minidumps",
                            _ => key,
                        },
                        |g| g.label.as_str(),
                    ),
                };
                categories.push(ChoiceGroup {
                    label,
                    topic: d.topic(),
                    option,
                    cautions: d.cautions(),
                    ids: Vec::new(),
                    priority: usize::MAX,
                });
                categories.len() - 1
            });
        let entry = &mut categories[position];
        entry.priority = entry
            .priority
            .min(crate::ordering::artifact_priority(&d.id));
        entry.ids.push(d.id.clone());
    }
    // Stable across ties. Disk reads still use each file's own priority.
    categories.sort_by_key(|g| g.priority);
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
pub(crate) const HOT_DISK_GROUPS: usize = 5;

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
    ask_volatile(prompt, choices, live_windows)
}

pub(crate) fn ask_volatile<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    choices: &mut Choices,
    live_windows: bool,
) -> Result<()> {
    if live_windows {
        let label = match choices.memory_bytes {
            Some(bytes) => format!("RAM capture ({})", crate::collect::human_bytes(bytes)),
            None => "RAM capture".into(),
        };
        let unavailable = choices.memory_unavailable.clone();
        choices.memory =
            prompt.feature(&label, unavailable.as_deref(), choices.memory, help::RAM)?;
        choices.memory_compress = choices.memory
            && prompt.yes(
                "Compress RAM dump",
                choices.memory_compress,
                help::COMPRESS_RAM,
            )?;
        choices.live_info =
            prompt.yes("Live system inventory", choices.live_info, help::LIVE_INFO)?;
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
        ask_vss(prompt, &mut choices)?;
    } else {
        choices.vss = false;
        choices.vss_snapshots = None;
        choices.yara = false;
    }

    let mut plan = preflight(&choices)?;
    if let Some(p) = &plan.policy {
        if !p.limits.is_empty() {
            prompt.say("Category estimates show matches before size limits. The combined estimate applies your limits.",WHITE)?;
        }
        for (id, source) in &p.targets {
            prompt.say(
                &format!("Target OS: {id} — {}", source.description()),
                WHITE,
            )?;
        }
    }
    let sizes = Sizes::discover(&plan);
    let incomplete = incomplete_artifacts(&plan);
    ask_categories(
        prompt,
        rules,
        &mut choices,
        live_windows,
        |category, ids, prior| {
            let set = ids.iter().cloned().collect();
            let (estimate, added) = sizes.with_overlap(&plan, &set, prior)?;
            let mut label = estimate.category_label(category, added);
            if estimate.files == 0 {
                if !ids.iter().any(|id| incomplete.contains(id.as_str())) {
                    return Ok(Category::Skip(format!("{label} skipped")));
                }
                label.push_str(" [discovery incomplete]");
            }
            Ok(Category::Ask(label))
        },
    )?;
    let image_input = plan.sources.iter().any(|source| source.image.is_some());
    ask_late_scans(prompt, &mut choices, !image_input, true)?;
    if windows && !choices.output_explicit {
        choices.output = if !image_input && prompt.yes("VHDX output", false, help::VHDX)? {
            Output::Vhdx
        } else if !image_input && prompt.yes("E01 output", false, help::E01)? {
            Output::E01
        } else if prompt.yes("ZIP output", false, help::ZIP)? {
            Output::Zip
        } else {
            Output::Directory
        };
    }
    match choices.output {
        Output::Vhdx | Output::E01 => ask_image_zip(prompt, &mut choices)?,
        Output::Zip => ask_zip_recipient(prompt, &mut choices)?,
        _ => {}
    }
    if !choices.low_priority {
        choices.low_priority = ask_low_priority(prompt)?;
    } else {
        prompt.say(
            "Low priority enabled (at most two acquisition workers)",
            WHITE,
        )?;
    }
    let limit = crate::priority::worker_limit(choices.low_priority);
    choices.threads = prompt.number(
        "Acquisition workers",
        choices.threads.min(limit),
        limit,
        help::WORKERS,
    )?;
    let local = !matches!(choices.output, Output::Sftp | Output::S3);
    ask_case(prompt, &mut choices.case, local)?;
    let selected = choices.artifacts.iter().cloned().collect::<HashSet<_>>();
    if plan.policy.is_some() {
        // The preview considered optional families so their sizes could be
        // shown. Only reserve bytes for the choices the examiner accepted.
        plan.files.retain_mut(|f| {
            f.artifacts.retain(|id| selected.contains(id));
            !f.artifacts.is_empty()
        });
        plan.known_bytes = plan
            .files
            .iter()
            .filter_map(|f| f.before.as_ref())
            .map(|b| b.size)
            .sum();
        plan.unknown_sizes = plan.files.iter().filter(|f| f.before.is_none()).count() as u64;
        crate::selection::apply(&mut plan, 0)?;
    }
    let disk = sizes.selected(&plan, &selected)?;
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
    ensure!(
        prompt.yes("Start collection", true, help::START)?,
        Cancelled::COLLECTION
    );
    Ok((choices, plan))
}

/// Windows expands `%NAME%` in a shortcut's arguments when it opens the shortcut.
pub(crate) const SHORTCUT_PERCENT: &str = "A shortcut cannot store % in case information because Windows replaces %NAME% with an environment variable when it opens the shortcut";

/// Keep command-line values and append any extra notes in entry order. `local`
/// offers the case ID in generated names, which remote destinations keep unchanged.
pub(crate) fn ask_case<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    case: &mut crate::case_metadata::CaseOptions,
    local: bool,
) -> Result<()> {
    use crate::case_metadata::{FIELD_BYTES, MAX_NOTES, NOTE_BYTES, validate_text};
    let shortcut = prompt.shortcut;
    let help = if shortcut {
        help::SHORTCUT_CASE
    } else {
        help::CASE
    };
    let details = &mut case.metadata;
    let label = if details.is_empty() {
        "Add case information"
    } else {
        "Add to the case information supplied on the command line"
    };
    if !prompt.yes(label, false, help)? {
        return Ok(());
    }

    let mut optional = |label: &str, limit| -> Result<Option<String>> {
        loop {
            let value = prompt.line(label, Some("[optional, ?]:"))?;
            match value.as_str() {
                "" => return Ok(None),
                "?" => prompt.explain(help)?,
                _ if shortcut && value.contains('%') => prompt.error(SHORTCUT_PERCENT)?,
                _ => match validate_text(&value, label, limit) {
                    Ok(()) => return Ok(Some(value)),
                    Err(e) => prompt.error(&e.to_string())?,
                },
            }
        }
    };
    if details.case_id.is_none() {
        details.case_id = optional("Case ID", FIELD_BYTES)?;
    }
    if details.examiner.is_none() {
        details.examiner = optional("Examiner", FIELD_BYTES)?;
    }
    while details.notes.len() < MAX_NOTES {
        let Some(note) = optional("Note (Enter to finish)", NOTE_BYTES)? else {
            break;
        };
        details.notes.push(note);
    }
    if details.notes.len() == MAX_NOTES {
        prompt.say(
            &format!("Maximum of {MAX_NOTES} case notes reached."),
            WHITE,
        )?;
    }
    if details.case_id.is_some() && !case.case_in_name && local {
        case.case_in_name = prompt.yes(
            "Include the case ID in generated names",
            false,
            help::CASE_NAME,
        )?;
    }
    Ok(())
}

/// An explicit recipient must never be downgraded to plain ZIP by the wizard.
pub(crate) fn ask_image_zip<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    choices: &mut Choices,
) -> Result<()> {
    choices.zip_image = choices.zip_recipient.is_some() || choices.zip_image || prompt.yes(
        "Package the image in one ZIP",
        false,
        "Save a VHDX or all E01 segments and their report in one verified ZIP. You can encrypt it next. The destination must be an NTFS drive, not exFAT. A VHDX ZIP needs free space of at least twice the collection size.",
    )?;
    if choices.zip_image {
        ask_zip_recipient(prompt, choices)?;
    }
    Ok(())
}

pub(crate) fn ask_zip_recipient<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    choices: &mut Choices,
) -> Result<()> {
    if choices.zip_recipient.is_none()
        && prompt.yes(
            "Encrypt ZIP with a post-quantum age public key",
            false,
            help::ZIP_RECIPIENT,
        )?
    {
        loop {
            let input = prompt.text(
                "age public key or public key file",
                None,
                help::ZIP_RECIPIENT,
            )?;
            match crate::zip_output::Recipient::resolve(&input) {
                Ok(key) => {
                    choices.zip_recipient = Some(key);
                    break;
                }
                Err(error) => prompt.error(&error.to_string())?,
            }
        }
    }
    if let Some(key) = &choices.zip_recipient {
        prompt.say(&format!("ZIP encryption: {}", key.description()), WHITE)?;
    }
    Ok(())
}

/// Ask the collection questions for a shortcut that runs on another computer later.
/// Nothing on this computer is checked or discovered, so there are no size estimates.
pub fn shortcut_choices<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    rules: &Rules,
) -> Result<Choices> {
    let mut choices = Choices {
        case: Default::default(),
        memory: false,
        memory_compress: false,
        memory_bytes: None,
        artifacts: default_artifacts(rules, &[]),
        restrict_artifacts: false,
        excluded_artifacts: vec![],
        local_yara: false,
        memory_unavailable: None,
        vss_unavailable: None,
        yara_unavailable: None,
        live_info: true,
        vss: false,
        vss_snapshots: None,
        entropy: false,
        unsigned_pe: false,
        yara: false,
        file_yara: false,
        persistence: true,
        no_yara_file_scan: false,
        file_ruleset: Default::default(),
        yara_ruleset: crate::yara_scan::RuleSet::default(),
        output: Output::Zip,
        output_explicit: true,
        zip_image: false,
        zip_recipient: None,
        low_priority: false,
        threads: 0,
    };
    ask_volatile(prompt, &mut choices, true)?;
    ask_vss(prompt, &mut choices)?;
    ask_categories(prompt, rules, &mut choices, true, |category, _, _| {
        Ok(Category::Ask(category.to_owned()))
    })?;
    ask_late_scans(prompt, &mut choices, true, false)?;
    Ok(choices)
}

pub(crate) fn ask_low_priority<R: BufRead, W: Write>(prompt: &mut Prompt<R, W>) -> Result<bool> {
    prompt.yes(
        "Low priority (up to 2 acquisition workers)",
        false,
        help::LOW_PRIORITY,
    )
}

pub(crate) fn ask_vss<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    choices: &mut Choices,
) -> Result<()> {
    if let Some(reason) = &choices.vss_unavailable {
        prompt.error(&format!(
            "VSS snapshot options are unavailable because {reason}."
        ))?;
        choices.vss = false;
        choices.vss_snapshots = None;
        return Ok(());
    }
    use crate::vss_history::Selection;
    choices.vss = prompt.yes("Copy from new VSS snapshot", choices.vss, help::NEW_VSS)?;
    let selection = choices.vss_snapshots.take();
    if let Some(scope) = &selection {
        prompt.say(
            &format!("Historical scope from --vss-snapshots: {scope}"),
            WHITE,
        )?;
    }
    if prompt.yes(
        "Historical VSS snapshots",
        selection.is_some(),
        help::OLD_VSS,
    )? {
        choices.vss_snapshots = Some(selection.unwrap_or(Selection::All));
    }
    Ok(())
}

/// How the wizard presents one artifact category.
pub(crate) enum Category {
    Ask(String),
    /// The category has no matches; say so instead of asking.
    Skip(String),
}

/// Ask about each artifact category in acquisition order, with the process-memory scan
/// after the hot disk groups. `label` names a category or explains why it is skipped.
pub(crate) fn ask_categories<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    rules: &Rules,
    choices: &mut Choices,
    live_windows: bool,
    mut label: impl FnMut(&str, &[String], &[String]) -> Result<Category>,
) -> Result<()> {
    let selected: HashSet<_> = choices.artifacts.iter().cloned().collect();
    let categories = ordered_categories(rules, |id| {
        !choices
            .excluded_artifacts
            .iter()
            .any(|excluded| excluded == id)
            && (!choices.restrict_artifacts || selected.contains(id))
    });
    choices.artifacts.clear();
    let mut yara_asked = !live_windows;
    for category in categories {
        if !yara_asked && category.priority > HOT_DISK_GROUPS {
            ask_yara(prompt, choices)?;
            yara_asked = true;
        }
        let title = category.title();
        // A preselected subset must not opt its unselected siblings in.
        let (on, off): (Vec<_>, Vec<_>) = category
            .ids
            .into_iter()
            .partition(|id| selected.contains(id));
        let split = !on.is_empty() && !off.is_empty();
        for (default, ids) in [(true, on), (false, off)] {
            if ids.is_empty() {
                continue;
            }
            let name = if split {
                format!(
                    "{title} ({})",
                    if default { "selected" } else { "remaining" }
                )
            } else {
                title.clone()
            };
            match label(&name, &ids, &choices.artifacts)? {
                Category::Skip(message) => prompt.say(&message, ORANGE)?,
                Category::Ask(text) => {
                    if prompt.yes(&text, default, &category_help(rules, &ids))? {
                        choices.artifacts.extend(ids);
                    }
                }
            }
        }
    }
    if !yara_asked {
        ask_yara(prompt, choices)?;
    }
    Ok(())
}

/// The catalog definitions a category question covers.
fn category_help(rules: &Rules, ids: &[String]) -> String {
    let mut text = String::new();
    let first = rules.catalog.artifacts.iter().find(|d| ids.contains(&d.id));
    let group = first.and_then(|d| d.group());
    if let Some(d) = first {
        if let Some(flag) = d.activation_hint(rules) {
            text.push_str(&format!("Off by default. Select with {flag}.\n"));
        }
        let tags = crate::collection_groups::sensitivity_tags(d.cautions()).collect::<Vec<_>>();
        text.push_str(&format!("Sensitivity tags: {}.\n", tags.join(", ")));
    }
    text.push_str("This category collects these catalog definitions:");
    for artifact in rules
        .catalog
        .artifacts
        .iter()
        .filter(|artifact| ids.contains(&artifact.id))
    {
        text.push_str(&format!("\n- {} ({})", artifact.name, artifact.id));
        if let Some(key) = artifact.selector() {
            text.push_str(&format!(" [{key}]"));
        }
        if let Some(os) = crate::compatibility::requirement(&artifact.id) {
            text.push_str(&format!(" [{os}]"));
        }
    }
    if let Some(help) = group.and_then(|g| g.help.as_deref()) {
        text.push('\n');
        text.push_str(help);
    }
    if ids.iter().any(|id| id == "windows.comms.signal") {
        text.push_str("\nSignal config.json can contain sensitive key material. Protect it together with the message database. Kumade does not decrypt messages.");
    }
    if ids.iter().any(|id| id == "windows.swapfile") {
        text.push_str("\nThis choice affects disk collection only. RAM capture also copies the active swapfile by default.");
    }
    text
}

/// The scans that run after acquisition, and the persistence hunt. `file_scans` is false
/// for image input. `estimates` adds the notes about the size estimate.
pub(crate) fn ask_late_scans<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    choices: &mut Choices,
    file_scans: bool,
    estimates: bool,
) -> Result<()> {
    if file_scans {
        choices.entropy = prompt.yes("High-entropy PE scan", choices.entropy, help::ENTROPY)?;
        choices.file_yara = !choices.no_yara_file_scan
            && prompt.yes(
                "Scan files with YARA and collect matches",
                choices.file_yara,
                help::FILE_YARA,
            )?;
        if choices.file_yara && !choices.local_yara {
            choices.file_ruleset = ask_ruleset(prompt, "File scan", choices.file_ruleset)?;
        }
        if choices.file_yara && estimates {
            prompt.say("Additional YARA matches are unknown until scanning and excluded from the size estimate.", WHITE)?;
        }
    }
    choices.unsigned_pe = prompt.yes(
        "Collect unsigned EXE candidates",
        choices.unsigned_pe,
        help::UNSIGNED_PE,
    )?;
    if choices.unsigned_pe && estimates {
        prompt.say("Signature checks read the selected .exe files and Windows catalogs. Additional files are excluded from the size estimate.", WHITE)?;
    }
    choices.persistence = prompt.yes(
        "Hunt persistence and collect the files it starts",
        choices.persistence,
        help::PERSISTENCE,
    )?;
    Ok(())
}

fn ask_yara<R: BufRead, W: Write>(prompt: &mut Prompt<R, W>, choices: &mut Choices) -> Result<()> {
    let unavailable = choices.yara_unavailable.clone();
    choices.yara = prompt.feature(
        "Process-memory YARA scan",
        unavailable.as_deref(),
        choices.yara,
        help::PROCESS_YARA,
    )?;
    if choices.yara && !choices.local_yara {
        choices.yara_ruleset = ask_ruleset(prompt, "Process scan", choices.yara_ruleset)?;
    }
    Ok(())
}

fn ask_ruleset<R: BufRead, W: Write>(
    prompt: &mut Prompt<R, W>,
    scan: &str,
    selected: crate::yara_scan::RuleSet,
) -> Result<crate::yara_scan::RuleSet> {
    let default = match selected {
        crate::yara_scan::RuleSet::Core => 1,
        crate::yara_scan::RuleSet::Extended => 2,
        crate::yara_scan::RuleSet::Full => 3,
    };
    Ok(
        match prompt.number(
            &format!("{scan} YARA Forge rules (1 Core, 2 Extended, 3 Full)"),
            default,
            3,
            help::RULESET,
        )? {
            1 => crate::yara_scan::RuleSet::Core,
            2 => crate::yara_scan::RuleSet::Extended,
            _ => crate::yara_scan::RuleSet::Full,
        },
    )
}
