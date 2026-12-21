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
YARA and collect every match, even outside the artifact catalog. Files larger than
256 MiB are skipped and reported.";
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
    pub const WORKERS: &str =
        "How many files Kumade copies at the same time (1-128). More workers can be faster
on SSDs but add load to the computer being collected. The default is the number of
logical CPUs, up to 4.";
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
    pub zip_image: bool,
    pub zip_recipient: Option<crate::zip_output::Recipient>,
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

/// DPAPI master keys and saved credentials let an analyst decrypt user secrets.
/// Collect them only on request, with `--dpapi` or an explicit `--artifact`.
pub const DPAPI: &str = "windows.dpapi";

/// Whole profiles contain saved logins. The two communication bundles select
/// narrower Thunderbird artifacts independently.
pub const THUNDERBIRD: &str = "windows.thunderbird";

pub fn default_artifacts(rules: &Rules, explicit: &[String]) -> Vec<String> {
    let ids: Vec<String> = if explicit.is_empty() {
        // windows.paging is a legacy alias for the separate disk memory families.
        rules
            .catalog
            .artifacts
            .iter()
            .filter(|d| {
                !matches!(d.id.as_str(), "windows.paging" | DPAPI | THUNDERBIRD)
                    && d.optional_bundle().is_none()
            })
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
        if std::io::Read::take(&mut self.input, 4097).read_line(&mut line)? == 0 {
            anyhow::bail!(if self.shortcut {
                "Wizard input ended; no shortcut was created"
            } else {
                "Wizard input ended; collection was not started. Use --no-wizard for unattended collection"
            });
        }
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
fn display_category(s: &str) -> &str {
    match s {
        "EventLogs" => "Windows event logs",
        "Registry" => "Registry hives",
        "FileExistence" => "File existence artifacts",
        "FileSystem" => "NTFS and file system artifacts",
        "ProcessExecution" => "Process execution artifacts",
        "FileAndFolderOpening" => "File and folder opening artifacts",
        "SecurityProducts" => "Security product artifacts",
        "Execution traces" => "Additional execution and application traces",
        "Command history" => "Shell histories and Git activity (sensitive)",
        "Command output" => "Command output, transcripts and job results (sensitive)",
        "Clipboard" => "Saved clipboard history and images (sensitive)",
        "File activity" => "File history and sync client metadata",
        "Transfer history" => "Transfer client history and queues",
        "File content" => {
            "Recovered documents, screenshots and selected transfer files (sensitive)"
        }
        "Sync content" => {
            "Local sync content (large, sensitive, live Windows skips placeholder folders)"
        }
        "Startup files" => "Startup scripts, Office projects and configuration",
        "Startup binaries" => "Startup program and library locations",
        "Driver files" => "Windows driver binaries (can be large)",
        "WMI backups" => "Numbered WMI repository backups (can be large)",
        "Account logs" => "Account events and client diagnostic logs",
        "Account profiles" => "Account preferences and aliases (sensitive)",
        "Account history" => "Account command history and output (sensitive)",
        "System logs" => "Additional Windows, management and Office logs",
        "System traces" => "Windows diagnostic traces and performance logs",
        "WER content" => "Windows Error Reporting attachments (large and private)",
        "Remote logs" => "Remote access logs and session databases",
        "Remote profiles" => "Remote access settings and saved connections (may contain secrets)",
        "Remote content" => {
            "Remote session recordings, chats, transfers and caches (large and private)"
        }
        "Remote binaries" => "Remote tool programs, installers and deployed scripts",
        "Network logs" => "Network and VPN logs, device records and traces",
        "Network profiles" => {
            "Network settings, VPN profiles and scanner files (may contain secrets)"
        }
        "Print jobs" => "Pending print jobs (may include document contents)",
        "Mobile backups" => "Apple MobileSync backups (large and private)",
        "Security logs" => {
            "Additional security logs, scan records and application control policies"
        }
        "Security content" => {
            "Additional quarantine, suspect files and security settings (may contain malware)"
        }
        "Credentials" => "DPAPI keys and saved credentials",
        "Thunderbird profiles" => "Full Thunderbird profiles including saved logins",
        "AI assistants" => "Additional AI assistant data",
        "Applications" => "Additional application activity",
        "Application content" => "Application content and caches (can be large)",
        "Communication activity" => "Additional communication activity",
        "Communication content" => {
            "Mailboxes, attachments, recordings and chat caches (can be large)"
        }
        "BrowserActivity" => "Browser history and download records",
        "Browser activity" => "Additional browser activity and extension metadata",
        "Browser content" => "Browser caches, site storage and extensions (can be large)",
        "Browser profiles" => "Full browser profiles including saved logins and cookies",
        "ServerRoles" => "Server role artifacts",
        "Software" => "Software installation, updates and activity",
        "Software content" => "Software caches, Cortana data and Android user disk",
        "AppX packages" => "AppX package trees (can be large and private)",
        "Storage" => "Storage metadata, package hives and sync records",
        "Storage content" => "Signature catalogs and kernel live dumps",
        "WSL" => "WSL filesystems and disks (can be large and private)",
        "VSS store files" => "VSS backing files (can be very large)",
        "Server logs" => "Additional server logs, audit trails and traces",
        "Server content" => "Server settings, web files and data stores (can be large)",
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
            // Older catalogs grouped full Thunderbird profiles with Outlook.
            // Accepting the default Mail prompt must not opt into saved logins.
            THUNDERBIRD => "Thunderbird profiles",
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

    let plan = preflight(&choices)?;
    let sizes = Sizes::discover(&plan);
    let incomplete = incomplete_artifacts(&plan);
    ask_categories(
        prompt,
        rules,
        &mut choices,
        live_windows,
        |category, ids| {
            let set = ids.iter().cloned().collect();
            let estimate = sizes.selected(&plan, &set)?;
            let mut label = estimate.category_label(category);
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
    choices.threads = prompt.number("Acquisition workers", choices.threads, 128, help::WORKERS)?;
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
    ensure!(
        prompt.yes("Start collection", true, help::START)?,
        Cancelled::COLLECTION
    );
    Ok((choices, plan))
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
        yara_ruleset: crate::yara_scan::RuleSet::default(),
        output: Output::Zip,
        output_explicit: true,
        zip_image: false,
        zip_recipient: None,
        threads: 0,
    };
    ask_volatile(prompt, &mut choices, true)?;
    ask_vss(prompt, &mut choices)?;
    ask_categories(prompt, rules, &mut choices, true, |category, _| {
        Ok(Category::Ask(category.to_owned()))
    })?;
    ask_late_scans(prompt, &mut choices, true, false)?;
    Ok(choices)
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
    mut label: impl FnMut(&str, &[String]) -> Result<Category>,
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
    for (category, ids, priority) in categories {
        if !yara_asked && priority > HOT_DISK_GROUPS {
            ask_yara(prompt, choices)?;
            yara_asked = true;
        }
        match label(category, &ids)? {
            Category::Skip(message) => prompt.say(&message, ORANGE)?,
            Category::Ask(text) => {
                let default = ids.iter().any(|id| selected.contains(id));
                if prompt.yes(&text, default, &category_help(rules, &ids))? {
                    choices.artifacts.extend(ids);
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
    let mut text = String::from("This category collects these catalog definitions:");
    for artifact in rules
        .catalog
        .artifacts
        .iter()
        .filter(|artifact| ids.contains(&artifact.id))
    {
        text.push_str(&format!("\n- {} ({})", artifact.name, artifact.id));
    }
    if ids
        .iter()
        .any(|id| crate::catalog::AI_FAMILIES.contains(&id.as_str()))
    {
        text.push_str("\nMay include private chats, source code and Recall screenshots. The developer and registry selections can still collect overlapping files independently.");
    }
    if ids.iter().any(|id| id.starts_with("windows.apps.")) {
        text.push_str("\nMay include private notes, search history, configuration and transfer logs. Large content and caches have a separate question.");
    }
    if ids.iter().any(|id| id.starts_with("windows.app-content.")) {
        text.push_str("\nMay include synchronized documents, source code, recordings and cached file contents. Check the scope and available space before including these files.");
    }
    if ids.iter().any(|id| id == THUNDERBIRD) {
        text.push_str("\nCopies entire profiles, including saved logins and key databases. Choose the communication groups for selected history or mail only.");
    }
    if ids.iter().any(|id| id == "windows.comms.signal") {
        text.push_str("\nSignal config.json can contain sensitive key material. Protect it together with the message database. Kumade does not decrypt messages.");
    }
    let comms = ids.iter().any(|id| id.starts_with("windows.comms."));
    let content = ids
        .iter()
        .any(|id| id.starts_with("windows.comms-content."));
    if comms {
        text.push_str("\nDatabases and logs can contain private messages, calls and contacts. Mailboxes, media and caches have a separate question.");
    }
    if content {
        text.push_str("\nMay include entire mailboxes, meeting recordings, photos and shared files. Check authorization and free space.");
    }
    if comms || content {
        text.push_str("\nMail, Collaboration and optional browser caches can also select some of these files. The final estimate counts each file once.");
    }
    if ids.iter().any(|id| id.starts_with("windows.browsers.")) {
        text.push_str("\nIncludes history and download records from common browsers. Legacy WebCache databases can contain several types of records. Other browser questions are independent.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.browser-activity."))
    {
        text.push_str("\nIncludes history, sessions, preferences and extension metadata across more browser products. URLs and restored tabs can be private.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.browser-content."))
    {
        text.push_str("\nCached pages, site storage and extension files can be large and contain private account data.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.browser-profiles."))
    {
        text.push_str("\nCopies complete browser stores, including caches, saved logins and cookies. Only select this if authorized. Protect the output. The total counts overlapping files once.");
    }
    if ids.iter().any(|id| id.starts_with("windows.server-logs.")) {
        text.push_str("\nAdds application and backup logs from known locations. They may contain private data. Existing server role and Windows event log choices are independent.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.server-content."))
    {
        text.push_str("\nIncludes selected settings, web files, MongoDB data, Oracle exports and TeamCity artifacts. Check authorization and free space. Server logs are a separate choice.");
    }
    if ids.iter().any(|id| id.starts_with("windows.software.")) {
        text.push_str("\nAdds Windows Update history, package registration, installation logs and selected settings. Existing registry and Group Policy choices are independent.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.software-content."))
    {
        text.push_str("\nIncludes npm and packaged app caches, Cortana databases and the entire Windows Subsystem for Android user disk. Check scope and available space.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.appx-packages."))
    {
        text.push_str("\nCopies per-user and machine package data, SystemApps and WindowsApps deletion folders recursively. This can include private messages, cookies and virtual disks even when other groups are off.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.storage.") || id == "windows.ntfs.mirror")
    {
        text.push_str("\nIncludes per-user package hives, boot stores, disk encryption settings and sync client records. The MFT mirror also applies to NTFS metadata-only volumes.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.storage-content."))
    {
        text.push_str("\nCopies existing LiveKernelReports dumps and CatRoot catalogs. They can be large and contain private data. WSL and VSS backing files have separate choices.");
    }
    if ids.iter().any(|id| id.starts_with("windows.wsl.")) {
        text.push_str("\nCopies WSL 1 filesystems, including separate home directories used by the WSL beta on Windows 10, and WSL 2 ext4.vhdx files from known locations. A disk can contain an entire private Linux system. Full AppX collection can independently include packaged distributions.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.vss-store-files."))
    {
        text.push_str("\nCopies existing VSS backing files when accessible. These may be very large and require the original volume for analysis. For earlier versions of selected files on Windows, use Historical VSS snapshots.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.security-logs."))
    {
        text.push_str("\nIncludes endpoint protection logs, scan databases, reports and active application control policies. Existing antivirus, Defender and event log choices stay independent.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.security-content."))
    {
        text.push_str("\nCopies additional quarantine stores, analysis queues, Careto filename matches and selected settings as opaque files. Handle as potentially malicious and private. The existing Defender selection also includes its quarantine.");
    }
    if ids.iter().any(|id| id.starts_with("windows.network-logs.")) {
        text.push_str("\nIncludes connection logs, IP addresses, device identifiers and mobile crash reports. Some files also match existing network, event log, setup or Cryptnet selections. Each file is copied once.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.network-profiles."))
    {
        text.push_str("\nVPN profiles can contain sensitive settings or embedded keys. Kumade copies files without decrypting them. Only selected locations are checked for netscan.xml. The default Network category still collects WLAN profiles and Windows network configuration.");
    }
    if ids.iter().any(|id| id.starts_with("windows.print-jobs.")) {
        text.push_str("\nSHD files can identify the user and document. SPL files can contain the printed pages. The spooler may remove files as jobs finish. PrintService events are selected separately.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.mobile-backups."))
    {
        text.push_str("\nIncludes local Apple device backups, which may contain private messages, photos and application data. Check authorization and available space before copying.");
    }
    if ids.iter().any(|id| id.starts_with("windows.remote-logs.")) {
        text.push_str("\nIncludes connection and transfer traces, agent diagnostics and session records. Logs may identify users and remote systems. Files also selected under Network or Event Logs are copied once.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.remote-profiles."))
    {
        text.push_str("\nConnection profiles and client settings can include saved credentials. No decryption is attempted. Existing Network choices still include SSH files and some client settings.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.remote-content."))
    {
        text.push_str("\nMay include recorded screens, private messages, received files and crash dumps. Check authorization and available space. Handle received files as untrusted.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.remote-binaries."))
    {
        text.push_str("\nCopies program files and scripts from selected remote tool locations without running them. Treat these files as potentially malicious. Installation alone does not prove a connection.");
    }
    if ids.iter().any(|id| id.starts_with("windows.system-logs.")) {
        text.push_str("\nAdds pending file operations, search indexing, WMI, Configuration Manager, Azure guest agent and Office logs. Standard Windows event logs remain a separate choice.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.system-traces."))
    {
        text.push_str("\nIncludes ETL traces, sleep studies, Windows Update sessions and performance counters. These can be large and contain user and network activity. This does not start a new trace.");
    }
    if ids.iter().any(|id| id.starts_with("windows.wer-content.")) {
        text.push_str("\nIncludes selected dump and attachment formats from Windows Error Reporting. Dumps may contain private memory. Default WER summaries and minidump selections remain independent.");
    }
    if ids.iter().any(|id| id.starts_with("windows.account-logs.")) {
        text.push_str("\nAdds focused account event channels, cloud client diagnostics and password manager logs. These can identify users, servers and activity. The event files also belong to standard event collection.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.account-profiles."))
    {
        text.push_str("\nIncludes selected account settings, aliases, server names and client preferences. These settings can contain private data. This choice does not enable the DPAPI group.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.account-history."))
    {
        text.push_str("\nCommand histories and output may expose query text, private arguments and results. Select only when authorized. The collector never runs the scripts it finds.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.startup-files."))
    {
        text.push_str("\nKeeps selected scripts and settings even without a finding. Includes PowerShell profiles, Outlook VBA projects, WSL shell startup and logout files and runner diagnostics. Existing startup folders, tasks, GPO, WMI, BITS and registry hives remain separate.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.startup-binaries."))
    {
        text.push_str("\nAdds accessibility programs, selected libraries and executables, and every .exe directly in AppData\\Roaming. A filename alone does not prove that a file ran or was loaded. Treat these files as untrusted.");
    }
    if ids.iter().any(|id| id.starts_with("windows.driver-files.")) {
        text.push_str("\nAdds *.sys files directly in System32\\drivers. Correlate with service registrations and load events. Files on disk can be inactive. The Driver Store is outside this group.");
    }
    if ids.iter().any(|id| id.starts_with("windows.wmi-backups.")) {
        text.push_str("\nKeeps numbered WMI repository copies for offline review. The current repository is already in the default selection. Older copies do not describe current subscriptions.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.file-activity."))
    {
        text.push_str("\nAdds File History catalogs, selected application indexes and local cloud sync databases, logs and settings. These can identify users and file names. Synced documents have a separate choice.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.transfer-history."))
    {
        text.push_str("\nAdds records from transfer, Usenet and peer-to-peer clients. A queued transfer may never have finished. Client logs and settings can contain private information.");
    }
    if ids.iter().any(|id| id.starts_with("windows.file-content.")) {
        text.push_str("\nAdds Office drafts and caches, screen clips, selected transfer content and a few known staging paths. These can include personal documents and untrusted programs. Does not take every temporary file.");
    }
    if ids.iter().any(|id| id.starts_with("windows.sync-content.")) {
        text.push_str("\nAdds local sync folders and Google Drive caches. Windows skips reparse directories, including cloud placeholders, so the estimate can be low or zero. A DD or E01 image can preserve supported downloaded OneDrive content. Online-only files are unavailable. Check authorization first.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.execution-traces."))
    {
        text.push_str("\nAdds .NET usage logs, compatibility reports, selected app databases, shortcuts, scheduled job definitions and specific program locations. Command output and clipboard records can be selected separately. A shortcut or a file path alone cannot prove execution.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.command-history."))
    {
        text.push_str("\nAdds Windows and WSL shell histories and Git metadata in selected development folders. Histories and repository URLs can contain secrets. This leaves the usual PowerShell and developer selections unchanged.");
    }
    if ids
        .iter()
        .any(|id| id.starts_with("windows.command-output."))
    {
        text.push_str("\nAdds selected local transcripts, scheduled PowerShell job output and specific temporary files used by remote commands. Output and arguments may contain confidential data.");
    }
    if ids.iter().any(|id| id.starts_with("windows.clipboard.")) {
        text.push_str("\nAdds saved Windows clipboard records and Clipboard Master data, backups and pictures. These may contain private information. Does not read the current clipboard from memory.");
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
        choices.file_yara = prompt.yes(
            "Scan files with YARA and collect matches",
            choices.file_yara,
            help::FILE_YARA,
        )?;
        if choices.file_yara && !choices.yara && !choices.local_yara {
            ask_ruleset(prompt, choices)?;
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
    choices.yara_ruleset = match prompt.number(
        "YARA Forge rules (1 Core, 2 Extended, 3 Full)",
        default,
        3,
        help::RULESET,
    )? {
        1 => crate::yara_scan::RuleSet::Core,
        2 => crate::yara_scan::RuleSet::Extended,
        _ => crate::yara_scan::RuleSet::Full,
    };
    Ok(())
}
