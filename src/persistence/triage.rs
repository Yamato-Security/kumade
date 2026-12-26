// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

//! Keep a profile mismatch separate from an affirmative indicator. Never
//! suppress a record or use the examiner's Windows installation as a baseline.

use super::engine::{Disposition, Finding};
use crate::{model::Source, yara_scan};
use std::collections::HashMap;

// Client-side extension identifiers, not the management tool identifiers.
// https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gppref/a00e597a-cd21-4a97-9277-f53fae251acf
const PREFERENCES: &[&str] = &[
    "{0e28e245-9368-4853-ad84-6da3ba35bb75}",
    "{17d89fec-5c44-4972-b12d-241caef74509}",
    "{1a6364eb-776b-4120-ade1-b63a406a76b5}",
    "{3a0dba37-f8b2-4356-83de-3e90bd5c261f}",
    "{5794dafd-be60-433f-88a2-1a31939ac01f}",
    "{6232c319-91ac-4931-9385-e70c2b099f0e}",
    "{6a4c88c6-c502-4f74-8f60-2cb23edc24e2}",
    "{7150f9bf-48ad-4da4-a49c-29ef4a8369ba}",
    "{728ee579-943c-4519-9ef7-ab56765798ed}",
    "{74ee6c03-5363-4554-b161-627540339cab}",
    "{91fbb303-0cd5-4055-bf42-e512a681b325}",
    "{a3f3e39b-5d83-4940-b954-28315b82f0a8}",
    "{aadced64-746c-4633-a97c-d61349046527}",
    "{b087be9d-ed37-454f-af9c-04291e351182}",
    "{bc75b1ed-5833-4858-9bb8-cbf0b166df9d}",
    "{c418dd9d-0d14-4efb-8fbf-cfe535c8fac7}",
    "{e47248ba-94cc-49c4-bbb5-9eb7f05183d0}",
    "{e4f48e54-f38d-4884-bfb9-d4d2e5729c18}",
    "{e5094040-c46c-4115-b030-04fb2e545b00}",
    "{e62688f0-25fd-4c90-bff5-f508b9d2e31f}",
    "{f9c77450-3a41-477e-9310-9acd617bd9e3}",
];

fn group_policy_component(f: &Finding, original: &str) -> bool {
    let path = f.path.to_ascii_lowercase();
    let Some(id) = path
        .strip_prefix(r"hklm\software\microsoft\windows nt\currentversion\winlogon\gpextensions\")
        .and_then(|v| v.strip_suffix(r"\dllname"))
    else {
        return false;
    };
    let dll = if PREFERENCES.contains(&id) {
        "gpprefcl.dll"
    } else if id == "{42b5faae-6536-11d2-ae5a-0000f87571e3}" {
        "gpscript.dll"
    } else {
        return false;
    };
    f.value.eq_ignore_ascii_case(dll)
        && f.resolved_path
            .eq_ignore_ascii_case(&format!("Windows/System32/{dll}"))
        && (original.eq_ignore_ascii_case(dll)
            || (dll == "gpprefcl.dll" && original.eq_ignore_ascii_case("gpprefcl")))
}

// Recognize the specific inbox Media Center commands. A different argument
// list, executable, folder, or task name leaves the action for review.
fn media_center_task(f: &Finding, original: &str) -> bool {
    let path = f.path.to_ascii_lowercase();
    let Some(task) = path.strip_prefix(r"windows\system32\tasks\microsoft\windows\media center\")
    else {
        return false;
    };
    let (program, args) = match task {
        "activatewindowssearch" => ("ehprivjob.exe", "/doactivatewindowssearch"),
        "configureinternettimeservice" => ("ehprivjob.exe", "/doconfigureinternettimeservice"),
        "dispatchrecoverytasks" => ("ehprivjob.exe", "/dorecoverytasks $(arg0)"),
        "installplayready" => ("ehprivjob.exe", "/installplayready $(arg0)"),
        "ocuractivate" => ("ehprivjob.exe", "/ocuractivate"),
        "ocurdiscovery" => ("ehprivjob.exe", "/ocurdiscovery $(arg0)"),
        "pbdadiscovery" => ("ehprivjob.exe", "/pbdadiscovery"),
        "pbdadiscoveryw1" => ("ehprivjob.exe", "/wait:7 /pbdadiscovery"),
        "pbdadiscoveryw2" => ("ehprivjob.exe", "/wait:90 /pbdadiscovery"),
        "registersearch" => ("ehprivjob.exe", "/doregistersearch $(arg0)"),
        "reindexsearchroot" => ("ehprivjob.exe", "/doreindexsearchroot"),
        "updaterecordpath" => ("ehprivjob.exe", "/doupdaterecordpath $(arg0)"),
        "ehdrminit" => ("ehprivjob.exe", "/drminit"),
        "mediacenterrecoverytask" => ("mcupdate.exe", "-mediacenterrecoverytask"),
        "objectstorerecoverytask" => ("mcupdate.exe", "-objectstorerecoverytask"),
        "periodicscanretry" => ("mcupdate.exe", "-pscn 0"),
        "pvrrecoverytask" => ("mcupdate.exe", "-pvrrecoverytask"),
        "pvrscheduletask" => ("mcupdate.exe", "-pvrschedule"),
        "sqlliterecoverytask" => ("mcupdate.exe", "-sqlliterecoverytask"),
        _ => return false,
    };
    original.eq_ignore_ascii_case(program)
        && f.resolved_path
            .eq_ignore_ascii_case(&format!("Windows/ehome/{program}"))
        && ["%systemroot%", "%windir%"].iter().any(|root| {
            f.value
                .eq_ignore_ascii_case(&format!(r"{root}\ehome\{program} {args}"))
        })
}

fn inbox_configuration(f: &Finding) -> bool {
    let Some(original) = f.original_filename.as_deref() else {
        return false;
    };
    if !identified(f)
        || f.is_lolbin == Some(true)
        || (!f.signer.is_empty() && !f.signer.to_ascii_lowercase().starts_with("microsoft "))
        || !matches!(
            f.signer_status.as_str(),
            "no_embedded_signature_catalog_not_collected"
                | "no_embedded_signature_no_catalog_match"
                | "catalog_certificate_unverified"
                | "embedded_certificate_unverified"
        )
    {
        return false;
    }
    match f.check_id.as_str() {
        "gp_extension_dlls" => group_policy_component(f, original),
        "scheduled_task_files" => media_center_task(f, original),
        _ => false,
    }
}

fn warning(f: &Finding) -> Option<&'static str> {
    match f.check_id.as_str() {
        "transient_service" => {
            return Some(
                "Short mixed-case service name and Windows-root executable match a temporary service installation pattern. Historical evidence only.",
            );
        }
        "aspnet_command_page" if f.aspnet_compiled => {
            return Some(
                "HTTP input, shell launch and redirected output in an ASP.NET page with a matching compilation marker. Check logs to establish use.",
            );
        }
        "aspnet_command_page" => {
            return Some(
                "ASP.NET page combines HTTP input, a shell launch and redirected output. Check access and process logs.",
            );
        }
        "sysvol_scripts"
            if identified(f)
                && f.is_builtin == Some(false)
                && f.resolved_path.to_ascii_lowercase().ends_with(".exe")
                && f.resolved_path
                    .to_ascii_lowercase()
                    .starts_with("windows/sysvol")
                && f.resolved_path.to_ascii_lowercase().contains("/scripts/")
                && matches!(
                    f.signer_status.as_str(),
                    "no_embedded_signature_no_catalog_match"
                        | "no_embedded_signature_catalog_not_collected"
                        | "catalog_unreadable_or_damaged"
                ) =>
        {
            return Some(
                if f.signer_status == "no_embedded_signature_no_catalog_match" {
                    "SYSVOL script policy references a staged EXE without an embedded signature or observed catalog match. Verify application on clients."
                } else {
                    "SYSVOL script policy references a staged EXE without an embedded signature. Catalog evidence is incomplete. Check the publisher and verify application on clients."
                },
            );
        }
        "hidden_scheduled_task" if !f.legacy_task_tree => {
            return Some("Task registration has a missing or empty security descriptor.");
        }
        "accessibility_tools"
        | "rid_hijacking"
        | "rid_suborner"
        | "dsrm_backdoor"
        | "ifeo_debugger"
        | "ifeo_silent_process_exit"
        | "lsm_debugger"
        | "hidden_account" => {
            return Some(
                "The check identified a specific configuration anomaly. Inspect the check description.",
            );
        }
        _ => {}
    }
    // Look for a script or a double extension impersonating a core executable.
    // Compare the launch target, not the name of the registry entry or task.
    let path = f.resolved_path.to_ascii_lowercase();
    let name = path.rsplit('/').next()?;
    let (stem, extension) = name.split_once('.')?;
    if matches!(
        stem,
        "lsass" | "svchost" | "winlogon" | "services" | "smss" | "csrss" | "wininit"
    ) && (extension == "exe.exe"
        || matches!(
            extension.strip_prefix("exe.").unwrap_or(extension),
            "vbs" | "vbe" | "ps1" | "js" | "jse" | "cmd" | "bat" | "hta" | "wsf" | "scr" | "com"
        ))
    {
        return Some(
            "The startup target imitates a Windows system process with a script or extra extension.",
        );
    }
    if path.strip_prefix("windows/") == Some(name)
        && extension == "exe"
        && f.is_builtin == Some(false)
        && f.signer_status == "no_embedded_signature_no_catalog_match"
        && f.original_filename.is_none()
    {
        return Some(
            "Windows root executable lacks an embedded signature, catalog match and PE original filename.",
        );
    }
    if (path.starts_with("windows/temp/")
        || path.starts_with("users/public/")
        || (path.starts_with("users/") && path.contains("/appdata/local/temp/")))
        && matches!(
            name.rsplit('.').next()?,
            "exe" | "dll" | "vbs" | "ps1" | "js" | "cmd" | "bat" | "hta" | "scr" | "com"
        )
    {
        return Some("The configured program is in a temporary or shared user folder.");
    }
    None
}

pub(super) fn assess(f: &mut Finding, builtin: bool) {
    f.profile_severity.clone_from(&f.severity);
    // Built-in partial allow matches can be as broad as a name or folder.
    // They must not outweigh a specific anomaly. Keep explicit user policies.
    let indicator = warning(f);
    let (disposition, reason) = match f.severity.as_str() {
        "HIGH" => (Disposition::Alert, "Matched a profile block rule."),
        "INFO" | "LOW" if builtin && let Some(reason) = indicator => {
            f.severity = "MEDIUM".into();
            (Disposition::Alert, reason)
        }
        "INFO" | "LOW" => (
            Disposition::Inventory,
            "Matched a profile allow rule in full or in part.",
        ),
        _ if builtin && f.legacy_task_tree => {
            f.severity = "LOW".into();
            (
                Disposition::Inventory,
                "Windows NT 6.1 task tree has no SD values throughout. Check task actions separately.",
            )
        }
        _ if builtin && inbox_configuration(f) => {
            f.severity = "LOW".into();
            (
                Disposition::Inventory,
                "Expected Windows registration, target path and PE original filename. File trust is unverified.",
            )
        }
        _ => match indicator {
            Some(reason) => (Disposition::Alert, reason),
            None => (
                Disposition::Review,
                "Unrecognized by the profile. Inspect the registration, target and signer.",
            ),
        },
    };
    if builtin && f.aspnet_compiled && disposition == Disposition::Alert {
        f.severity = "HIGH".into();
    }
    f.disposition = disposition;
    f.triage_reason = reason.into();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mechanism {
    Run,
    Service,
    Task,
    Startup,
}

fn mechanism(f: &Finding) -> Option<Mechanism> {
    match f.check_id.as_str() {
        "run_keys" | "run_services" | "run_services_once" => Some(Mechanism::Run),
        "scheduled_task_files" => Some(Mechanism::Task),
        "windows_service_image_path" | "windows_service_dll" => Some(Mechanism::Service),
        "startup_folder" | "shell_folders_startup" => Some(Mechanism::Startup),
        _ => None,
    }
}

fn promote(f: &mut Finding, reason: &str) {
    f.severity = "HIGH".into();
    if f.disposition != Disposition::Alert {
        f.triage_reason.clear();
    }
    if !f.triage_reason.is_empty() {
        f.triage_reason.push(' ');
    }
    f.triage_reason.push_str(reason);
    f.disposition = Disposition::Alert;
}

fn identified(f: &Finding) -> bool {
    f.resolution_status == "collected"
        && !f.computer.is_empty()
        && !f.target_source_id.is_empty()
        && !f.resolved_path.is_empty()
        && f.sha256.len() == 64
        && f.sha256.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Identity is deliberately stronger than a filename, hash or path alone.
#[derive(PartialEq, Eq, Hash)]
struct Target {
    computer: String,
    source: String,
    path: String,
    hash: String,
}

impl Target {
    fn new(computer: &str, source: &str, path: &str, hash: &str) -> Self {
        Self {
            computer: computer.to_lowercase(),
            source: source.into(),
            path: path.replace('\\', "/").to_lowercase(),
            hash: hash.to_ascii_lowercase(),
        }
    }

    fn of(f: &Finding) -> Self {
        Self::new(
            &f.computer,
            &f.target_source_id,
            &f.resolved_path,
            &f.sha256,
        )
    }
}

/// Bound the console preview by distinct, identified targets. Preserve
/// unmatched registrations and all individual rows in the reports.
pub(super) fn alert_groups(rows: &[Finding], minimum: super::Severity) -> Vec<(&Finding, usize)> {
    let mut targets = HashMap::new();
    let mut result: Vec<(&Finding, usize)> = Vec::new();
    for f in rows.iter().filter(|f| {
        f.disposition == Disposition::Alert && super::Severity::of(&f.severity) >= minimum
    }) {
        if identified(f) {
            let i = *targets.entry(Target::of(f)).or_insert(result.len());
            if let Some((first, count)) = result.get_mut(i) {
                *count += 1;
                if f.severity == "HIGH" {
                    *first = f;
                }
                continue;
            }
        }
        result.push((f, 1));
    }
    result.sort_by_key(|(f, _)| std::cmp::Reverse(super::Severity::of(&f.severity)));
    result
}

// Two distinct startup mechanisms pointing at the very same suspicious file
// support each other. Repeated services, tasks, or registry values do not.
pub(super) fn corroborate_mechanisms(rows: &mut [Finding]) {
    let suspect = |f: &Finding| f.disposition == Disposition::Alert && identified(f);
    let mut kinds = HashMap::new();
    for f in rows.iter().filter(|f| suspect(f)) {
        if let Some(kind) = mechanism(f) {
            let (first, multiple) = kinds.entry(Target::of(f)).or_insert((kind, false));
            *multiple |= *first != kind;
        }
    }
    for f in rows
        .iter_mut()
        .filter(|f| suspect(f) && mechanism(f).is_some())
    {
        if kinds
            .get(&Target::of(f))
            .is_some_and(|(_, multiple)| *multiple)
        {
            promote(
                f,
                "Distinct startup mechanisms reference the same suspicious target and SHA-256.",
            );
        }
    }
}

fn strength(level: &str) -> Option<u8> {
    match level {
        "Medium" => Some(1),
        "High" => Some(2),
        "Critical" => Some(3),
        _ => None,
    }
}

#[derive(Default)]
struct ProcessMatches {
    count: usize,
    rank: u8,
    pid: u32,
    rule: String,
}

/// Only in-memory results of this collection are eligible. Do not ingest
/// additional files or reopen paths supplied by findings.
#[derive(Default)]
pub(crate) struct YaraEvidence {
    processes: HashMap<(String, String), ProcessMatches>,
}

// For offline volumes the file scanner records the collection label
// (--computer or OfflineComputer). Persistence Hunter resolves the name
// from SYSTEM for this hunt. Never alias live hosts or VSS snapshots.
fn persistence_host<'a>(source: &'a Source, hunt_computer: &'a str) -> &'a str {
    if !source.live && source.snapshot.is_none() && !hunt_computer.is_empty() {
        hunt_computer
    } else {
        &source.computer
    }
}

impl YaraEvidence {
    pub(crate) fn process_hits(&mut self, detections: Vec<yara_scan::Detection>) {
        for hit in detections {
            let Some(rank) = strength(hit.level) else {
                continue;
            };
            if hit.scan_status != "Scanned" || hit.computer.is_empty() {
                continue;
            }
            let path = hit
                .image_path
                .strip_prefix(r"\\?\")
                .unwrap_or(&hit.image_path);
            if !path.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                || !path[1..].starts_with(r":\")
            {
                continue;
            }
            let best = self
                .processes
                .entry((hit.computer.to_lowercase(), path.to_lowercase()))
                .or_default();
            best.count += 1;
            if rank > best.rank {
                best.rank = rank;
                best.pid = hit.pid;
                best.rule = hit.rule;
            }
        }
    }

    pub(super) fn apply(
        &self,
        rows: &mut [Finding],
        sources: &[Source],
        files: Option<&yara_scan::files::Report>,
        hunt_computer: &str,
    ) {
        self.apply_hits(
            rows,
            sources,
            files.into_iter().flat_map(|r| r.matched_targets()),
            hunt_computer,
        );
    }

    fn apply_hits<'a>(
        &self,
        rows: &mut [Finding],
        sources: &[Source],
        files: impl Iterator<Item = yara_scan::files::MatchedTarget<'a>>,
        hunt_computer: &str,
    ) {
        if rows.is_empty() {
            return;
        }
        let mut files = files.peekable();
        if files.peek().is_none() && self.processes.is_empty() {
            return;
        }
        let by_id: HashMap<_, _> = sources.iter().map(|s| (s.id.as_str(), s)).collect();
        // Bound the index by persistence targets even for very broad rules.
        let mut matches: HashMap<_, _> = rows
            .iter()
            .filter(|f| identified(f))
            .map(|f| (Target::of(f), None::<(u8, &str)>))
            .collect();
        for hit in files {
            if let Some(rank) = strength(hit.level)
                && !hit.computer.is_empty()
                && let Some(source) = by_id.get(hit.source_id)
                && source.computer.eq_ignore_ascii_case(hit.computer)
                && let Some(best) = matches.get_mut(&Target::new(
                    persistence_host(source, hunt_computer),
                    hit.source_id,
                    hit.path,
                    hit.sha256,
                ))
                && best.is_none_or(|(r, _)| rank > r)
            {
                *best = Some((rank, hit.rule));
            }
        }
        for f in rows.iter_mut().filter(|f| identified(f)) {
            let Some(source) = by_id
                .get(f.target_source_id.as_str())
                .filter(|s| persistence_host(s, hunt_computer).eq_ignore_ascii_case(&f.computer))
            else {
                continue;
            };
            let target = Target::of(f);
            if let Some(&(rank, rule)) = matches.get(&target).and_then(Option::as_ref) {
                let reason =
                    format!("File YARA matched {rule} on the same source, path and SHA-256.");
                // An isolated Medium rule can match benign libraries. Keep
                // such matches available for review without fanning a single
                // signal out into many new alerts for expected registrations.
                if f.disposition == Disposition::Inventory && rank == 1 {
                    f.triage_reason.push(' ');
                    f.triage_reason.push_str(&reason);
                    f.disposition = Disposition::Review;
                    f.severity = "MEDIUM".into();
                } else {
                    promote(f, &reason);
                }
            }
            // A memory match may come from a hosted service or data held by a
            // scanner. Only strengthen an already suspicious registration.
            if f.disposition != Disposition::Alert || !source.is_live_read() {
                continue;
            }
            let root = source.root.to_string_lossy();
            let drive = root
                .strip_prefix(r"\\?\")
                .unwrap_or(&root)
                .trim_end_matches('\\');
            if drive.len() != 2
                || !drive.ends_with(':')
                || !drive.as_bytes()[0].is_ascii_alphabetic()
            {
                continue;
            }
            let full = format!(
                "{}\\{}",
                drive.to_lowercase(),
                target.path.replace('/', "\\")
            );
            if let Some(hit) = self.processes.get(&(target.computer, full)) {
                let example = if hit.count == 1 {
                    format!("Process YARA matched {} in PID {}", hit.rule, hit.pid)
                } else {
                    format!("{} process YARA matches", hit.count)
                };
                promote(
                    f,
                    &format!(
                        "{example} at the same live image path. Memory and disk contents may differ."
                    ),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yara_scan::files::MatchedTarget;

    fn target(check: &str, path: &str) -> Finding {
        Finding {
            check_id: check.into(),
            computer: "HostA".into(),
            severity: "MEDIUM".into(),
            resolved_path: path.into(),
            resolution_status: "collected".into(),
            target_source_id: "C".into(),
            sha256: "a".repeat(64),
            signer_status: "no_embedded_signature_no_catalog_match".into(),
            ..Default::default()
        }
    }

    #[test]
    fn inbox_components_require_exact_registrations_and_collected_targets() {
        let mut dll = target("gp_extension_dlls", "Windows/System32/gpprefcl.dll");
        dll.value = "GPPREFCL.DLL".into();
        dll.original_filename = Some("GPPREFCL".into());
        dll.path = format!(
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions\{}\DllName",
            PREFERENCES[0]
        );
        let mut task = target("scheduled_task_files", "Windows/ehome/ehPrivJob.exe");
        task.path =
            r"Windows\System32\Tasks\Microsoft\Windows\Media Center\ActivateWindowsSearch".into();
        task.value = r"%windir%\ehome\ehPrivJob.exe /DoActivateWindowsSearch".into();
        task.original_filename = Some("ehprivjob.exe".into());
        for f in [dll, task] {
            let mut ok = f.clone();
            assess(&mut ok, true);
            assert_eq!(ok.disposition, Disposition::Inventory);
            assert_eq!(ok.profile_severity, "MEDIUM");
            assert_eq!(ok.severity, "LOW");
            let mut custom = f.clone();
            assess(&mut custom, false);
            assert_eq!(custom.disposition, Disposition::Review);
            for mut altered in [
                Finding {
                    original_filename: None,
                    ..f.clone()
                },
                Finding {
                    resolved_path: format!("Backup/{}", f.resolved_path),
                    ..f.clone()
                },
                Finding {
                    path: format!("{}Backup", f.path),
                    ..f.clone()
                },
                Finding {
                    value: format!("{} /extra", f.value),
                    ..f.clone()
                },
                Finding {
                    signer: "Different publisher".into(),
                    ..f.clone()
                },
                Finding {
                    sha256: String::new(),
                    ..f.clone()
                },
            ] {
                assess(&mut altered, true);
                assert_eq!(altered.disposition, Disposition::Review);
            }
        }
    }

    #[test]
    fn strong_indicators_override_broad_builtin_name_matches_but_respect_custom_profiles() {
        for path in [
            "Windows/services.exe.exe",
            "Windows/System32/lsass.vbs",
            "Users/Public/tool.cmd",
        ] {
            let mut f = target("run_keys", path);
            f.severity = "LOW".into();
            let mut custom = f.clone();
            assess(&mut f, true);
            assert_eq!(f.disposition, Disposition::Alert);
            assert_eq!(f.severity, "MEDIUM");
            assert_eq!(f.profile_severity, "LOW");
            assess(&mut custom, false);
            assert_eq!(custom.disposition, Disposition::Inventory);
        }
        let mut unknown = target("run_keys", "Program Files/Example/unknown.exe");
        assess(&mut unknown, true);
        assert_eq!(unknown.disposition, Disposition::Review);
        let mut blocked = target("hidden_scheduled_task", "");
        blocked.legacy_task_tree = true;
        blocked.severity = "HIGH".into();
        assess(&mut blocked, false);
        assert_eq!(blocked.disposition, Disposition::Alert);
        assert_eq!(blocked.severity, "HIGH");
    }

    #[test]
    fn only_distinct_mechanisms_on_the_same_identified_suspicious_file_corroborate() {
        let mut run = target("run_keys", "Windows/Temp/launch.cmd");
        assess(&mut run, true);
        let mut task = run.clone();
        task.check_id = "scheduled_task_files".into();
        let mut rows = vec![
            run.clone(),
            run.clone(),
            Finding {
                sha256: "b".repeat(64),
                ..task.clone()
            },
            Finding {
                computer: "Other".into(),
                ..task.clone()
            },
            Finding {
                target_source_id: "D".into(),
                ..task.clone()
            },
            Finding {
                resolved_path: "Windows/Temp/other.cmd".into(),
                ..task.clone()
            },
        ];
        corroborate_mechanisms(&mut rows);
        assert!(rows.iter().all(|row| row.severity == "MEDIUM"));
        rows.push(task);
        corroborate_mechanisms(&mut rows);
        assert_eq!(rows.iter().filter(|row| row.severity == "HIGH").count(), 3);
        assert!(rows[0].triage_reason.contains("Distinct startup"));
        let groups = alert_groups(&rows, crate::persistence::Severity::Info);
        assert_eq!(groups.len(), 5);
        assert_eq!(groups[0].1, 3);
        let unresolved = Finding {
            sha256: String::new(),
            ..run
        };
        assert_eq!(
            alert_groups(
                &[unresolved.clone(), unresolved],
                crate::persistence::Severity::Info
            )
            .len(),
            2
        );
        let mut ordinary = [
            target("run_keys", "App.exe"),
            target("scheduled_task_files", "App.exe"),
        ];
        corroborate_mechanisms(&mut ordinary);
        assert!(
            ordinary
                .iter()
                .all(|row| row.disposition == Disposition::Review)
        );
    }

    #[test]
    fn no_promotion_from_shared_hosts_incomplete_memory_or_different_file_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let mut source = crate::discovery::directory_source(dir.path(), "C", "HostA").unwrap();
        source.root = r"\\?\C:\".into();
        let mut f = target("run_keys", "Windows/Temp/agent.exe");
        assess(&mut f, true);
        let mut signals = YaraEvidence::default();
        let mem = |path: &str, level, status: &str| yara_scan::Detection {
            computer: "HOSTA".into(),
            pid: 123,
            rule: "MemoryTest".into(),
            level,
            scan_status: status.into(),
            image_path: path.into(),
            process_name: String::new(),
            process_created_utc: String::new(),
            collected_utc: String::new(),
            namespace: String::new(),
            tags: String::new(),
            metadata: String::new(),
            match_locations: String::new(),
            score: None,
            quality: None,
            signed: "Unknown",
            publisher: String::new(),
            original_file_name: String::new(),
            sha256: String::new(),
            imp_hash: String::new(),
            signer_group: "Unknown",
            signature_evidence: "Image unavailable",
        };
        let live = r"C:\WINDOWS\Temp\agent.exe";
        signals.process_hits(vec![
            mem(live, "High", "Incomplete"),
            mem(live, "Low", "Scanned"),
            mem(r"D:\Windows\Temp\agent.exe", "High", "Scanned"),
            mem(r"C:\Windows\System32\svchost.exe", "Critical", "Scanned"),
        ]);
        let mut test = f.clone();
        source.live = true;
        signals.apply(
            std::slice::from_mut(&mut test),
            std::slice::from_ref(&source),
            None,
            "HostA",
        );
        assert_eq!(test.severity, "MEDIUM");
        signals.process_hits(vec![mem(live, "Medium", "Scanned")]);
        source.live = false;
        signals.apply(
            std::slice::from_mut(&mut test),
            std::slice::from_ref(&source),
            None,
            "HostA",
        );
        assert_eq!(test.severity, "MEDIUM");
        source.live = true;
        let mut rows = [
            f,
            target("windows_service_image_path", "Windows/System32/svchost.exe"),
        ];
        signals.apply(&mut rows, std::slice::from_ref(&source), None, "HostA");
        assert_eq!(rows[0].severity, "HIGH");
        assert!(rows[0].triage_reason.contains("PID 123"));
        assert_eq!(rows[1].disposition, Disposition::Review);

        let file = |source_id, path, sha256, level| MatchedTarget {
            source_id,
            computer: "HOSTA",
            path,
            sha256,
            level,
            rule: "FileTest",
        };
        let path = "windows/temp/agent.exe";
        let hash = "a".repeat(64);
        let other = "b".repeat(64);
        let mut rows = [test];
        YaraEvidence::default().apply_hits(
            &mut rows,
            &[source],
            [
                file("C", path, &other, "High"),
                file("D", path, &hash, "Medium"),
                file("C", "other.exe", &hash, "High"),
                file("C", path, &hash, "Unrated"),
            ]
            .into_iter(),
            "HostA",
        );
        assert_eq!(rows[0].severity, "MEDIUM");
    }

    #[test]
    fn offline_labels_only_link_the_same_source_and_hunt() {
        let dir = tempfile::tempdir().unwrap();
        let mut source = crate::discovery::directory_source(dir.path(), "C", "Case17").unwrap();
        let mut f = target("run_keys", "Windows/Temp/agent.exe");
        assess(&mut f, true);
        let hash = f.sha256.clone();
        let correlate = |source: &Source, computer, hunt: &str| {
            let mut row = f.clone();
            YaraEvidence::default().apply_hits(
                std::slice::from_mut(&mut row),
                std::slice::from_ref(source),
                std::iter::once(MatchedTarget {
                    source_id: "C",
                    computer,
                    path: "windows/temp/agent.exe",
                    sha256: &hash,
                    level: "High",
                    rule: "Test",
                }),
                hunt,
            );
            row.severity
        };
        assert_eq!(correlate(&source, "case17", "HOSTA"), "HIGH");
        assert_eq!(correlate(&source, "HostA", "HostA"), "MEDIUM");
        assert_eq!(correlate(&source, "Case17", "HostB"), "MEDIUM");
        source.live = true;
        assert_eq!(correlate(&source, "Case17", "HostA"), "MEDIUM");
        source.live = false;
        source.snapshot = Some(crate::vss::Snapshot {
            snapshot_id: "snapshot".into(),
            snapshot_set_id: String::new(),
            provider_id: String::new(),
            original_volume: String::new(),
            original_root: r"C:\".into(),
            device_object: "shadow".into(),
            created_utc: String::new(),
            attributes: 0,
            consistency: String::new(),
            writers_participated: None,
            owned_by_collector: None,
        });
        assert_eq!(correlate(&source, "Case17", "HostA"), "MEDIUM");
    }
}
