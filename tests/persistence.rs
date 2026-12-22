// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//! `hunt-persistence` and the persistence step of `collect` on a mounted volume made
//! from the synthetic hives in `tests/fixtures/persistence/synthetic/`.
use kumade::verify;
use serde_json::Value;
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use tempfile::TempDir;

fn fixture() -> TempDir {
    let t = TempDir::new().unwrap();
    let root = t.path().join("C");
    let hives = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/persistence/synthetic");
    let write = |relative: &str, data: &[u8]| {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    };
    for name in ["SOFTWARE", "SYSTEM"] {
        write(
            &format!("Windows/System32/config/{name}"),
            &fs::read(hives.join(name)).unwrap(),
        );
    }
    write(
        "Users/alice/NTUSER.DAT",
        &fs::read(hives.join("NTUSER.DAT")).unwrap(),
    );
    write("Users/Public/updater.exe", b"MZ updater payload");
    write("Users/alice/AppData/Roaming/sync.bat", b"@echo sync");
    write("ProgramData/svc.exe", b"MZ service payload");
    write("Windows/System32/cmd.exe", b"MZ cmd");
    write("Windows/System32/svchost.exe", b"MZ svchost");
    write("ProgramData/task.cmd", b"@echo task");
    write(
        "Windows/System32/Tasks/Updater",
        br#"<?xml version="1.0" encoding="UTF-8"?><Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Principals><Principal id="Author"><UserId>S-1-5-18</UserId></Principal></Principals><Actions Context="Author"><Exec><Command>C:\ProgramData\task.cmd</Command></Exec></Actions></Task>"#,
    );
    write(
        "ProgramData/Microsoft/Windows/Start Menu/Programs/Startup/run.vbs",
        b"WScript.Echo 1",
    );
    write("Windows/Prefetch/UPDATER.EXE-1234ABCD.pf", b"MAM prefetch");
    t
}

fn run(t: &TempDir, args: &[&str]) -> (i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_kumade"))
        .current_dir(t.path())
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

fn json(path: impl AsRef<Path>) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn case(t: &TempDir, dir: &str) -> PathBuf {
    let mut runs: Vec<_> = fs::read_dir(t.path().join(dir))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    assert_eq!(runs.len(), 1, "{runs:?}");
    runs.pop().unwrap()
}

/// The manifest's artifact IDs by collected path.
fn manifest(root: &Path) -> HashMap<String, String> {
    let mut reader =
        csv::Reader::from_path(root.join(kumade::paths::record("Manifest.csv"))).unwrap();
    let headers = reader.headers().unwrap().clone();
    let path = headers.iter().position(|h| h == "SourcePath").unwrap();
    let artifacts = headers.iter().position(|h| h == "ArtifactIds").unwrap();
    reader
        .records()
        .map(|r| {
            let r = r.unwrap();
            (r[path].replace('\\', "/"), r[artifacts].to_string())
        })
        .collect()
}

fn collect(t: &TempDir, extra: &[&str]) -> (i32, String) {
    let mut args = vec![
        "collect",
        "-b",
        "-d",
        "C",
        "--computer",
        "HOST01",
        "--artifact",
        "windows.prefetch",
        "--allow-same-volume-output",
        "-o",
        "out",
    ];
    args.extend(extra);
    run(t, &args)
}

#[test]
fn hunt_writes_findings_with_severity_and_hashes_of_started_files() {
    let t = fixture();
    let (code, text) = run(
        &t,
        &[
            "hunt-persistence",
            "-d",
            "C",
            "--computer",
            "HOST01",
            "-o",
            "hunt",
        ],
    );
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("Alerts:"), "{text}");
    let mut reader = csv::Reader::from_path(t.path().join("hunt/Persistence.csv")).unwrap();
    let rows: Vec<HashMap<String, String>> = reader.deserialize().map(Result::unwrap).collect();
    let updater = rows
        .iter()
        .find(|r| r["CheckID"] == "run_keys" && r["Value"].contains("updater.exe"))
        .unwrap();
    assert_eq!(updater["Severity"], "MEDIUM");
    assert_eq!(updater["ResolutionStatus"], "collected");
    assert_eq!(
        updater["SHA256"],
        kumade::model::sha256(b"MZ updater payload")
    );
    assert!(rows.iter().any(|r| r["Severity"] == "LOW"));
    let summary = json(t.path().join("hunt/Summary.json"));
    assert_eq!(summary["Status"], "Complete");
    assert_eq!(summary["Alerts"], 2);
    assert_eq!(summary["NeedsReview"], 4);
    assert_eq!(summary["Inventory"], 1);
    assert_eq!(updater["ProfileSeverity"], "MEDIUM");
    assert_eq!(updater["Disposition"], "Alert");
    assert!(!updater["TargetSourceId"].is_empty());
    assert!(t.path().join("hunt/PersistenceCoverage.csv").is_file());
    assert!(t.path().join("hunt/RunStarted.json").is_file());

    let (code, text) = run(
        &t,
        &[
            "hunt-persistence",
            "-d",
            "C",
            "--min-severity",
            "medium",
            "-t",
            "jsonl",
            "-o",
            "alerts",
        ],
    );
    assert_eq!(code, 0, "{text}");
    let lines = fs::read_to_string(t.path().join("alerts/Persistence.jsonl")).unwrap();
    assert_eq!(lines.lines().count(), 6);
    assert!(lines.lines().all(|l| l.contains("\"Severity\":\"MEDIUM\"")));
}

#[test]
fn list_checks_and_rejected_inputs() {
    let t = fixture();
    let (code, text) = run(&t, &["hunt-persistence", "--list-checks"]);
    assert_eq!(code, 0);
    assert_eq!(text.lines().count(), 136);
    assert!(text.contains("wmi_event_subscription\tT1546.003"));
    assert!(text.contains("outlook_vba\tT1137"));
    for args in [
        vec!["hunt-persistence", "-d", "C", "-o", "C/out"],
        vec![
            "hunt-persistence",
            "-d",
            "C",
            "--image",
            "x.vhdx",
            "-o",
            "o",
        ],
        vec![
            "hunt-persistence",
            "-d",
            "C",
            "--profile",
            "missing.yaml",
            "-o",
            "o2",
        ],
        vec![
            "collect",
            "-b",
            "-d",
            "C",
            "--no-persistence-files",
            "--persistence-min-severity",
            "high",
            "-o",
            "o3",
        ],
    ] {
        let (code, text) = run(&t, &args);
        assert_eq!(code, 2, "{args:?}: {text}");
    }
    assert!(!t.path().join("o2").exists());
}

#[test]
fn collect_adds_started_files_once_and_seals_the_reports() {
    let t = fixture();
    let (code, text) = collect(&t, &["-H", "summary.html"]);
    assert_eq!(code, 0, "{text}");
    let root = case(&t, "out");
    for name in [
        "ScanResults/Persistence.csv",
        "ScanResults/PersistenceCoverage.csv",
        "ScanResults/PersistenceSummary.json",
        "Kumade/InitialPlan.json",
    ] {
        assert!(root.join(name).is_file(), "{name}");
    }
    assert!(
        !root
            .join(kumade::paths::scan_result("WmiSubscriptions.txt"))
            .exists()
    );
    let seal = json(root.join(kumade::paths::record("Seal.json")));
    assert!(seal.to_string().contains("PersistenceSummary.json"));
    let html = fs::read_to_string(t.path().join("summary.html")).unwrap();
    let encoded = html
        .split_once(r#"id="alerts-persistence">"#)
        .unwrap()
        .1
        .split('<')
        .next()
        .unwrap();
    let bytes =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, encoded).unwrap();
    let alerts: Vec<Value> =
        serde_json::from_reader(flate2::read::GzDecoder::new(&bytes[..])).unwrap();
    let summary = json(root.join("ScanResults/PersistenceSummary.json"));
    assert_eq!(summary["Findings"], alerts.len());
    for (key, queue) in [
        ("Alerts", "Alert"),
        ("NeedsReview", "Review"),
        ("Inventory", "Inventory"),
    ] {
        let count = alerts
            .iter()
            .filter(|row| row["Disposition"] == queue)
            .count();
        assert!(count > 0);
        assert_eq!(summary[key], count);
    }
    assert!(
        alerts
            .iter()
            .any(|row| row["CheckID"] == "scheduled_task_files")
    );
    assert!(
        alerts
            .iter()
            .all(|row| !row["TriageReason"].as_str().unwrap().is_empty())
    );
    let collected = manifest(&root);
    let by_suffix = |suffix: &str| {
        collected
            .iter()
            .find(|(path, _)| path.ends_with(suffix))
            .map(|(_, artifacts)| artifacts.clone())
            .unwrap_or_else(|| panic!("{suffix} not collected: {collected:?}"))
    };
    for file in [
        "Users/Public/updater.exe",
        "Users/alice/AppData/Roaming/sync.bat",
        "ProgramData/svc.exe",
        "Windows/System32/svchost.exe",
        "ProgramData/task.cmd",
        "Windows/System32/Tasks/Updater",
        "Startup/run.vbs",
    ] {
        assert!(
            by_suffix(file).contains("windows.persistence.files"),
            "{file}"
        );
    }
    let summary = json(root.join(kumade::paths::scan_result("PersistenceSummary.json")));
    assert_eq!(summary["Status"], "Complete");
    assert_eq!(summary["CollectMinSeverity"], "LOW");
    let plan = json(root.join(kumade::paths::record("Plan.json")));
    assert_eq!(plan["Persistence"]["Computer"], "HOST01");
    let run_json = json(root.join(kumade::paths::record("Run.json")));
    assert_eq!(run_json["PersistenceDeferred"], true);
    let (verified, complete) = verify::verify(&root).unwrap();
    assert!(complete);
    assert!(verified >= 8, "{verified}");
}

/// Kumade 1.1 and earlier wrote the records and scan reports at the collection root.
fn move_to_the_root_layout(root: &Path) {
    let records = root.join(kumade::paths::RECORDS_DIR);
    let reports = root.join(kumade::paths::SCAN_RESULTS_DIR);
    for folder in [&records, &reports] {
        for entry in fs::read_dir(folder).unwrap() {
            let entry = entry.unwrap();
            fs::rename(entry.path(), root.join(entry.file_name())).unwrap();
        }
        fs::remove_dir(folder).unwrap();
    }
    let mut seal = json(root.join("Seal.json"));
    let digests = seal["MetadataSHA256"].as_object().unwrap().clone();
    seal["MetadataSHA256"] = digests
        .into_iter()
        .map(|(name, digest)| {
            let name = name
                .strip_prefix("Kumade/")
                .or_else(|| name.strip_prefix("ScanResults/"))
                .map_or(name.clone(), str::to_owned);
            (name, digest)
        })
        .collect();
    fs::write(root.join("Seal.json"), serde_json::to_vec(&seal).unwrap()).unwrap();
}

#[test]
fn collections_with_records_at_the_root_still_verify() {
    let t = fixture();
    let (code, text) = collect(&t, &[]);
    assert_eq!(code, 0, "{text}");
    let root = case(&t, "out");
    let (verified, _) = verify::verify(&root).unwrap();
    move_to_the_root_layout(&root);
    assert!(root.join("Persistence.csv").is_file());
    assert_eq!(verify::verify(&root).unwrap(), (verified, true));
    // Earlier versions allowed a source named Kumade. Its files are evidence.
    fs::create_dir(root.join("Kumade")).unwrap();
    for name in ["Run.json", "Seal.json"] {
        fs::write(root.join("Kumade").join(name), b"ordinary data").unwrap();
        assert_eq!(verify::verify(&root).unwrap(), (verified, true));
    }
    let (code, text) = run(&t, &["verify", root.to_str().unwrap()]);
    assert_eq!(code, 0, "{text}");
    fs::write(root.join("PersistenceCoverage.csv"), b"tampered").unwrap();
    let error = verify::verify(&root).unwrap_err().to_string();
    assert!(error.contains("PersistenceCoverage.csv"), "{error}");
}

#[test]
fn collect_honors_the_severity_threshold_and_can_turn_the_step_off() {
    let t = fixture();
    let (code, text) = collect(&t, &["--persistence-min-severity", "medium"]);
    assert_eq!(code, 0, "{text}");
    let root = case(&t, "out");
    let collected = manifest(&root);
    assert!(
        collected
            .keys()
            .any(|p| p.ends_with("Users/Public/updater.exe"))
    );
    // svchost.exe is only LOW (an allow rule without a verified signer).
    assert!(!collected.keys().any(|p| p.ends_with("svchost.exe")));
    fs::remove_dir_all(t.path().join("out")).unwrap();

    let (code, text) = collect(&t, &["--no-persistence-files"]);
    assert_eq!(code, 0, "{text}");
    let root = case(&t, "out");
    assert!(
        !root
            .join(kumade::paths::scan_result("Persistence.csv"))
            .exists()
    );
    assert!(
        !root
            .join(kumade::paths::record("InitialPlan.json"))
            .exists()
    );
    assert_eq!(manifest(&root).len(), 1);
    assert_eq!(
        json(root.join(kumade::paths::record("Run.json")))["PersistenceDeferred"],
        false
    );
    assert_eq!(verify::verify(&root).unwrap(), (1, true));
}

#[test]
fn collect_test_lists_the_persistence_step_without_running_it() {
    let t = fixture();
    let (code, text) = run(
        &t,
        &[
            "collect-test",
            "-d",
            "C",
            "--artifact",
            "windows.prefetch",
            "--allow-same-volume-output",
            "-o",
            "plan",
        ],
    );
    assert_eq!(code, 0, "{text}");
    assert!(text.contains(
        "Files that persistence entries start [windows.persistence.files] ( found during collection )"
    ));
    assert!(!t.path().join("plan/Persistence.csv").exists());
    let (code, text) = run(
        &t,
        &[
            "collect-test",
            "-d",
            "C",
            "--artifact",
            "windows.prefetch",
            "-P",
            "-X",
            "-o",
            "plan2",
        ],
    );
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("( excluded ) — remove -P or --no-persistence-files"));
}

/// The real hunt on the CI runner: staged live hives, Windows catalogs and the WMI query.
#[cfg(all(windows, target_pointer_width = "64"))]
#[test]
fn live_hunt_reads_locked_hives_signers_and_wmi() {
    let t = TempDir::new().unwrap();
    let output = t.path().join("live");
    let o = Command::new(env!("CARGO_BIN_EXE_kumade"))
        .args([
            "hunt-persistence",
            "-q",
            "--volume",
            "C:",
            "--allow-same-volume-output",
            "-o",
        ])
        .arg(&output)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(matches!(o.status.code(), Some(0 | 3)), "{text}");
    let summary = json(output.join("Summary.json"));
    eprintln!("{summary:#}");
    assert!(summary["InputsRead"].as_u64().unwrap() > 10, "{summary}");
    assert!(summary["Catalogs"].as_u64().unwrap() > 100, "{summary}");
    assert!(summary["Findings"].as_u64().unwrap() > 50, "{summary}");
    assert_ne!(summary["Computer"], "");
    assert!(matches!(
        summary["WmiQuery"].as_str(),
        Some("Complete" | "Partial")
    ));
    let mut reader = csv::Reader::from_path(output.join("Persistence.csv")).unwrap();
    let rows: Vec<HashMap<String, String>> = reader.deserialize().map(Result::unwrap).collect();
    // Services read from the locked SYSTEM hive, with catalog-signed built-in programs.
    assert!(
        rows.iter()
            .any(|r| r["CheckID"] == "windows_service_image_path"
                && r["Signer"].contains("Microsoft")
                && r["Severity"] == "INFO"),
        "no catalog-verified built-in service"
    );
    let mut coverage = csv::Reader::from_path(output.join("PersistenceCoverage.csv")).unwrap();
    let wmi_coverage: Vec<HashMap<String, String>> = coverage
        .deserialize()
        .map(Result::unwrap)
        .filter(|r: &HashMap<String, String>| r["CheckID"].starts_with("wmi_"))
        .collect();
    assert!(
        rows.iter()
            .any(|r| r["CheckID"] == "wmi_event_subscription" && r["RecordStatus"] == "live"),
        "no live WMI subscription row; WMI coverage: {wmi_coverage:?}"
    );
}

#[test]
fn literal_exclamation_in_a_task_target_does_not_abort_other_checks() {
    let t = fixture();
    let task = t.path().join("C/Windows/System32/Tasks/Updater");
    let contents = fs::read_to_string(&task).unwrap();
    fs::write(&task, contents.replace("task.cmd", "hello!.cmd")).unwrap();
    let dir = t.path().join("C/ProgramData");
    fs::rename(dir.join("task.cmd"), dir.join("hello!.cmd")).unwrap();
    fs::write(dir.join("hello1.cmd"), b"unrelated").unwrap();
    let (code, text) = collect(&t, &[]);
    assert_eq!(code, 0, "{text}");
    let collected = manifest(&case(&t, "out"));
    for path in ["ProgramData/hello!.cmd", "ProgramData/svc.exe"] {
        assert!(collected.keys().any(|p| p.ends_with(path)), "{collected:?}");
    }
    assert!(!collected.keys().any(|p| p.ends_with("hello1.cmd")));
}

#[test]
fn a_damaged_input_preserves_other_findings_and_marks_both_commands_partial() {
    for path in [
        "C/Windows/System32/config/SYSTEM",
        "C/Windows/System32/Tasks/Updater",
    ] {
        let t = fixture();
        fs::write(t.path().join(path), b"not a valid input").unwrap();
        let (code, text) = run(
            &t,
            &[
                "hunt-persistence",
                "-d",
                "C",
                "--computer",
                "HOST01",
                "-o",
                "hunt",
            ],
        );
        assert_eq!(code, 3, "{path}: {text}");
        let summary = json(t.path().join("hunt/Summary.json"));
        assert_eq!(summary["Status"], "Partial");
        assert!(summary["Findings"].as_u64().unwrap() > 0);
        let (code, text) = collect(&t, &[]);
        assert_eq!(code, 3, "{path}: {text}");
        let root = case(&t, "out");
        assert_eq!(
            json(root.join(kumade::paths::scan_result("PersistenceSummary.json")))["Status"],
            "Partial"
        );
        assert!(!verify::verify(&root).unwrap().1);
        assert!(
            manifest(&root)
                .keys()
                .any(|p| p.ends_with("Users/Public/updater.exe"))
        );
    }
}

#[test]
fn no_persistence_inputs_do_not_pass_as_a_successful_standalone_hunt() {
    let t = TempDir::new().unwrap();
    fs::create_dir(t.path().join("C")).unwrap();
    let (code, text) = run(
        &t,
        &[
            "hunt-persistence",
            "-d",
            "C",
            "--computer",
            "TEST",
            "-o",
            "hunt",
        ],
    );
    assert_eq!(code, 3, "{text}");
    assert_eq!(
        json(t.path().join("hunt/Summary.json"))["Status"],
        "Partial"
    );
}

#[test]
fn verify_requires_the_live_wmi_report_even_if_its_digest_was_omitted() {
    let t = fixture();
    let (code, text) = collect(&t, &[]);
    assert_eq!(code, 0, "{text}");
    let root = case(&t, "out");
    let mut seal = json(root.join(kumade::paths::record("Seal.json")));
    for name in ["Kumade/Plan.json", "ScanResults/PersistenceSummary.json"] {
        let mut data = json(root.join(name));
        let report = if name == "Kumade/Plan.json" {
            &mut data["Persistence"]
        } else {
            &mut data
        };
        report["WmiQuery"] = "Complete".into();
        report["WmiPersistence"] = true.into();
        let bytes = serde_json::to_vec(&data).unwrap();
        fs::write(root.join(name), &bytes).unwrap();
        seal["MetadataSHA256"][name] = kumade::model::sha256(&bytes).into();
    }
    fs::write(
        root.join(kumade::paths::record("Seal.json")),
        serde_json::to_vec(&seal).unwrap(),
    )
    .unwrap();
    let err = verify::verify(&root).unwrap_err().to_string();
    assert!(
        err.contains("Missing sealed persistence report: WmiSubscriptions.txt"),
        "{err}"
    );
    let data = b"example subscription";
    fs::write(
        root.join(kumade::paths::scan_result("WmiSubscriptions.txt")),
        data,
    )
    .unwrap();
    seal["MetadataSHA256"]["ScanResults/WmiSubscriptions.txt"] = kumade::model::sha256(data).into();
    fs::write(
        root.join(kumade::paths::record("Seal.json")),
        serde_json::to_vec(&seal).unwrap(),
    )
    .unwrap();
    assert!(verify::verify(&root).unwrap().1);
}

#[test]
fn command_correlates_a_real_task_registration_on_every_architecture() {
    let t = fixture();
    let system = t.path().join("C/Windows/System32");
    fs::rename(system.join("Tasks/Updater"), system.join("Tasks/eviltask")).unwrap();
    let logs = system.join("winevt/Logs");
    fs::create_dir_all(&logs).unwrap();
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/persistence/task-creation.evtx"),
        logs.join("Security.evtx"),
    )
    .unwrap();
    let (code, text) = run(
        &t,
        &[
            "hunt-persistence",
            "-d",
            "C",
            "--computer",
            "srvdefender01.offsec.lan",
            "-o",
            "hunt",
        ],
    );
    assert_eq!(code, 0, "{text}");
    let mut reader = csv::Reader::from_path(t.path().join("hunt/Persistence.csv")).unwrap();
    let task = reader
        .deserialize::<HashMap<String, String>>()
        .map(Result::unwrap)
        .find(|r| r["CheckID"] == "scheduled_task_files")
        .unwrap();
    assert_eq!(task["ChangeEvidence"], "RESOLVED");
    assert!(task["ChangeSource"].contains("RecordID 2"));
    assert!(task["ChangeSource"].contains("4698"));
    assert!(task["LastChange"].starts_with("2021-04-21T13:30:00.589460"));
    #[cfg(not(target_arch = "x86"))]
    assert_eq!(task["LastChange"], "2021-04-21T13:30:00.589460900Z");
}

#[test]
fn static_selections_track_the_same_inputs_as_the_hunt() {
    use kumade::catalog::{Catalog, DEFAULT_CATALOG};
    let catalog: Catalog = serde_yaml_ng::from_str(DEFAULT_CATALOG).unwrap();
    let inputs: Catalog =
        serde_yaml_ng::from_str(include_str!("../artifacts/persistence.yaml")).unwrap();
    for (check, group) in [
        ("powershell", "startup-files"),
        ("office", "startup-files"),
        ("terminal", "startup-files"),
        ("error_handler", "startup-files"),
        ("accessibility", "startup-binaries"),
    ] {
        let source = inputs
            .artifacts
            .iter()
            .find(|d| d.id == format!("persistence.{check}"))
            .unwrap();
        let id = format!("windows.{group}.{}", check.replace('_', "-"));
        let saved = catalog.artifacts.iter().find(|d| d.id == id).unwrap();
        assert_eq!(source.patterns, saved.patterns, "{id}");
        assert_eq!(source.profile_patterns, saved.profile_patterns, "{id}");
        assert_eq!(source.profile_roots, saved.profile_roots, "{id}");
        assert_eq!(source.exclude_patterns, saved.exclude_patterns, "{id}");
    }
}

#[test]
fn outlook_vba_is_inventory_and_shared_hunt_inputs_are_copied_once() {
    let project = "Users/alice/AppData/Roaming/Microsoft/Outlook/VbaProject.OTM";
    let profile = "Program Files (x86)/PowerShell/7/Microsoft.PowerShell_profile.ps1";
    let unrelated = "Program Files (x86)/PowerShell/7/backup-profile.ps1";
    let sibling = "Users/alice/AppData/Roaming/Microsoft/Outlook/saved.otm";
    for (extra, keep_project, hunt, both) in [
        (&[][..], false, true, false),
        (&["--startup-files"][..], true, true, false),
        (
            &["--startup-files", "--persistence-min-severity", "info"][..],
            true,
            true,
            true,
        ),
        (&["--startup-files", "-P"][..], true, false, false),
    ] {
        let t = fixture();
        for path in [project, profile, unrelated, sibling] {
            let path = t.path().join("C").join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"test input").unwrap();
        }
        let (code, text) = collect(&t, extra);
        assert_eq!(code, 0, "{text}");
        let root = case(&t, "out");
        // The acquisition journal records the original selector at copy time.
        // The final plan also includes any later matches from the hunt.
        let plan: kumade::model::Plan =
            serde_json::from_slice(&fs::read(root.join("Kumade/Plan.json")).unwrap()).unwrap();
        let tags = |path: &str| {
            plan.files
                .iter()
                .find(|f| f.relative_path == Path::new(path))
                .map(|f| &f.artifacts)
        };
        let selected =
            |file: &str, id: &str| tags(file).is_some_and(|keys| keys.iter().any(|k| k == id));
        assert_eq!(tags(project).is_some(), keep_project);
        assert!(tags(unrelated).is_none());
        assert!(tags(sibling).is_none());
        assert_eq!(
            selected(project, "windows.startup-files.office"),
            keep_project
        );
        assert_eq!(
            selected(profile, "windows.startup-files.powershell"),
            keep_project
        );
        assert_eq!(selected(project, "windows.persistence.files"), both);
        assert_eq!(selected(profile, "windows.persistence.files"), hunt);
        let manifest_json = fs::read_to_string(root.join("Kumade/Manifest.jsonl")).unwrap();
        for (name, n) in [
            ("VbaProject.OTM", usize::from(keep_project)),
            ("Microsoft.PowerShell_profile.ps1", 1),
        ] {
            assert_eq!(
                manifest_json
                    .lines()
                    .filter(|line| line.contains(name))
                    .count(),
                n
            );
        }
        let path = root.join("ScanResults/Persistence.csv");
        assert_eq!(path.exists(), hunt);
        if hunt {
            let rows: Vec<HashMap<String, String>> = csv::Reader::from_path(path)
                .unwrap()
                .deserialize()
                .map(Result::unwrap)
                .collect();
            let vba: Vec<_> = rows
                .iter()
                .filter(|r| r["CheckID"] == "outlook_vba")
                .collect();
            assert_eq!(vba.len(), 1);
            assert_eq!(vba[0]["Severity"], "INFO");
            assert_eq!(vba[0]["SHA256"], kumade::model::sha256(b"test input"));
            assert!(rows.iter().any(|r| r["CheckID"] == "powershell_profiles"
                && r["Value"].contains("Program Files (x86)")));
        }
        assert!(verify::verify(&root).unwrap().1);
    }
}

#[test]
fn same_collection_yara_matches_raise_persistence_priority_before_sealing() {
    let t = fixture();
    fs::write(
        t.path().join("checks.yar"),
        r#"
        rule FileIndicator {
            meta: score = 75
            strings: $a = "MZ updater payload"
            condition: $a
        }
        rule LibraryPattern {
            meta: score = 60
            strings: $a = "MZ svchost"
            condition: $a
        }
        rule WeakPattern {
            meta: score = 59
            strings: $a = "MZ service payload"
            condition: $a
        }
    "#,
    )
    .unwrap();
    let (code, text) = collect(
        &t,
        &[
            "--scan-files",
            "--yara-rules",
            "checks.yar",
            "-H",
            "triage.html",
        ],
    );
    assert_eq!(code, 0, "{text}");
    let root = case(&t, "out");
    let rows: Vec<HashMap<String, String>> =
        csv::Reader::from_path(root.join("ScanResults/Persistence.csv"))
            .unwrap()
            .deserialize()
            .map(Result::unwrap)
            .collect();
    let target = |p: &str| {
        rows.iter()
            .find(|r| r["ResolvedPath"].ends_with(p))
            .unwrap()
    };
    let updater = target("updater.exe");
    assert_eq!(updater["Disposition"], "Alert");
    assert_eq!(updater["ProfileSeverity"], "MEDIUM");
    assert_eq!(updater["Severity"], "HIGH");
    assert!(updater["TriageReason"].contains("FileIndicator"));
    let library = target("svchost.exe");
    assert_eq!(library["Disposition"], "Review");
    assert_eq!(library["Severity"], "MEDIUM");
    assert!(library["TriageReason"].contains("LibraryPattern"));
    assert!(!target("svc.exe")["TriageReason"].contains("WeakPattern"));
    let summary = json(root.join("ScanResults/PersistenceSummary.json"));
    assert_eq!(summary["BySeverity"]["HIGH"], 1);
    assert_eq!(summary["Alerts"], 2);
    assert_eq!(summary["NeedsReview"], 5);
    assert_eq!(summary["Inventory"], 0);
    assert_eq!(json(root.join("Kumade/Plan.json"))["Persistence"], summary);
    assert!(verify::verify(&root).unwrap().1);
}

#[test]
fn offline_yara_and_persistence_keep_original_labels_when_correlated() {
    for label in [None, Some("Acquisition17")] {
        let t = fixture();
        fs::write(
            t.path().join("check.yar"),
            r#"rule FileIndicator { meta: score = 75 strings: $a = "MZ updater payload" condition: $a }"#,
        )
        .unwrap();
        let mut args = vec![
            "collect",
            "-b",
            "-X",
            "-d",
            "C",
            "-a",
            "windows.prefetch",
            "--scan-files",
            "--yara-rules",
            "check.yar",
            "-o",
            "out",
        ];
        if let Some(name) = label {
            args.extend(["--computer", name]);
        }
        let (code, text) = run(&t, &args);
        assert_eq!(code, 0, "{text}");
        let root = case(&t, "out");
        let plan = json(root.join("Kumade/Plan.json"));
        assert_eq!(
            plan["Sources"][0]["Computer"],
            label.unwrap_or("OfflineComputer")
        );
        let updater = csv::Reader::from_path(root.join("ScanResults/Persistence.csv"))
            .unwrap()
            .deserialize::<HashMap<String, String>>()
            .map(Result::unwrap)
            .find(|r| r["ResolvedPath"].ends_with("updater.exe"))
            .unwrap();
        assert_eq!(updater["Comp"], "HOST01");
        assert_eq!(updater["Severity"], "HIGH");
        assert!(updater["TriageReason"].contains("FileIndicator"));
        assert!(verify::verify(&root).unwrap().1);
    }
}

#[path = "fixtures/inert_pe.rs"]
mod inert_pe;

#[test]
fn sysvol_and_iis_require_the_matching_staged_file_and_virtual_path() {
    let t = fixture();
    let root = t.path().join("C");
    let write = |relative: &str, bytes: &[u8]| {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    };
    let policy =
        "Windows/SYSVOL/domain/Policies/{11111111-2222-3333-4444-555555555555}/Machine/Scripts";
    write(
        &format!("{policy}/scripts.ini"),
        b"[Startup]\n0CmdLine=Tool.exe\n1CmdLine=missing.exe\n[Logon]\n0CmdLine=wrongphase.vbs",
    );
    write(&format!("{policy}/Startup/Tool.exe"), &inert_pe::pe());
    write(
        "Windows/SYSVOL/domain/Policies/unrelated/Machine/Scripts/scripts.ini",
        b"[Startup]\n0CmdLine=unrelated.exe",
    );
    // Disconnected tokens only. No executable script or server code.
    let indicators=b"request.form ProcessStartInfo cmd.exe .Start( RedirectStandardOutput=true StandardOutput.Read Response.Write";
    write("inetpub/wwwroot/site/Check.aspx", indicators);
    write("inetpub/wwwroot/other/Check.aspx", indicators);
    write(
        "inetpub/wwwroot/site/normal.aspx",
        b"Request.Form Response.Write",
    );
    write(
        "inetpub/wwwroot/site/large.aspx",
        &vec![b' '; 2 * 1024 * 1024 + 1],
    );
    write(
        "Windows/Microsoft.NET/Framework64/v4.0/Temporary ASP.NET Files/root/cache/app.compiled",
        br#"<preserve virtualPath="/SITE/check.aspx" assembly="App_web_x"/>"#,
    );
    let (code, out) = run(
        &t,
        &[
            "hunt-persistence",
            "-d",
            "C",
            "--computer",
            "HOST01",
            "-o",
            "hunt",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let read = |name: &str| {
        let mut reader = csv::Reader::from_path(t.path().join("hunt").join(name)).unwrap();
        reader
            .deserialize::<HashMap<String, String>>()
            .map(Result::unwrap)
            .collect::<Vec<_>>()
    };
    let rows = read("Persistence.csv");
    let findings = |id: &str| {
        rows.iter()
            .filter(|r| r["CheckID"] == id)
            .collect::<Vec<_>>()
    };
    let policies = findings("sysvol_scripts");
    assert_eq!(policies.len(), 2);
    let staged = policies.iter().find(|r| r["Value"] == "Tool.exe").unwrap();
    assert_eq!(staged["SHA256"], kumade::model::sha256(&inert_pe::pe()));
    assert_eq!(staged["Disposition"], "Alert");
    assert!(staged["TriageReason"].contains("incomplete"));
    assert_ne!(
        policies
            .iter()
            .find(|r| r["Value"] == "missing.exe")
            .unwrap()["Disposition"],
        "Alert"
    );
    let pages = findings("aspnet_command_page");
    assert_eq!(pages.len(), 2);
    for row in pages {
        assert_eq!(row["Disposition"], "Alert");
        assert_eq!(
            row["Severity"],
            if row["ResolvedPath"].contains("/site/") {
                "HIGH"
            } else {
                "MEDIUM"
            }
        );
    }
    let coverage = read("PersistenceCoverage.csv");
    let web: Vec<_> = coverage
        .iter()
        .filter(|r| r["CheckID"] == "aspnet_command_page")
        .collect();
    assert_eq!(web.len(), 1);
    assert_eq!(web[0]["Status"], "partial");
    assert!(web[0]["Detail"].contains("2 MiB"));
}
