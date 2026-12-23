// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
use super::engine::checks::registry_tests::{Node, hive_bytes};
use super::*;

/// The synthetic hives in `tests/fixtures/persistence/synthetic/`.
pub(crate) fn hives() -> [(&'static str, Vec<u8>); 3] {
    let mut software = Node::default();
    software.text(
        r"Microsoft\Windows\CurrentVersion\Run",
        "Updater",
        r#""C:\Users\Public\updater.exe" --quiet"#,
    );
    software.text(
        r"Microsoft\Windows NT\CurrentVersion",
        "SystemRoot",
        r"C:\Windows",
    );
    software.text(
        r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe",
        "Debugger",
        r"C:\Windows\System32\cmd.exe",
    );
    software.text(
        r"Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-1-2-3-1001",
        "ProfileImagePath",
        r"C:\Users\alice",
    );
    let mut system = Node::default();
    system.number("Select", "Current", 1);
    system.text(
        r"ControlSet001\Control\ComputerName\ComputerName",
        "ComputerName",
        "HOST01",
    );
    system.text(
        r"ControlSet001\Services\Updsvc",
        "ImagePath",
        r"C:\ProgramData\svc.exe",
    );
    system.number(r"ControlSet001\Services\Updsvc", "Start", 2);
    system.number(r"ControlSet001\Services\Updsvc", "Type", 16);
    system.text(
        r"ControlSet001\Services\Updsvc",
        "ObjectName",
        "LocalSystem",
    );
    // An allow rule covers svchost-hosted services; without a verified signer it is LOW.
    system.text(
        r"ControlSet001\Services\Netsvc",
        "ImagePath",
        r"%SystemRoot%\system32\svchost.exe -k netsvcs -p",
    );
    system.number(r"ControlSet001\Services\Netsvc", "Start", 2);
    system.number(r"ControlSet001\Services\Netsvc", "Type", 32);
    let mut user = Node::default();
    user.text(
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        "Sync",
        r"C:\Users\alice\AppData\Roaming\sync.bat",
    );
    [
        ("SOFTWARE", hive_bytes(&software, "SOFTWARE")),
        ("SYSTEM", hive_bytes(&system, "SYSTEM")),
        ("NTUSER.DAT", hive_bytes(&user, "NTUSER.DAT")),
    ]
}

/// A mounted volume with those hives, the programs they start, a scheduled task,
/// a startup script and a PowerShell profile.
pub(crate) fn volume(root: &Path) {
    let write = |relative: &str, data: &[u8]| {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    };
    for (name, bytes) in hives() {
        if name == "NTUSER.DAT" {
            write("Users/alice/NTUSER.DAT", &bytes);
        } else {
            write(&format!("Windows/System32/config/{name}"), &bytes);
        }
    }
    write("Users/Public/updater.exe", b"MZ updater payload");
    write("Users/alice/AppData/Roaming/sync.bat", b"@echo sync");
    write("ProgramData/svc.exe", b"MZ service payload");
    write("Windows/System32/cmd.exe", b"MZ cmd");
    write("Windows/System32/svchost.exe", b"MZ svchost");
    write("ProgramData/task.cmd", b"@echo task");
    write(
        "Windows/System32/Tasks/Updater",
        br#"<?xml version="1.0" encoding="UTF-8"?><Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><RegistrationInfo><URI>\Updater</URI></RegistrationInfo><Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Actions Context="Author"><Exec><Command>C:\ProgramData\task.cmd</Command><Arguments>-q</Arguments></Exec></Actions></Task>"#,
    );
    write(
        "ProgramData/Microsoft/Windows/Start Menu/Programs/Startup/run.vbs",
        b"WScript.Echo 1",
    );
    write(
        "Users/alice/Documents/WindowsPowerShell/profile.ps1",
        b"Write-Host profile",
    );
    write("Users/alice/Documents/notes.txt", b"not persistence");
}

fn source(root: &Path) -> Source {
    discovery::directory_source(&platform::canonicalize(root).unwrap(), "C", "HOST01").unwrap()
}

fn settings() -> hunt::Settings {
    hunt::Settings {
        profile: None,
        timeline: true,
        wmi_query: false,
    }
}

fn run_hunt_on(root: &Path) -> hunt::Hunt {
    let work = tempfile::tempdir().unwrap();
    run_hunt(
        &[source(root)],
        &settings(),
        &HashMap::new(),
        work.path(),
        2,
    )
    .unwrap()
}

#[test]
#[ignore = "writes the committed synthetic hives; set KUMADE_PERSISTENCE_FIXTURES"]
fn write_synthetic_hives() {
    let dir = PathBuf::from(std::env::var("KUMADE_PERSISTENCE_FIXTURES").unwrap());
    fs::create_dir_all(&dir).unwrap();
    for (name, bytes) in hives() {
        fs::write(dir.join(name), bytes).unwrap();
    }
}

#[test]
fn committed_synthetic_hives_match_the_generator() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/persistence/synthetic");
    for (name, bytes) in hives() {
        assert_eq!(fs::read(dir.join(name)).unwrap(), bytes, "{name}");
    }
}

#[test]
fn hunts_entries_resolves_started_files_in_place_and_shows_source_paths() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("C");
    volume(&root);
    let hunt = run_hunt_on(&root);
    assert_eq!(hunt.computer, "HOST01");
    assert!(hunt.issues.is_empty(), "{:?}", hunt.issues);
    let find = |check: &str, value: &str| {
        hunt.findings
            .iter()
            .find(|f| f.check_id == check && f.value.contains(value))
            .unwrap_or_else(|| panic!("{check} {value}: {:#?}", hunt.findings))
    };
    let run = find("run_keys", "updater.exe");
    assert_eq!(run.resolution_status, "collected");
    assert_eq!(run.exists, Some(true));
    assert_eq!(run.sha256, model::sha256(b"MZ updater payload"));
    let shown = paths::source_label(&platform::canonicalize(&root).unwrap()).into_owned();
    assert!(run.source_file.starts_with(&shown), "{}", run.source_file);
    assert!(!run.source_file.contains(".kumade-persistence"));
    assert_eq!(find("run_keys", "sync.bat").resolution_status, "collected");
    assert_eq!(
        find("windows_service_image_path", "svc.exe").resolution_status,
        "collected"
    );
    // An unrecognized autorun stays visible without automatically becoming an alert.
    assert_eq!(run.disposition, Disposition::Alert);
    assert_eq!(
        find("run_keys", "sync.bat").disposition,
        Disposition::Review
    );
    let debugger = find("ifeo_debugger", "cmd.exe");
    assert_eq!(debugger.severity, "MEDIUM");
    assert_eq!(find("run_keys", "updater.exe").severity, "MEDIUM");
    find("scheduled_task_files", "task.cmd");
    find("startup_folder", "run.vbs");
    find("powershell_profiles", "profile.ps1");

    let payloads: BTreeMap<String, &hunt::Payload> = hunt
        .payloads
        .iter()
        .map(|p| (paths::relative_text(&p.relative).unwrap(), p))
        .collect();
    for path in [
        "Users/Public/updater.exe",
        "Users/alice/AppData/Roaming/sync.bat",
        "ProgramData/svc.exe",
        "Windows/System32/cmd.exe",
        "ProgramData/task.cmd",
        "Windows/System32/Tasks/Updater",
        "ProgramData/Microsoft/Windows/Start Menu/Programs/Startup/run.vbs",
        "Users/alice/Documents/WindowsPowerShell/profile.ps1",
    ] {
        assert!(payloads.contains_key(path), "{path}: {:?}", payloads.keys());
    }
    assert!(!payloads.contains_key("Users/alice/Documents/notes.txt"));
    assert!(!payloads.keys().any(|p| p.ends_with("SOFTWARE")));
    assert_eq!(
        payloads["Users/Public/updater.exe"].sha256,
        model::sha256(b"MZ updater payload")
    );
}

#[test]
fn command_writes_findings_coverage_and_summary_and_respects_min_severity() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("C");
    volume(&root);
    let output = dir.path().join("out");
    let options = Options {
        background: false,
        quiet: true,
        sources: vec![root.clone()],
        image: None,
        map_drive: Vec::new(),
        volumes: vec![],
        computer: Some("HOST01".into()),
        profile: None,
        min_severity: Severity::Medium,
        no_timeline: false,
        no_wmi_query: false,
        list_checks: false,
        threads: 2,
        output: Some(output.clone()),
        format: crate::yara_scan::Format::Csv,
        allow_same_volume_output: false,
    };
    assert_eq!(run(&options).unwrap(), 0);
    let mut reader = csv::Reader::from_path(output.join("Persistence.csv")).unwrap();
    let headers = reader.headers().unwrap().clone();
    let severity = headers.iter().position(|h| h == "Severity").unwrap();
    // Juntei's column order, which each row follows.
    assert_eq!(&headers[0], "Comp");
    assert_eq!(&headers[8], "Severity");
    assert_eq!(&headers[26], "References");
    let rows: Vec<_> = reader.records().map(Result::unwrap).collect();
    assert!(!rows.is_empty());
    assert!(
        rows.iter()
            .all(|r| matches!(&r[severity], "MEDIUM" | "HIGH"))
    );
    let summary: serde_json::Value =
        serde_json::from_reader(File::open(output.join("Summary.json")).unwrap()).unwrap();
    assert_eq!(summary["Status"], "Complete");
    assert_eq!(summary["Computer"], "HOST01");
    assert!(summary["Findings"].as_u64().unwrap() > rows.len() as u64);
    assert_eq!(
        summary["Alerts"].as_u64().unwrap() + summary["NeedsReview"].as_u64().unwrap(),
        rows.len() as u64
    );
    assert!(summary["Inventory"].as_u64().unwrap() > 0);
    assert_eq!(summary["WmiQuery"], "NotRun");
    assert!(output.join("PersistenceCoverage.csv").is_file());
    assert!(!output.join(WMI_FILE).exists());
    // The stage is gone.
    assert!(
        fs::read_dir(&output).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with('.'))
    );
    // Results inside the evidence are refused.
    let inside = Options {
        output: Some(root.join("out")),
        ..options
    };
    assert!(run(&inside).is_err());
}

#[test]
fn collected_copies_supply_inputs_and_payloads_join_the_plan_once() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("C");
    volume(&root);
    let source = source(&root);
    let rules = crate::catalog::Rules::load(crate::catalog::DEFAULT_CATALOG).unwrap();
    let mut plan = discovery::build_plan(
        vec![source.clone()],
        &rules,
        &["windows.tasks".into()],
        false,
    )
    .unwrap();
    let task = plan
        .files
        .iter()
        .position(|f| f.relative_path.ends_with("Updater"))
        .unwrap();
    // The task was collected; its copy, not the source, is read.
    let copy = dir.path().join("copy-of-task");
    fs::copy(&plan.files[task].source_path, &copy).unwrap();
    let mut copies = HashMap::new();
    copies.insert(
        (source.id.clone(), plan.files[task].relative_path.clone()),
        CopyInput {
            root: dir.path().to_owned(),
            path: copy,
            sha256: String::new(),
            before: None,
        },
    );
    let before = plan.files.len();
    let work = tempfile::tempdir().unwrap();
    augment_with_copies(
        &mut plan,
        &CollectSettings {
            min_severity: Severity::Low,
            profile: None,
            wmi_query: false,
        },
        &copies,
        work.path(),
        2,
        true,
    )
    .unwrap();
    let report = plan.persistence.as_ref().unwrap();
    assert_eq!(report.status, "Complete", "{:?}", plan.issues);
    assert!(report.selected_new >= 6);
    // The collected task gained the artifact instead of a second task.
    assert_eq!(
        plan.files
            .iter()
            .filter(|f| f.relative_path.ends_with("Updater"))
            .count(),
        1
    );
    assert!(plan.files[task].artifacts.iter().any(|a| a == ARTIFACT));
    assert_eq!(plan.files.len() as u64, before as u64 + report.selected_new);
    let added = plan
        .files
        .iter()
        .find(|f| f.relative_path.ends_with("updater.exe"))
        .unwrap();
    assert_eq!(
        added.expected_sha256.as_deref(),
        Some(model::sha256(b"MZ updater payload").as_str())
    );
    assert!(plan.coverage.iter().any(|c| c.artifact_id == ARTIFACT));
    assert!(report.metadata_reserve() > 1024 * 1024);
    // The reports a collection seals.
    let out = tempfile::tempdir().unwrap();
    report
        .write_reports(|name| Ok(File::create_new(out.path().join(name))?))
        .unwrap();
    for name in REPORT_FILES {
        assert!(out.path().join(name).is_file(), "{name}");
    }
}

#[test]
fn medium_threshold_collects_only_suspicious_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("C");
    volume(&root);
    let hunt = run_hunt_on(&root);
    let rules = crate::catalog::Rules::load(crate::catalog::DEFAULT_CATALOG).unwrap();
    let mut plan = discovery::build_plan(
        vec![source(&root)],
        &rules,
        &["windows.prefetch".into()],
        false,
    )
    .unwrap();
    let mut report = Report::default();
    add_payloads(&mut plan, &hunt, Severity::Medium, &mut report).unwrap();
    let alerts: Vec<_> = hunt
        .payloads
        .iter()
        .filter(|p| p.severity >= Severity::Medium)
        .collect();
    assert!(!alerts.is_empty());
    assert_eq!(report.selected_new, alerts.len() as u64);
    assert!(report.selected_new < hunt.payloads.len() as u64);
}

#[test]
fn missing_inputs_leave_checks_not_collected_rather_than_failing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("C");
    fs::create_dir_all(root.join("Windows/System32")).unwrap();
    let hunt = run_hunt_on(&root);
    assert!(hunt.findings.is_empty());
    assert!(hunt.coverage.iter().any(|c| c.status == "not_collected"));
    assert!(hunt.coverage.iter().all(|c| c.status != "failed"));
}

#[test]
fn csv_values_match_every_header_even_when_all_rows_are_filtered() {
    let dir = tempfile::tempdir().unwrap();
    let mut values = serde_json::to_value(Finding::default()).unwrap();
    let object = values.as_object_mut().unwrap();
    for (name, column) in object.iter_mut() {
        *column = match name.as_str() {
            "Severity" => serde_json::json!("MEDIUM"),
            "Disposition" => serde_json::json!("Review"),
            "Exists" | "IsLOLBIN" => serde_json::json!(true),
            "IsBuiltin" | "IsInOS-Directory" => serde_json::json!(false),
            _ => serde_json::json!(format!("sentinel for {name}")),
        }
    }
    let finding: Finding = serde_json::from_value(values.clone()).unwrap();
    for min in [Severity::Info, Severity::High] {
        let path = dir.path().join(format!("{}.csv", min.label()));
        write_findings(
            File::create(&path).unwrap(),
            crate::yara_scan::Format::Csv,
            std::slice::from_ref(&finding),
            min,
        )
        .unwrap();
        let mut reader = csv::Reader::from_path(path).unwrap();
        let header = reader.headers().unwrap().clone();
        assert_eq!(header, finding_fields().unwrap());
        assert_eq!(header.len(), values.as_object().unwrap().len());
        let rows = reader.records().map(Result::unwrap).collect::<Vec<_>>();
        assert_eq!(rows.len(), usize::from(min == Severity::Info));
        for row in rows {
            for (key, actual) in header.iter().zip(row.iter()) {
                let expected = &values[key];
                assert_eq!(
                    actual,
                    expected
                        .as_str()
                        .map_or_else(|| expected.to_string(), str::to_owned),
                    "{key}"
                );
            }
        }
    }
}

#[test]
fn interrupted_or_incomplete_wmi_queries_keep_evidence_and_mark_partial() {
    let line = r#"{"Kind":"Object","Namespace":"root\\subscription","Class":"__EventFilter","RelPath":"__EventFilter.Name=\"確認\"","Properties":{"Name":"確認"}}"#;
    let completed = format!(
        "{line}\n{}\n",
        r#"{"Kind":"Complete","Namespaces":1,"Objects":1}"#
    );
    for (input, expected) in [
        (completed.clone(), "Complete"),
        (line.into(), "Partial"),
        (
            format!(
                "{}\n{completed}",
                r#"{"Kind":"Error","Message":"Access denied"}"#
            ),
            "Partial",
        ),
    ] {
        let hunt = hunt::Hunt {
            wmi: Some(wmi::parse(input.as_bytes()).unwrap()),
            ..Default::default()
        };
        let report = Report::from_hunt(&hunt, String::new());
        assert_eq!(report.wmi_query, expected);
        assert_eq!(report.status, expected);
        assert!(report.wmi_text.as_ref().unwrap().contains("確認"));
        let roundtrip: Report =
            serde_json::from_slice(&serde_json::to_vec(&report).unwrap()).unwrap();
        assert!(roundtrip.has_wmi_text());
    }
    let carved = Report {
        wmi_query: "NotRun".into(),
        wmi_persistence: true,
        ..Default::default()
    };
    assert!(!carved.has_wmi_text());
}

#[test]
fn only_an_empty_system_profile_without_transaction_data_is_a_placeholder() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("C");
    volume(&root);
    let system = root.join("Windows/System32/config/systemprofile");
    fs::create_dir_all(&system).unwrap();
    for name in ["ntuser.dat", "ntuser.dat.LOG1", "ntuser.dat.LOG2"] {
        fs::write(system.join(name), b"").unwrap();
    }
    let inspect = || Report::from_hunt(&run_hunt_on(&root), String::new());
    let report = inspect();
    assert_eq!(report.status, "Complete");
    assert!(
        report
            .coverage_rows
            .iter()
            .any(|row| row.detail.contains("Empty LocalSystem profile"))
    );
    fs::write(system.join("ntuser.dat.LOG1"), b"transaction data").unwrap();
    assert_eq!(inspect().status, "Partial");
    fs::write(system.join("ntuser.dat.LOG1"), b"").unwrap();
    fs::write(system.join("ntuser.dat"), b"broken").unwrap();
    assert_eq!(inspect().status, "Partial");
    fs::write(system.join("ntuser.dat"), b"").unwrap();
    fs::write(root.join("Users/alice/NTUSER.DAT"), b"").unwrap();
    assert_eq!(inspect().status, "Partial");
}

#[test]
fn legacy_task_inventory_requires_a_consistent_software_hive() {
    const WIN: &str = r"Microsoft\Windows NT\CurrentVersion";
    let load = |build: &str, count: usize, sd: Option<Vec<u8>>, partial: bool| {
        let mut hive = Node::default();
        if !build.is_empty() {
            hive.text(
                WIN,
                "CurrentVersion",
                if build == "7601" { "6.1" } else { "6.3" },
            );
            hive.text(WIN, "CurrentBuildNumber", build);
        }
        for i in 0..count {
            let cache = format!(r"{WIN}\Schedule\TaskCache");
            let guid = format!("{{00000000-0000-0000-0000-{i:012}}}");
            let task = format!(r"\Folder\Task{i}");
            let key = format!(r"{cache}\Tree{task}");
            hive.text(&key, "Id", &guid);
            hive.number(&key, "Index", 3);
            if i == 0
                && let Some(data) = &sd
            {
                hive.put(&key, "SD", 3, data.clone());
            }
            if !partial || i != 0 {
                hive.text(&format!(r"{cache}\Tasks\{guid}"), "Path", &task);
            }
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("C");
        let dir = root.join("Windows/System32/config");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("SOFTWARE"), hive_bytes(&hive, "SOFTWARE")).unwrap();
        run_hunt_on(&root)
            .findings
            .into_iter()
            .filter(|f| f.check_id == "hidden_scheduled_task")
            .collect::<Vec<_>>()
    };
    let stale = load("7601", 3, None, true);
    assert_eq!(stale.len(), 3);
    assert!(
        stale
            .iter()
            .all(|f| f.disposition == Disposition::Inventory)
    );
    let inventory = load("7601", 2, None, false);
    assert_eq!(inventory.len(), 2);
    assert!(
        inventory
            .iter()
            .all(|f| f.disposition == Disposition::Inventory
                && f.severity == "LOW"
                && f.profile_severity == "MEDIUM"
                && f.triage_reason.contains("NT 6.1"))
    );
    for rows in [
        load("7601", 2, Some(vec![1, 2]), false),
        load("7601", 2, Some(Vec::new()), false),
        load("7601", 1, None, false),
        load("7601", 2, None, true),
        load("19045", 2, None, false),
        load("", 2, None, false),
    ] {
        assert!(!rows.is_empty());
        assert!(
            rows.iter()
                .all(|f| f.disposition == Disposition::Alert && f.severity == "MEDIUM")
        );
    }
}
