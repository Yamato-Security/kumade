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

use kumade::{
    catalog::Rules,
    discovery,
    model::*,
    wizard::{self, Choices, Output, Prompt, Sizes},
};
use std::{
    fs,
    io::{Cursor, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
fn rules() -> Rules {
    Rules::load("SchemaVersion: 1\nArtifacts:\n - {Id: windows.prefetch, Name: Prefetch, Category: Core, Patterns: ['Windows/Prefetch/*']}\n - {Id: windows.paging, Name: Paging, Category: Memory, Patterns: ['swapfile.sys']}\n").unwrap()
}
fn fixture() -> (tempfile::TempDir, Plan, Rules) {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("source");
    fs::create_dir_all(root.join("Windows/Prefetch")).unwrap();
    fs::write(root.join("Windows/Prefetch/ONE.pf"), b"evidence").unwrap();
    fs::write(root.join("swapfile.sys"), b"paging").unwrap();
    let source = discovery::directory_source(&root, "C", "HOST").unwrap();
    let r = rules();
    let p = discovery::build_plan(vec![source], &r, &[], false).unwrap();
    (t, p, r)
}
fn choices() -> Choices {
    Choices {
        memory: false,
        memory_bytes: None,
        artifacts: vec!["windows.prefetch".into()],
        restrict_artifacts: false,
        excluded_artifacts: vec![],
        local_yara: false,
        memory_unavailable: None,
        vss_unavailable: None,
        yara_unavailable: None,
        live_info: true,
        vss: false,
        entropy: false,
        yara: false,
        yara_ruleset: kumade::yara_scan::RuleSet::Core,
        output: Output::Directory,
        output_explicit: false,
        threads: 4,
        image_source: None,
        image_hash: false,
    }
}
#[test]
fn yes_no_defaults_reprompt_and_eof_are_safe() {
    let mut p = Prompt::new(Cursor::new(b"maybe\nYES\n\nn\n"), Vec::new());
    assert!(p.yes("one", false).unwrap());
    assert!(p.yes("two", true).unwrap());
    assert!(!p.yes("three", true).unwrap());
    assert!(p.yes("EOF", true).is_err());
    let mut q = Prompt::new(Cursor::new(b"q\n"), Vec::new());
    assert!(q.yes("cancel", true).is_err());
}
#[test]
fn default_selection_excludes_paging_but_honors_explicit_selection() {
    let r = rules();
    assert_eq!(
        wizard::default_artifacts(&r, &[], false),
        vec!["windows.prefetch"]
    );
    assert_eq!(wizard::default_artifacts(&r, &[], true).len(), 2);
    assert_eq!(
        wizard::default_artifacts(&r, &["windows.paging".into()], false),
        vec!["windows.paging"]
    );
}
#[test]
fn estimates_count_shared_files_once_and_keep_unknown_sizes_visible() {
    let (_t, mut p, _r) = fixture();
    p.files[0].artifacts.push("also".into());
    let ids = ["windows.prefetch".into(), "also".into()]
        .into_iter()
        .collect();
    let sizes = Sizes::discover(&p);
    let e = sizes.selected(&p, &ids).unwrap();
    assert_eq!(e.bytes, 8);
    assert_eq!(e.files, 1);
    p.files[0].before = None;
    let e = Sizes::discover(&p).selected(&p, &ids).unwrap();
    assert_eq!(e.unknown, 1);
    assert!(e.label().contains("unknown-size"));
}

#[test]
fn raw_estimate_counts_a_present_empty_file_but_omits_a_confirmed_missing_file() {
    let temp = tempfile::tempdir().unwrap();
    let mut source = discovery::directory_source(temp.path(), "C", "HOST").unwrap();
    source.raw_device =
        Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ntfs-testfs1.img"));
    let rules = Rules::load("SchemaVersion: 1\nArtifacts:\n - {Id: markers, Name: Markers, Category: Test, RawPaths: ['empty-file', 'missing-file']}").unwrap();
    let plan = discovery::build_plan(vec![source], &rules, &[], false).unwrap();
    assert_eq!(plan.files.len(), 2);
    let estimate = Sizes::discover(&plan)
        .selected(&plan, &["markers".to_owned()].into())
        .unwrap();
    assert_eq!(
        estimate,
        wizard::Estimate {
            files: 1,
            bytes: 0,
            unknown: 0
        }
    );
}

#[test]
fn zero_length_file_stays_in_scope_for_metadata_and_named_streams() {
    let (temp, old_plan, rules) = fixture();
    let base = temp.path().join("source/Windows/Prefetch/ONE.pf");
    fs::write(&base, []).unwrap();
    #[cfg(windows)]
    fs::write(
        base.with_file_name("ONE.pf:AnalystNote"),
        b"named stream evidence",
    )
    .unwrap();
    let preflight = discovery::build_plan(old_plan.sources, &rules, &[], false).unwrap();
    let sizes = Sizes::discover(&preflight);
    let mut output = Vec::new();
    let selected = wizard::run(
        &mut Prompt::new(Cursor::new("\n".repeat(20)), &mut output),
        &preflight,
        &rules,
        &sizes,
        choices(),
        false,
        false,
    )
    .unwrap();
    assert!(
        String::from_utf8(output)
            .unwrap()
            .contains("Core (0 B; 1 files/streams)? (Y/n)")
    );
    let plan = wizard::build_plan(preflight.sources, &rules, &selected.artifacts, false).unwrap();
    assert_eq!(plan.files.len(), 1);
    assert_eq!(plan.files[0].before.as_ref().unwrap().size, 0);
    #[cfg(windows)]
    {
        let mut plan = plan;
        kumade::metadata::augment_streams(&mut plan).unwrap();
        assert!(
            plan.files
                .iter()
                .any(|f| f.stream.as_deref() == Some("AnalystNote"))
        );
    }
}

#[cfg(unix)]
#[test]
fn incomplete_discovery_survives_wizard_selection_and_reports_partial() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    let (temp, _, _) = fixture();
    // An unrepresentable filename gives deterministic incomplete discovery even as root.
    let prefetch = temp.path().join("source/Windows/Prefetch");
    fs::rename(
        prefetch.join("ONE.pf"),
        prefetch.join(OsStr::from_bytes(b"\xff.pf")),
    )
    .unwrap();
    let result = cli(
        temp.path(),
        &["--artifact", "windows.prefetch", "--paging"],
        &"\n".repeat(20),
    );
    assert_eq!(
        result.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("[discovery incomplete]? (Y/n)"));
    let run = fs::read_dir(temp.path().join("results"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let plan: Plan =
        serde_json::from_reader(fs::File::open(run.join("Plan.json")).unwrap()).unwrap();
    assert!(plan.issues.iter().any(|i| i.status == "Unsupported"));
    assert!(
        plan.coverage
            .iter()
            .any(|c| c.artifact_id == "windows.prefetch" && c.status == "Unknown")
    );
    assert_eq!(manifest(temp.path()).len(), 1);
}

#[test]
fn final_estimate_includes_selected_live_ram_and_marks_unknown_ram_size() {
    let (_temp, plan, rules) = fixture();
    let sizes = Sizes::discover(&plan);
    for (bytes, expected) in [
        (
            Some(4 << 30),
            "Estimated transfer: 4.0 GiB (disk: 8 B across 1 files/streams, RAM: 4.0 GiB)",
        ),
        (
            None,
            "Estimated transfer: 8 B known + 1 unknown-size item (disk: 8 B across 1 files/streams, RAM: size unknown)",
        ),
    ] {
        let mut c = choices();
        c.memory = true;
        c.memory_bytes = bytes;
        c.output_explicit = true;
        let mut output = Vec::new();
        let selected = wizard::run(
            &mut Prompt::new(Cursor::new("\n".repeat(20)), &mut output),
            &plan,
            &rules,
            &sizes,
            c,
            true,
            true,
        )
        .unwrap();
        assert!(selected.memory);
        assert!(String::from_utf8(output).unwrap().contains(expected));
    }
}
#[test]
fn accepting_defaults_keeps_heavy_work_off() {
    let (_t, p, r) = fixture();
    let sizes = Sizes::discover(&p);
    let mut io = Prompt::new(Cursor::new(b"\n\n\n\n\n"), Vec::new());
    let c = wizard::run(&mut io, &p, &r, &sizes, choices(), false, false).unwrap();
    assert_eq!(c.artifacts, vec!["windows.prefetch"]);
    assert!(!c.vss && !c.entropy && !c.yara && !c.live_info);
    assert_eq!(c.output, Output::Directory);
}
#[test]
fn selecting_nothing_never_means_collect_everything() {
    let (_t, p, r) = fixture();
    let sizes = Sizes::discover(&p);
    let mut io = Prompt::new(Cursor::new(b"n\nn\nn\n\n"), Vec::new());
    assert!(wizard::run(&mut io, &p, &r, &sizes, choices(), false, false).is_err());
    let p = wizard::build_plan(p.sources, &r, &[], false).unwrap();
    assert!(p.files.is_empty());
    assert!(p.coverage.iter().all(|r| r.status == "Excluded"));
}
#[test]
fn explicit_artifact_scope_is_not_expanded_to_other_category_members() {
    let (_t, p, r) = fixture();
    let sizes = Sizes::discover(&p);
    let mut c = choices();
    c.restrict_artifacts = true;
    let mut io = Prompt::new(Cursor::new(b"\n\n\n\n"), Vec::new());
    let c = wizard::run(&mut io, &p, &r, &sizes, c, false, false).unwrap();
    assert_eq!(c.artifacts, vec!["windows.prefetch"]);
}
#[test]
fn image_selection_stays_separate_from_artifact_collection() {
    let (_t, p, r) = fixture();
    let sizes = Sizes::discover(&p);
    let mut c = choices();
    c.artifacts = vec!["windows.prefetch".into()];
    let mut io = Prompt::new(Cursor::new(b"y\n\n\n\n\n"), Vec::new());
    let c = wizard::run(&mut io, &p, &r, &sizes, c, true, true).unwrap();
    assert_eq!(c.image_source, Some(0));
    assert!(!c.image_hash);
    assert!(!c.vss);
}
fn cli(t: &Path, args: &[&str], answers: &str) -> std::process::Output {
    let source = t.join("source");
    let output = t.join("results");
    let catalog = t.join("catalog.yaml");
    fs::write(&catalog,"SchemaVersion: 1\nArtifacts:\n - {Id: windows.prefetch, Name: Prefetch, Category: Core, Patterns: ['Windows/Prefetch/*']}\n - {Id: windows.paging, Name: Paging, Category: Memory, Patterns: ['swapfile.sys']}\n").unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kumade"));
    cmd.arg("collect")
        .arg("-d")
        .arg(source)
        .arg("-o")
        .arg(output)
        .arg("--catalog")
        .arg(catalog)
        .args(["--reserve-mib", "0"])
        .args(args);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(answers.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}
fn manifest(t: &Path) -> Vec<Record> {
    let root = fs::read_dir(t.join("results"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::read_to_string(root.join("Manifest.jsonl"))
        .unwrap()
        .lines()
        .map(|r| serde_json::from_str(r).unwrap())
        .collect()
}
#[test]
fn cli_wizard_defaults_and_transfers_match_actual_manifest() {
    let (t, _p, _r) = fixture();
    let o = cli(t.path(), &[], &"\n".repeat(20));
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(text.contains("Estimated transfer: 8 B"));
    assert!(
        text.replace("\r\n", "\n")
            .contains("Start collection? (Y/n): \n\n")
    );
    assert!(text.contains("Custom paging artifacts (6 B; 1 files/streams)? (y/N)"));
    let rows = manifest(t.path());
    assert_eq!(rows.len(), 1);
    assert!(rows[0].source_path.ends_with("ONE.pf"));
    let root = fs::read_dir(t.path().join("results"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(kumade::verify::verify(&root).unwrap(), (1, true));
}
#[test]
fn cli_wizard_can_include_paging() {
    let (t, _p, _r) = fixture();
    // Windows also asks about VHDX, E01 and ZIP output.
    let answers = format!("\ny\n\n{}2\n\n", if cfg!(windows) { "\n\n\n" } else { "" });
    let o = cli(t.path(), &[], &answers);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(manifest(t.path()).len(), 2);
}
#[test]
fn cli_eof_and_cancellation_create_no_collection() {
    for input in [
        "".to_string(),
        format!("\n\n\n{}\nn\n", if cfg!(windows) { "\n\n\n" } else { "" }),
    ] {
        let (t, _p, _r) = fixture();
        let o = cli(t.path(), &[], &input);
        assert!(!o.status.success());
        assert!(!t.path().join("results").exists());
    }
}
#[test]
fn unattended_mode_uses_safe_defaults_and_can_explicitly_include_paging() {
    for (args, paging) in [
        (&["-w"][..], false),
        (&["--no-wizard"][..], false),
        (&["-w", "--paging"][..], true),
        (&["--yes", "--paging"][..], true),
    ] {
        let (t, _p, _r) = fixture();
        let o = cli(t.path(), args, "");
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        assert!(!String::from_utf8_lossy(&o.stdout).contains("(Y/n):"));
        let rows = manifest(t.path());
        assert_eq!(rows.len(), if paging { 2 } else { 1 });
        assert_eq!(
            rows.iter().any(|r| r.source_path.ends_with("swapfile.sys")),
            paging
        );
    }
}
#[test]
fn failed_embedded_process_scan_remains_sealed_and_partial() {
    let (t, p, _r) = fixture();
    let output = t.path().join("collected");
    let local = t.path().join("bad.yar");
    fs::write(&local, b"invalid YARA source").unwrap();
    let options = kumade::collect::Options {
        remote: None,
        threads: 1,
        reserve_bytes: 0,
        quiet: true,
        verbose: false,
        ntfs_metadata: false,
        host_reserve: None,
        live_info: None,
        early: None,
        entropy: None,
        process_scan: Some(kumade::yara_scan::Options {
            output: PathBuf::new(),
            ruleset: kumade::yara_scan::RuleSet::Core,
            rules_release: "latest".into(),
            rules: Some(local),
            format: kumade::yara_scan::Format::Csv,
            pids: vec![std::process::id()],
            threads: 1,
            timeout: 1,
            chunk_mib: 1,
            quiet: true,
        }),
    };
    let (root, s) = kumade::collect::collect(&p, &output, &options).unwrap();
    assert_eq!(s.process_scan_status.as_deref(), Some("Failed"));
    assert_eq!(s.completeness, "Partial");
    assert_eq!(kumade::verify::verify(&root).unwrap(), (2, false));
    fs::write(root.join("YaraScan/Failure.json"), b"tampered").unwrap();
    assert!(kumade::verify::verify(&root).is_err());
}

#[test]
fn overlong_input_is_rejected_before_collection() {
    let input = "y".repeat(10000);
    let mut p = Prompt::new(Cursor::new(input), Vec::new());
    assert!(p.yes("long", true).is_err());
}
#[cfg(all(windows, not(target_arch = "x86")))]
#[test]
fn successful_embedded_process_scan_is_sealed_and_verified() {
    let (t, p, _r) = fixture();
    let rules = t.path().join("local.yar");
    use std::io::{BufRead, BufReader};
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let marker = format!("KumadeWizardControl_{}", uuid::Uuid::new_v4().simple());
    let mut child = ChildGuard(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "embedded_yara_child", "--nocapture"])
            .env("KUMADE_WIZARD_CONTROL", &marker)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = child.0.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if line.contains("CONTROL_READY") {
                let _ = tx.send(());
                break;
            }
        }
    });
    rx.recv_timeout(std::time::Duration::from_secs(15)).unwrap();
    fs::write(
        &rules,
        format!("rule harmless_control {{ strings: $x=\"{marker}\" condition: $x }}"),
    )
    .unwrap();
    let options = kumade::collect::Options {
        remote: None,
        threads: 1,
        reserve_bytes: 0,
        quiet: true,
        verbose: false,
        ntfs_metadata: false,
        host_reserve: None,
        live_info: None,
        early: None,
        entropy: None,
        process_scan: Some(kumade::yara_scan::Options {
            output: PathBuf::new(),
            ruleset: kumade::yara_scan::RuleSet::Core,
            rules_release: "latest".into(),
            rules: Some(rules),
            format: kumade::yara_scan::Format::Csv,
            pids: vec![child.0.id()],
            threads: 1,
            timeout: 60,
            chunk_mib: 1,
            quiet: true,
        }),
    };
    let (root, s) = kumade::collect::collect(&p, &t.path().join("results"), &options).unwrap();
    assert_eq!(s.process_scan_status.as_deref(), Some("Success"));
    assert_eq!(kumade::verify::verify(&root).unwrap(), (2, true));
    fs::write(root.join("YaraScan/Summary.json"), b"tampered").unwrap();
    assert!(kumade::verify::verify(&root).is_err());
}

#[cfg(all(windows, not(target_arch = "x86")))]
#[test]
fn embedded_yara_child() {
    let Ok(marker) = std::env::var("KUMADE_WIZARD_CONTROL") else {
        return;
    };
    let bytes = marker.into_bytes();
    println!("CONTROL_READY");
    std::io::stdout().flush().unwrap();
    for _ in 0..120 {
        std::hint::black_box(&bytes);
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

#[test]
fn custom_category_cannot_accidentally_enable_paging_by_default() {
    let (_t, mut p, _r) = fixture();
    let r=Rules::load("SchemaVersion: 1\nArtifacts:\n - {Id: windows.prefetch, Name: Prefetch, Category: Memory, Patterns: ['Windows/Prefetch/*']}\n - {Id: windows.paging, Name: Paging, Category: Memory, Patterns: ['swapfile.sys']}\n").unwrap();
    p = discovery::build_plan(p.sources, &r, &[], false).unwrap();
    let sizes = Sizes::discover(&p);
    let mut io = Prompt::new(Cursor::new(b"\n\n\n\n\n"), Vec::new());
    let c = wizard::run(&mut io, &p, &r, &sizes, choices(), false, false).unwrap();
    assert_eq!(c.artifacts, vec!["windows.prefetch"]);
}

#[test]
fn cli_wizard_sizes_the_paging_family_added_to_an_explicit_scope() {
    let (t, _p, _r) = fixture();
    let o = cli(
        t.path(),
        &["--artifact", "windows.prefetch", "--paging"],
        &"\n".repeat(20),
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(
        text.contains("Custom paging artifacts (6 B; 1 files/streams)? (Y/n)"),
        "{text}"
    );
    assert!(
        text.contains("Estimated transfer: 14 B (2 files/streams)"),
        "{text}"
    );
    assert_eq!(manifest(t.path()).len(), 2);
}

#[test]
fn live_wizard_exposes_opt_in_ram_with_physical_size() {
    let (_t, p, r) = fixture();
    let sizes = Sizes::discover(&p);
    let mut c = choices();
    c.output_explicit = true;
    c.memory_bytes = Some(4 * 1024 * 1024 * 1024);
    let mut output = Vec::new();
    let c = wizard::run(
        &mut Prompt::new(Cursor::new("\n".repeat(30)), &mut output),
        &p,
        &r,
        &sizes,
        c,
        true,
        true,
    )
    .unwrap();
    assert!(!c.memory);
    assert!(
        String::from_utf8(output)
            .unwrap()
            .contains("RAM capture (4.0 GiB)? (y/N)")
    );
}

#[test]
fn historical_artifact_sources_are_not_partition_imaging_choices() {
    let (_t, mut p, r) = fixture();
    let mut historical = p.sources[0].clone();
    historical.id = "HISTORICAL-SNAPSHOT".into();
    historical.snapshot = Some(kumade::vss::Snapshot {
        snapshot_id: uuid::Uuid::from_u128(1).to_string(),
        snapshot_set_id: uuid::Uuid::from_u128(2).to_string(),
        provider_id: uuid::Uuid::from_u128(3).to_string(),
        original_volume: "C".into(),
        original_root: historical.root.clone(),
        device_object: historical.root.clone(),
        created_utc: "2026-10-20T09:00:00Z".into(),
        attributes: 0,
        consistency: "UnknownHistorical".into(),
        writers_participated: None,
        owned_by_collector: Some(false),
    });
    p.sources.insert(0, historical);
    let sizes = Sizes::discover(&p);
    let mut io = Prompt::new(Cursor::new(b"y\n\n\ny\n\n"), Vec::new());
    let c = wizard::run(&mut io, &p, &r, &sizes, choices(), true, true).unwrap();
    assert_eq!(c.image_source, Some(1));
    assert!(c.image_hash);
    assert!(p.sources[c.image_source.unwrap()].snapshot.is_none());
}

fn ordered_fixture() -> (tempfile::TempDir, Plan, Rules) {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("source");
    fs::create_dir_all(root.join("Windows/Prefetch")).unwrap();
    fs::create_dir_all(root.join("Windows/System32/winevt/Logs")).unwrap();
    fs::write(root.join("Windows/Prefetch/ONE.pf"), b"evidence").unwrap();
    fs::write(
        root.join("Windows/System32/winevt/Logs/System.evtx"),
        b"events",
    )
    .unwrap();
    fs::write(root.join("$MFT"), b"mft").unwrap();
    fs::write(root.join("swapfile.sys"), b"paging").unwrap();
    let source = discovery::directory_source(&root, "C", "HOST").unwrap();
    // Catalog order deliberately differs from acquisition order.
    let r = Rules::load(
        "SchemaVersion: 1\nArtifacts:\n \
         - {Id: windows.paging, Name: Paging, Category: Memory, Patterns: ['swapfile.sys']}\n \
         - {Id: windows.prefetch, Name: Prefetch, Category: ProcessExecution, Patterns: ['Windows/Prefetch/*']}\n \
         - {Id: windows.accounts, Name: Accounts, Category: Accounts, Patterns: ['Windows/System32/config/SAM']}\n \
         - {Id: windows.eventlogs, Name: Event logs, Category: EventLogs, Patterns: ['Windows/System32/winevt/Logs/*.evtx']}\n \
         - {Id: windows.ntfs.mft, Name: MFT, Category: FileSystem, Patterns: ['$MFT']}\n",
    )
    .unwrap();
    let ids: Vec<String> = r.catalog.artifacts.iter().map(|a| a.id.clone()).collect();
    let p = discovery::build_plan(vec![source], &r, &ids, false).unwrap();
    (t, p, r)
}

fn position(text: &str, needle: &str) -> usize {
    text.find(needle)
        .unwrap_or_else(|| panic!("missing {needle:?} in:\n{text}"))
}

#[test]
fn questions_follow_acquisition_order_and_skip_unavailable_or_empty_items() {
    let (_t, p, r) = ordered_fixture();
    let sizes = Sizes::discover(&p);
    let mut c = choices();
    c.artifacts = r.catalog.artifacts.iter().map(|a| a.id.clone()).collect();
    c.output_explicit = true;
    c.memory = true;
    c.memory_bytes = Some(4 << 30);
    c.memory_unavailable = Some("DumpIt.exe was not found".into());
    let mut output = Vec::new();
    let c = wizard::run(
        &mut Prompt::new(Cursor::new("\n".repeat(30)), &mut output),
        &p,
        &r,
        &sizes,
        c,
        true,
        true,
    )
    .unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(text.starts_with("\nCollection wizard:\n"), "{text}");
    assert!(!text.contains("Sizes are estimated"), "{text}");
    let order = [
        "Error: RAM capture (4.0 GiB) cannot be enabled because DumpIt.exe was not found.",
        "Live system inventory? (Y/n): ",
        "VSS snapshot? (y/N): ",
        "NTFS and file system artifacts (3 B; 1 files/streams)? (Y/n): ",
        "Windows event logs (6 B; 1 files/streams)? (Y/n): ",
        "Process-memory YARA scan? (y/N): ",
        "Process execution artifacts (8 B; 1 files/streams)? (Y/n): ",
        "Accounts (0 B; 0 files/streams) skipped",
        "Custom paging artifacts (6 B; 1 files/streams)? (Y/n): ",
        "High-entropy PE scan? (y/N): ",
        "Acquisition workers [4]: ",
        "Estimated transfer: 23 B (4 files/streams)",
        "Start collection? (Y/n): ",
    ];
    let positions: Vec<usize> = order.iter().map(|line| position(&text, line)).collect();
    assert!(positions.windows(2).all(|w| w[0] < w[1]), "{text}");
    assert!(!c.memory, "an unavailable feature must not stay enabled");
    assert!(!c.artifacts.contains(&"windows.accounts".to_string()));
    assert_eq!(c.artifacts.len(), 4);
}

#[test]
fn unavailable_vss_and_yara_are_reported_without_consuming_answers() {
    let (_t, p, r) = fixture();
    let sizes = Sizes::discover(&p);
    let mut c = choices();
    c.output_explicit = true;
    c.vss_unavailable = Some("Kumade is not running as Administrator".into());
    c.yara_unavailable = Some("this Kumade build does not match the Windows architecture".into());
    let mut output = Vec::new();
    // RAM, inventory, Core, paging, entropy, workers, start.
    let c = wizard::run(
        &mut Prompt::new(Cursor::new("n\nn\n\n\n\n\n\n"), &mut output),
        &p,
        &r,
        &sizes,
        c,
        true,
        true,
    )
    .unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains(
        "Error: VSS snapshot cannot be enabled because Kumade is not running as Administrator."
    ));
    assert!(text.contains("Error: Process-memory YARA scan cannot be enabled because this Kumade build does not match the Windows architecture."));
    assert!(!c.vss && !c.yara && !c.memory && !c.live_info);
    assert_eq!(c.artifacts, vec!["windows.prefetch"]);
}

#[test]
fn colored_prompts_use_kumade_colors() {
    let (_t, p, r) = fixture();
    let sizes = Sizes::discover(&p);
    let mut c = choices();
    c.output_explicit = true;
    c.memory_unavailable = Some("DumpIt.exe was not found".into());
    let mut output = Vec::new();
    wizard::run(
        &mut Prompt::new(Cursor::new("\n".repeat(30)), &mut output).colored(true),
        &p,
        &r,
        &sizes,
        c,
        true,
        true,
    )
    .unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(
        text.contains("\x1b[38;2;0;255;0m\nCollection wizard:\x1b[0m"),
        "{text:?}"
    );
    assert!(
        text.contains("\x1b[38;2;255;0;0mError: RAM capture cannot be enabled"),
        "{text:?}"
    );
    for label in [
        "Live system inventory? (Y/n): ",
        "Acquisition workers [4]: ",
        "Start collection? (Y/n): ",
    ] {
        assert!(
            text.contains(&format!("\x1b[38;2;0;255;0m{label}\x1b[0m")),
            "{text:?}"
        );
    }
    assert!(
        text.contains("\x1b[38;2;255;255;255mEstimated transfer:"),
        "{text:?}"
    );
}

#[test]
fn host_check_errors_become_short_reasons() {
    let reason = |e: anyhow::Error| wizard::unavailable_reason(&e);
    assert_eq!(
        reason(anyhow::anyhow!(
            "VSS acquisition requires a native-architecture build running without WOW64 or emulation; use Kumade's win-aarch64 build on this Windows"
        )),
        "this Kumade build does not match the Windows architecture; use the win-aarch64 build"
    );
    assert_eq!(
        reason(
            anyhow::anyhow!("os error")
                .context("VSS acquisition requires an elevated Administrator session")
        ),
        "Kumade is not running as Administrator"
    );
    assert_eq!(
        reason(
            anyhow::anyhow!("No such file")
                .context("Cannot find aarch64 DumpIt; use --dumpit <toolkit-directory>")
        ),
        "DumpIt.exe was not found"
    );
    assert_eq!(
        reason(anyhow::anyhow!(
            "Unrecognized DumpIt SHA-256; verify the vendor binary independently before using --dumpit-sha256"
        )),
        "DumpIt.exe is not a recognized DumpIt release"
    );
    assert_eq!(
        reason(anyhow::anyhow!("Something Else failed.")),
        "something Else failed"
    );
}
