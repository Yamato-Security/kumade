// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//! End-to-end tests with inert files, local rules and no network access.
use kumade::{model, verify};
use serde_json::Value;
use std::{
    collections::HashMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};
use tempfile::TempDir;

const MATCH: &[u8] = b"01KumadeMarker";
const RULE: &str = r#"rule Sample : Triage {
    meta: author = "test" score = 71 quality = -3
    strings: $a = "KumadeMarker"
    condition: filesize == 14 and $a at 2
}"#;

fn fixture() -> TempDir {
    let t = TempDir::new().unwrap();
    let root = t.path().join("C");
    for dir in ["Windows/Prefetch", "Samples", "Rules/subdir"] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    fs::write(root.join("Windows/Prefetch/SAMPLE.pf"), MATCH).unwrap();
    fs::write(root.join("Samples/first,二.bin"), MATCH).unwrap();
    fs::write(root.join("Samples/other.txt"), b"01Other").unwrap();
    fs::write(root.join("Rules/first.yar"), RULE).unwrap();
    fs::write(
        root.join("Rules/subdir/second.YARA"),
        "\u{feff}rule Other {condition: Sample}",
    )
    .unwrap();
    t
}

fn run(t: &TempDir, args: &[&str], code: i32) {
    let output = Command::new(env!("CARGO_BIN_EXE_kumade"))
        .current_dir(t.path())
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(code),
        "{args:?}\n{}\n{}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    if args.contains(&"-b") {
        assert!(output.stdout.is_empty());
    }
}

fn collect(t: &TempDir, command: &str, args: &[&str], code: i32) {
    let mut base = vec![
        command,
        "-b",
        "-d",
        "C",
        "--artifact",
        "windows.prefetch",
        "--allow-same-volume-output",
        "--scan-files",
        "--yara-rules",
        "C/Rules",
    ];
    base.extend(args);
    run(t, &base, code);
}

fn json(path: impl AsRef<Path>) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn rows(path: impl AsRef<Path>) -> Vec<HashMap<String, String>> {
    csv::Reader::from_path(path)
        .unwrap()
        .deserialize()
        .map(Result::unwrap)
        .collect()
}

fn case(t: &TempDir, dir: &str) -> PathBuf {
    fs::read_dir(t.path().join(dir))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
}

#[test]
fn recursive_csv_reports_whole_file_matches_and_excludes_the_rule_inputs() {
    let t = fixture();
    fs::write(t.path().join("C/Large"), vec![0; 1024 * 1024 + 1]).unwrap();
    fs::write(t.path().join("C/limit"), vec![0; 1024 * 1024]).unwrap();
    fs::write(t.path().join("C/empty"), b"").unwrap();
    run(
        &t,
        &[
            "scan-files",
            "-d",
            "C",
            "--computer",
            "HOST",
            "-r",
            "C/Rules",
            "--max-file-mib",
            "1",
            "--exclude",
            "**/OTHER.txt",
            "-T",
            "4",
            "-o",
            "reports",
            "-b",
        ],
        0,
    );
    let output = t.path().join("reports");
    let s = json(output.join("Summary.json"));
    assert_eq!(s["Scanned"], 4);
    assert_eq!(s["SizeLimited"], 1);
    assert_eq!(s["Excluded"], 3);
    assert_eq!(s["RuleSource"]["Kind"], "LocalDirectory");
    assert_eq!(s["MatchedFiles"], 2);
    assert_eq!(s["Detections"], 4);
    let files = rows(output.join("YaraFiles.csv"));
    assert_eq!(files.len(), 8);
    assert!(
        files
            .iter()
            .any(|row| row["FilePath"] == "Large" && row["Status"] == "SizeLimit")
    );
    assert!(
        files
            .iter()
            .any(|row| row["Size"] == "0" && row["SHA256"] == model::sha256(b""))
    );
    let hits = rows(output.join("YaraDetections.csv"));
    assert_eq!(hits.len(), 4);
    let sample = hits
        .iter()
        .find(|h| h["Rule"] == "Sample" && h["FilePath"] == "Samples/first,二.bin")
        .unwrap();
    assert_eq!(sample["Computer"], "HOST");
    assert_eq!(sample["Tags"], "Triage");
    assert_eq!(sample["SHA256"], model::sha256(MATCH));
    let metadata: Value = serde_json::from_str(&sample["Metadata"]).unwrap();
    assert_eq!(metadata["score"], 71);
    assert_eq!(sample["Level"], "Medium");
    assert_eq!(sample["Quality"], "-3");
    assert_eq!(sample["Score"], "71");
    assert_eq!(sample["Signed"], "N/A");
    for column in ["OriginalFileName", "Publisher", "ImpHash"] {
        assert!(sample[column].is_empty());
    }
    let other = hits.iter().find(|r| r["Rule"] == "Other").unwrap();
    assert_eq!(other["Level"], "Unrated");
    assert!(other["Score"].is_empty() && other["Quality"].is_empty());
    let locations: Value = serde_json::from_str(&sample["MatchLocations"]).unwrap();
    assert_eq!(locations[0]["Offset"], 2);
    assert_eq!(locations[0]["Length"], 12);
    assert!(
        !fs::read_to_string(output.join("YaraDetections.csv"))
            .unwrap()
            .contains("KumadeMarker")
    );
}

#[test]
fn single_file_and_forge_zip_work_offline_without_extracting_rules_or_samples() {
    let t = fixture();
    let archive = t.path().join("forge.zip");
    let mut zip = zip::ZipWriter::new(fs::File::create(&archive).unwrap());
    zip.start_file(
        "packages/core/yara-rules-core.yar",
        zip::write::SimpleFileOptions::default(),
    )
    .unwrap();
    zip.write_all(RULE.as_bytes()).unwrap();
    zip.finish().unwrap();
    let args = [
        "scan-files",
        "-f",
        "C/Samples/first,二.bin",
        "-r",
        "forge.zip",
        "-t",
        "jsonl",
        "-o",
        "reports",
        "-b",
    ];
    run(&t, &args, 0);
    let output = t.path().join("reports");
    assert_eq!(
        json(output.join("Summary.json"))["RuleSource"]["Kind"],
        "LocalZip"
    );
    assert_eq!(json(output.join("YaraFiles.jsonl"))["Matches"], 1);
    let hit = json(output.join("YaraDetections.jsonl"));
    assert_eq!(hit["Rule"], "Sample");
    assert_eq!(hit["Level"], "Medium");
    assert_eq!(hit["Quality"], -3);
    assert_eq!(hit["Score"], 71);
    assert_eq!(hit["Signed"], "N/A");
    for column in ["OriginalFileName", "Publisher", "ImpHash"] {
        assert_eq!(hit[column], "");
    }
    assert_eq!(fs::read_dir(output).unwrap().count(), 4);
    assert!(!t.path().join("packages").exists());
    run(&t, &args, 2);
    run(
        &t,
        &[
            "scan-files",
            "-f",
            "C/Samples/other.txt",
            "-r",
            "forge.zip",
            "-o",
            "clean",
        ],
        0,
    );
    assert!(rows(t.path().join("clean/YaraDetections.csv")).is_empty());
    assert!(
        fs::read_to_string(t.path().join("clean/YaraDetections.csv"))
            .unwrap()
            .starts_with("Computer,SourceId,")
    );
}

#[test]
fn collections_seal_the_reports_and_acquire_each_matching_path_only_once() {
    let t = fixture();
    collect(&t, "collect", &["-o", "output", "--reserve-mib", "1"], 0);
    let root = case(&t, "output");
    let s = json(root.join(kumade::paths::scan_result("YaraFileSummary.json")));
    assert_eq!(s["MatchedFiles"], 2);
    assert_eq!(s["SelectedNew"], 1);
    assert_eq!(s["SelectedBytes"], MATCH.len());
    assert_eq!(
        json(root.join(kumade::paths::record("InitialPlan.json")))["Files"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let plan = json(root.join(kumade::paths::record("Plan.json")));
    assert_eq!(plan["Files"].as_array().unwrap().len(), 2);
    assert_eq!(plan["KnownBytes"], MATCH.len() * 2);
    assert!(plan["Files"].as_array().unwrap().iter().all(|f| {
        f["ExpectedSHA256"] == model::sha256(MATCH)
            && f["Artifacts"]
                .as_array()
                .unwrap()
                .contains(&Value::from("windows.files.yara"))
    }));
    assert_eq!(
        fs::read(root.join("C/Samples/first,二.bin")).unwrap(),
        MATCH
    );
    assert!(!root.join("C/Samples/other.txt").exists());
    let hits = rows(root.join(kumade::paths::scan_result("YaraFileDetections.csv")));
    assert_eq!(hits.len(), 4);
    for h in &hits {
        assert_eq!(h["CollectionStatus"], "Acquired");
        assert_eq!(
            h["Level"],
            if h["Rule"] == "Sample" {
                "Medium"
            } else {
                "Unrated"
            }
        );
        assert_eq!(h["HashMatchesAnalysis"], "true");
        assert_eq!(h["AcquiredSHA256"], model::sha256(MATCH));
        assert_eq!(h["RelativeOutputPath"], format!("C/{}", h["FilePath"]));
        assert_eq!(
            h["Method"] == "CollectedCopy",
            h["FilePath"].ends_with(".pf")
        );
    }
    assert_eq!(verify::verify(&root).unwrap(), (2, true));
    fs::write(
        root.join(kumade::paths::scan_result("YaraFileDetections.csv")),
        "changed",
    )
    .unwrap();
    assert!(verify::verify(&root).is_err());
}

#[test]
fn plans_do_not_copy_hits_and_respect_file_scope() {
    let t = fixture();
    for format in ["csv", "json"] {
        collect(
            &t,
            "collect-test",
            &[
                "-o",
                format,
                "--plan-format",
                format,
                "--yara-exclude",
                "Windows/Prefetch/**",
            ],
            0,
        );
        let output = t.path().join(format);
        assert_eq!(json(output.join("YaraFileSummary.json"))["SelectedNew"], 1);
        let hits = rows(output.join("YaraFileDetections.csv"));
        assert_eq!(hits.len(), 2);
        assert!(
            hits.iter()
                .all(|h| !h["ObservationId"].is_empty() && h["AcquiredSHA256"].is_empty())
        );
        assert!(!output.join("C").exists());
    }
}

#[test]
fn live_output_siblings_stay_visible_in_both_preview_and_collection() {
    use kumade::{catalog, collect, discovery, yara_scan::files};

    // Simulate a live volume without touching a real Windows drive.
    let t = fixture();
    let source = discovery::directory_source(&t.path().join("C"), "C", "TEST").unwrap();
    let desktop = source.root.join("Desktop");
    let prior = desktop.join("Earlier");
    fs::create_dir_all(&prior).unwrap();
    fs::write(desktop.join("document.txt"), MATCH).unwrap();
    fs::write(prior.join("hit.bin"), MATCH).unwrap();
    let catalog = catalog::Rules::load(catalog::DEFAULT_CATALOG).unwrap();
    let mut plan =
        discovery::build_plan(vec![source], &catalog, &["windows.prefetch".into()], false).unwrap();
    plan.sources[0].live = true;
    let none = files::exclusion_set(&[]).unwrap();
    assert!(files::previous_collection(&plan.sources, &desktop, &none).is_none());
    // Even deliberately forged metadata must never suppress matches.
    fs::create_dir(prior.join("Kumade")).unwrap();
    for name in ["client_info.json", "Kumade/Run.json"] {
        fs::write(prior.join(name), "{}").unwrap();
    }
    assert!(files::previous_collection(&plan.sources, &desktop, &none).is_none());
    fs::write(prior.join("Kumade/Seal.json"), "{}").unwrap();
    assert!(files::previous_collection(&plan.sources, &desktop, &none).is_some());
    // Kumade 1.1 and earlier kept these records at the collection root.
    fs::remove_dir_all(prior.join("Kumade")).unwrap();
    for name in ["Run.json", "Seal.json"] {
        fs::write(prior.join(name), "{}").unwrap();
    }
    assert!(files::previous_collection(&plan.sources, &desktop, &none).is_some());
    assert!(files::previous_collection(&plan.sources, t.path(), &none).is_none());
    let ignored = files::exclusion_set(&["Desktop/Earlier/**".into()]).unwrap();
    assert!(files::previous_collection(&plan.sources, &desktop, &ignored).is_none());

    let mut settings = files::Settings {
        rules: Some(t.path().join("C/Rules")),
        ruleset: Default::default(),
        release: "latest".into(),
        timeout: 5,
        max_file_mib: 1,
        excludes: vec![],
        outputs: vec![],
    };
    let mut preview = plan.clone();
    files::augment_plan(&mut preview, &settings, 2, true).unwrap();
    assert_eq!(preview.file_scan.unwrap().matched_files, 4);
    let opts = collect::Options {
        remote: None,
        threads: 2,
        reserve_bytes: 0,
        quiet: true,
        verbose: false,
        ntfs_metadata: false,
        host_reserve: None,
        case: Default::default(),
        priority: None,
        live_info: None,
        html_summary: None,
        process_scan: None,
        persistence: None,
        file_scan: Some(settings.clone()),
        early: None,
        entropy: None,
        unsigned_pe: None,
    };
    let (root, _) = collect::collect(&plan, &desktop, &opts).unwrap();
    assert_eq!(verify::verify(&root).unwrap(), (4, true));
    assert_eq!(
        fs::read(root.join("C/Desktop/document.txt")).unwrap(),
        MATCH
    );
    assert_eq!(
        fs::read(root.join("C/Desktop/Earlier/hit.bin")).unwrap(),
        MATCH
    );
    // The new run has a copy of the Prefetch marker. It must not add a fifth hit.
    assert_eq!(
        json(root.join(kumade::paths::scan_result("YaraFileSummary.json")))["MatchedFiles"],
        4
    );

    settings.excludes = vec![
        "Desktop/Earlier/**".into(),
        format!("Desktop/{}/**", root.file_name().unwrap().to_string_lossy()),
    ];
    files::augment_plan(&mut plan, &settings, 2, true).unwrap();
    assert_eq!(plan.file_scan.unwrap().matched_files, 3);
}

#[test]
fn collection_rejects_bad_scan_inputs_before_planning_or_creating_output() {
    let t = fixture();
    fs::create_dir(t.path().join("empty")).unwrap();
    fs::write(t.path().join("empty/readme.txt"), RULE).unwrap();
    for command in ["collect", "collect-test"] {
        for (flag, value, explanation) in [
            ("--yara-rules", "missing.yar", "missing.yar"),
            ("--yara-rules", "empty", "No .yar or .yara files"),
            ("--yara-release", "v20261115", "YYYYMMDD"),
            ("--yara-release", "20260229", "YYYYMMDD"),
            ("--yara-exclude", "[", "glob"),
        ] {
            let output = Command::new(env!("CARGO_BIN_EXE_kumade"))
                .current_dir(t.path())
                .args([
                    command,
                    "-d",
                    "C",
                    "--allow-same-volume-output",
                    "--artifact",
                    "windows.prefetch",
                    "--scan-files",
                    flag,
                    value,
                    "-o",
                    "results",
                ])
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(2), "{command} {flag}: {err}");
            assert!(err.contains(flag) && err.contains(explanation), "{err}");
            assert!(!err.contains("--rules-release"), "{err}");
            assert!(!String::from_utf8_lossy(&output.stdout).contains("Discovering artifacts"));
            assert!(!t.path().join("results").exists());
        }
    }
}

#[test]
fn standalone_release_diagnostics_use_the_standalone_flag() {
    let t = fixture();
    for command in ["scan-files", "update-rules"] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kumade"));
        cmd.current_dir(t.path()).arg(command);
        if command == "scan-files" {
            cmd.args(["-d", "C"]);
        }
        let output = cmd
            .args(["--rules-release", "bad", "-o", "reports"])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2));
        assert!(
            err.contains("--rules-release") && err.contains("YYYYMMDD"),
            "{err}"
        );
        assert!(!t.path().join("reports").exists());
    }
}

#[test]
fn invalid_rules_fail_standalone_and_preserve_prior_evidence_with_partial_status() {
    let t = fixture();
    fs::write(t.path().join("C/Rules/bad.yar"), "invalid yara").unwrap();
    run(
        &t,
        &["scan-files", "-d", "C", "-r", "C/Rules", "-o", "reports"],
        2,
    );
    assert!(!t.path().join("reports/Summary.json").exists());
    collect(&t, "collect", &["-o", "output", "--reserve-mib", "1"], 3);
    let root = case(&t, "output");
    assert_eq!(
        json(root.join(kumade::paths::scan_result("YaraFileSummary.json")))["Status"],
        "Failed"
    );
    assert_eq!(verify::verify(&root).unwrap(), (1, false));
}

#[test]
fn rejects_incompatible_inputs_limits_and_unrequested_rule_options() {
    let t = fixture();
    for args in [
        vec!["scan-files", "-d", "C", "-f", "C/Samples/other.txt"],
        vec![
            "scan-files",
            "-d",
            "C",
            "-r",
            "C/Rules",
            "--ruleset",
            "full",
        ],
        vec!["scan-files", "-d", "C", "--max-file-mib", "0"],
        vec!["collect", "--yara-rules", "C/Rules", "-d", "C"],
        vec!["collect", "--yara-max-file-mib", "10", "-d", "C"],
        vec!["collect", "--scan-files", "--image", "input.dd"],
    ] {
        let mut command = args;
        command.extend(["-o", "out"]);
        run(&t, &command, 2);
    }
    run(
        &t,
        &["scan-files", "-d", "C", "-o", "C/out", "-r", "C/Rules"],
        2,
    );
    assert!(!t.path().join("C/out").exists());
}

#[test]
fn zip_includes_matching_payloads_once_and_reports_the_stored_hash() {
    let t = fixture();
    collect(
        &t,
        "collect",
        &["--zip", "triage.zip", "--reserve-mib", "1"],
        0,
    );
    let mut zip =
        zip::ZipArchive::new(fs::File::open(t.path().join("triage.zip")).unwrap()).unwrap();
    let mut payloads = 0;
    let mut detections = 0;
    for i in 0..zip.len() {
        let mut file = zip.by_index(i).unwrap();
        let path = file.name().unwrap().into_owned();
        if path.ends_with("/YaraFileDetections.csv") {
            for row in csv::Reader::from_reader(file).deserialize::<HashMap<String, String>>() {
                assert_eq!(row.unwrap()["HashMatchesAnalysis"], "true");
                detections += 1;
            }
        } else if path.contains("/C/") && !path.contains("/Streams/") {
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut file, &mut bytes).unwrap();
            assert_eq!(bytes, MATCH);
            payloads += 1;
        }
    }
    assert_eq!((payloads, detections), (2, 4));
}

#[test]
fn exceeding_limit_is_documented_and_an_empty_scan_is_not_a_clean_result() {
    let t = fixture();
    fs::write(t.path().join("C/Large.bin"), vec![0; 1024 * 1024 + 1]).unwrap();
    run(
        &t,
        &[
            "scan-files",
            "-f",
            "C/Large.bin",
            "--max-file-mib",
            "1",
            "-r",
            "C/Rules",
            "-o",
            "reports",
        ],
        3,
    );
    assert_eq!(
        json(t.path().join("reports/Summary.json"))["Status"],
        "Partial"
    );
    collect(
        &t,
        "collect-test",
        &["--yara-max-file-mib", "1", "-o", "plan"],
        0,
    );
    let plan = json(t.path().join("plan/Plan.json"));
    assert_eq!(plan["FileScan"]["SizeLimited"], 1);
    assert!(
        plan["Issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["Status"] == "Excluded" && x["Path"] == "Large.bin")
    );
}

#[cfg(unix)]
#[test]
fn symlinks_are_neither_followed_nor_collected() {
    let t = fixture();
    let root = t.path().join("C");
    fs::write(t.path().join("outside"), MATCH).unwrap();
    std::os::unix::fs::symlink(t.path().join("outside"), root.join("alias")).unwrap();
    std::os::unix::fs::symlink(t.path(), root.join("cycle")).unwrap();
    run(
        &t,
        &["scan-files", "-d", "C", "-r", "C/Rules", "-o", "reports"],
        0,
    );
    let summary = json(t.path().join("reports/Summary.json"));
    assert_eq!(summary["Excluded"], 4);
    assert_eq!(summary["Scanned"], 3);
    collect(&t, "collect", &["-o", "out", "--reserve-mib", "1"], 0);
    assert_eq!(verify::verify(&case(&t, "out")).unwrap(), (2, true));
}

#[cfg(target_os = "linux")]
#[test]
fn non_utf8_names_are_distinguishable_in_the_error_report() {
    use std::os::unix::ffi::OsStrExt;
    let t = fixture();
    for bytes in [b"bad-\xff", b"bad-\xfe"] {
        fs::write(
            t.path().join("C").join(std::ffi::OsStr::from_bytes(bytes)),
            MATCH,
        )
        .unwrap();
    }
    run(
        &t,
        &["scan-files", "-d", "C", "-r", "C/Rules", "-o", "reports"],
        3,
    );
    let errors = rows(t.path().join("reports/YaraFiles.csv"))
        .into_iter()
        .filter(|r| r["Status"] == "ReadError")
        .map(|r| r["FilePath"].clone())
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(errors.len(), 2);
    assert!(errors.iter().all(|p| p.starts_with("escaped:")));
}

#[test]
fn policy_omits_extra_payloads_without_losing_hits_or_the_primary_copy() {
    for (option, value) in [
        ("--exclude-sensitivity", "PotentiallyMalicious"),
        ("--exclude-category", "SuspiciousFiles.YARA"),
        ("--max-size", "SuspiciousFiles=13"),
        ("--max-size", "SuspiciousFiles.YARA=12"),
    ] {
        let t = fixture();
        collect(
            &t,
            "collect",
            &["-P", "-o", "policy", "--reserve-mib", "1", option, value],
            0,
        );
        let root = case(&t, "policy");
        let hits = rows(root.join(kumade::paths::scan_result("YaraFileDetections.csv")));
        assert_eq!(hits.len(), 4);
        assert_eq!(
            hits.iter()
                .filter(|h| h["CollectionStatus"] == "Excluded" && h["ObservationId"].is_empty())
                .count(),
            2
        );
        let plan = json(root.join(kumade::paths::record("Plan.json")));
        assert_eq!(plan["Files"].as_array().unwrap().len(), 1);
        assert_eq!(plan["Policy"]["Omitted"], 1);
        assert_eq!(plan["FileScan"]["SelectedNew"], 0);
        assert!(root.join("C/Windows/Prefetch/SAMPLE.pf").exists());
        assert!(!root.join("C/Samples/first,二.bin").exists());
        assert!(verify::verify(&root).unwrap().1);
    }
}

#[test]
fn matching_excluded_category_cannot_reappear_via_late_yara() {
    let t = fixture();
    collect(
        &t,
        "collect-test",
        &["--exclude-category", "Execution.Prefetch", "-o", "planned"],
        0,
    );
    let plan = json(t.path().join("planned/Plan.json"));
    assert_eq!(plan["Files"].as_array().unwrap().len(), 1);
    assert!(
        plan["Files"][0]["RelativePath"]
            .as_str()
            .unwrap()
            .ends_with("first,二.bin")
    );
    assert_eq!(plan["FileScan"]["MatchedFiles"], 2);
    assert_eq!(plan["FileScan"]["SelectedNew"], 1);
}
