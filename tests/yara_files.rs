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
    meta: author = "test" score = 71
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
    assert_eq!(json(output.join("YaraDetections.jsonl"))["Rule"], "Sample");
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
    let s = json(root.join("YaraFileSummary.json"));
    assert_eq!(s["MatchedFiles"], 2);
    assert_eq!(s["SelectedNew"], 1);
    assert_eq!(s["SelectedBytes"], MATCH.len());
    assert_eq!(
        json(root.join("InitialPlan.json"))["Files"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let plan = json(root.join("Plan.json"));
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
    let hits = rows(root.join("YaraFileDetections.csv"));
    assert_eq!(hits.len(), 4);
    for h in &hits {
        assert_eq!(h["CollectionStatus"], "Acquired");
        assert_eq!(h["HashMatchesAnalysis"], "true");
        assert_eq!(h["AcquiredSHA256"], model::sha256(MATCH));
        assert_eq!(h["RelativeOutputPath"], format!("C/{}", h["FilePath"]));
        assert_eq!(
            h["Method"] == "CollectedCopy",
            h["FilePath"].ends_with(".pf")
        );
    }
    assert_eq!(verify::verify(&root).unwrap(), (2, true));
    fs::write(root.join("YaraFileDetections.csv"), "changed").unwrap();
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
    assert_eq!(json(root.join("YaraFileSummary.json"))["Status"], "Failed");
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
