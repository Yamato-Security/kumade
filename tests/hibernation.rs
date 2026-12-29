// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//! Hibernation acquisition and selection regressions; payloads are synthetic bytes.
use kumade::{
    catalog::{DEFAULT_CATALOG, Rules},
    discovery,
    model::{Plan, Record},
    ordering,
    wizard::{self, Choices, Output, Prompt, Sizes},
};
use std::{
    fs,
    io::{Cursor, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

fn fixture() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    fs::create_dir_all(source.join("Windows/Prefetch")).unwrap();
    fs::write(source.join("Windows/Prefetch/ONE.pf"), b"prefetch").unwrap();
    fs::write(source.join("hiberfil.sys"), b"saved hibernation bytes").unwrap();
    fs::write(source.join("pagefile.sys"), b"pagefile").unwrap();
    fs::write(source.join("swapfile.sys"), b"swapfile").unwrap();
    fs::write(source.join("Windows/MEMORY.DMP"), b"existing crash dump").unwrap();
    fs::create_dir_all(source.join("Windows/Minidump")).unwrap();
    fs::write(source.join("Windows/Minidump/001.dmp"), b"minidump").unwrap();
    (temp, source)
}

fn invoke(
    temp: &Path,
    source: &Path,
    action: &str,
    args: &[&str],
    answers: Option<&str>,
) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kumade"));
    command
        .current_dir(temp)
        .arg(action)
        .arg("--allow-same-volume-output")
        .arg("-d")
        .arg(source)
        .arg("-o")
        .arg(temp.join("results"))
        .args(["--reserve-mib", "0", "--computer", "HIBERNATION-TEST"])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.stdin(if answers.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let mut child = command.spawn().unwrap();
    if let Some(answers) = answers {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(answers.as_bytes())
            .unwrap();
    }
    child.wait_with_output().unwrap()
}

fn read_plan(temp: &Path) -> Plan {
    serde_json::from_slice(&fs::read(temp.join("results/Plan.json")).unwrap()).unwrap()
}

fn records(temp: &Path) -> (PathBuf, Vec<Record>) {
    let root = fs::read_dir(temp.join("results"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let rows = fs::read_to_string(root.join(kumade::paths::record("Manifest.jsonl")))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (root, rows)
}

#[test]
fn paging_bundle_selects_disk_artifacts_and_leaves_pagefiles_to_live_ram() {
    let rules = Rules::load(DEFAULT_CATALOG).unwrap();
    let defaults = wizard::default_artifacts(&rules, &[]);
    assert!(defaults.iter().any(|id| id == "windows.hibernation"));
    assert!(defaults.iter().any(|id| id == "windows.crashdump"));
    assert!(!defaults.iter().any(|id| id == "windows.pagefile"));
    let paging = wizard::default_artifacts(&rules, &["windows.paging".into()]);
    assert!(!paging.iter().any(|id| id == "windows.pagefile"));
    assert!(defaults.iter().any(|id| id == "windows.swapfile"));
    assert!(defaults.iter().any(|id| id == "windows.minidumps"));
    let (temp, source) = fixture();
    let out = invoke(temp.path(), &source, "collect-test", &[], None);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan = read_plan(temp.path());
    assert!(
        !plan
            .files
            .iter()
            .any(|f| f.relative_path == Path::new("pagefile.sys"))
    );
    for path in ["hiberfil.sys", "swapfile.sys"] {
        assert_eq!(
            plan.files
                .iter()
                .filter(|f| f.relative_path == Path::new(path))
                .count(),
            1,
            "{path}"
        );
    }
}

#[test]
fn hibernation_flag_adds_only_hiberfil_to_an_explicit_scope_and_sizes_it() {
    let (temp, source) = fixture();
    let out = invoke(
        temp.path(),
        &source,
        "collect-test",
        &["--artifact", "windows.prefetch", "--hibernation"],
        None,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan = read_plan(temp.path());
    assert_eq!(plan.files.len(), 2);
    let hiber = plan
        .files
        .iter()
        .find(|f| f.relative_path == Path::new("hiberfil.sys"))
        .unwrap();
    assert_eq!(hiber.artifacts, ["windows.hibernation"]);
    assert_eq!(ordering::disk_priority(hiber), 9);
    let ids = ["windows.hibernation".to_owned()].into_iter().collect();
    let size = Sizes::discover(&plan).selected(&plan, &ids).unwrap();
    assert_eq!(size.bytes, b"saved hibernation bytes".len() as u64);
    assert_eq!(size.files, 1);
}

#[test]
fn default_disk_collection_recovers_hibernation_and_crash_dumps_without_ram() {
    let (temp, source) = fixture();
    let out = invoke(temp.path(), &source, "collect", &["-w"], None);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (root, rows) = records(temp.path());
    for path in [
        "hiberfil.sys",
        "Windows/MEMORY.DMP",
        "Windows/Minidump/001.dmp",
        "swapfile.sys",
    ] {
        let row = rows
            .iter()
            .find(|r| Path::new(&r.source_path).ends_with(path))
            .unwrap();
        assert_eq!(row.status, "Acquired");
        assert_ne!(row.source_id, "Memory");
        let payload = root.join(row.relative_output_path.as_ref().unwrap());
        assert_eq!(
            fs::read(payload).unwrap(),
            fs::read(source.join(path)).unwrap()
        );
    }
    assert!(!root.join("Memory").exists());
    assert!(!rows.iter().any(|r| r.source_path.ends_with("pagefile.sys")));
    assert!(kumade::verify::verify(&root).unwrap().1);
}

#[test]
fn broad_paging_and_hibernation_capture_one_verified_copy() {
    let (temp, source) = fixture();
    let bytes: Vec<u8> = (0..131_089).map(|i| (i % 251) as u8).collect();
    fs::write(source.join("hiberfil.sys"), &bytes).unwrap();
    let out = invoke(
        temp.path(),
        &source,
        "collect",
        &[
            "--no-wizard",
            "--artifact",
            "windows.hibernation",
            "--hibernation",
            "--artifact",
            "windows.paging",
        ],
        None,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (root, rows) = records(temp.path());
    let hiber: Vec<_> = rows
        .iter()
        .filter(|r| r.source_path.ends_with("hiberfil.sys"))
        .collect();
    assert_eq!(hiber.len(), 1);
    let record = hiber[0];
    assert_eq!(record.status, "Acquired");
    assert!(record.verified);
    assert_eq!(record.bytes_read, bytes.len() as u64);
    assert_eq!(
        record.sha256.as_deref(),
        Some(kumade::model::sha256(&bytes).as_str())
    );
    assert_eq!(
        fs::read(root.join(record.relative_output_path.as_ref().unwrap())).unwrap(),
        bytes
    );
    assert_eq!(record.artifact_ids, "windows.hibernation");
    assert_eq!(kumade::verify::verify(&root).unwrap(), (4, true));
}

#[test]
fn case_insensitive_hiberfil_name_is_acquired_without_paging_files() {
    let (temp, source) = fixture();
    fs::rename(source.join("hiberfil.sys"), source.join("HIBERFIL.SYS")).unwrap();
    let out = invoke(
        temp.path(),
        &source,
        "collect",
        &["--no-wizard", "--artifact", "windows.hibernation"],
        None,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (root, rows) = records(temp.path());
    assert_eq!(rows.len(), 1);
    assert!(rows[0].source_path.ends_with("HIBERFIL.SYS"));
    assert_eq!(kumade::verify::verify(&root).unwrap(), (1, true));
}

#[test]
fn missing_hiberfil_is_not_fabricated_or_reported_as_acquired() {
    let (temp, source) = fixture();
    fs::remove_file(source.join("hiberfil.sys")).unwrap();
    let out = invoke(
        temp.path(),
        &source,
        "collect",
        &["--no-wizard", "--artifact", "windows.hibernation"],
        None,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (root, rows) = records(temp.path());
    assert!(rows.iter().all(|r| r.status != "Acquired"));
    let mut coverage =
        csv::Reader::from_path(root.join(kumade::paths::record("Coverage.csv"))).unwrap();
    let headers = coverage.headers().unwrap().clone();
    let status = headers.iter().position(|v| v == "Status").unwrap();
    let artifact = headers.iter().position(|v| v == "ArtifactId").unwrap();
    let row = coverage
        .records()
        .map(Result::unwrap)
        .find(|r| &r[artifact] == "windows.hibernation")
        .unwrap();
    assert_eq!(&row[status], "NotPresent");
}

#[test]
fn flag_rejects_a_custom_catalog_that_cannot_supply_the_requested_family() {
    let (temp, source) = fixture();
    fs::write(temp.path().join("custom.yaml"), "SchemaVersion: 1\nArtifacts:\n - {Id: custom.file, Name: Custom, Category: Test, Patterns: ['pagefile.sys']}\n").unwrap();
    let out = invoke(
        temp.path(),
        &source,
        "collect-test",
        &["--hibernation", "--catalog", "custom.yaml"],
        None,
    );
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("--hibernation requires the windows.hibernation family")
    );
    assert!(!temp.path().join("results").exists());
}

#[test]
fn explicit_wizard_scope_has_a_separate_hibernation_prompt_and_accurate_estimate() {
    let (temp, source) = fixture();
    let out = invoke(
        temp.path(),
        &source,
        "collect",
        &["--artifact", "windows.prefetch", "--hibernation"],
        Some(&"\n".repeat(20)),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("Hibernation file only (hiberfil.sys) (23 B; 1 files/streams)? (Y/n/?)"),
        "{text}"
    );
    assert!(
        text.contains("Estimated transfer: 31 B (2 files/streams)"),
        "{text}"
    );
    assert!(!text.contains("Custom paging artifacts ("), "{text}");
    assert_eq!(records(temp.path()).1.len(), 2);
}

#[test]
fn wizard_can_choose_hibernation_without_the_broad_paging_group() {
    let (temp, root) = fixture();
    let rules = Rules::load("SchemaVersion: 1\nArtifacts:\n - {Id: windows.hibernation, Name: Hibernation, Category: Memory, Patterns: ['hiberfil.sys']}\n - {Id: windows.paging, Name: Paging, Category: Memory, Patterns: ['pagefile.sys', 'hiberfil.sys']}\n").unwrap();
    let source = discovery::directory_source(&root, "C", "HIBERNATION-TEST").unwrap();
    let plan = discovery::build_plan(vec![source], &rules, &[], false).unwrap();
    let choices = Choices {
        case: Default::default(),
        memory: false,
        memory_compress: false,
        memory_bytes: None,
        artifacts: vec![],
        restrict_artifacts: false,
        excluded_artifacts: vec![],
        file_yara: false,
        persistence: true,
        local_yara: false,
        memory_unavailable: None,
        vss_unavailable: None,
        yara_unavailable: None,
        live_info: false,
        vss: false,
        vss_snapshots: None,
        entropy: false,
        unsigned_pe: false,
        yara: false,
        no_yara_file_scan: false,
        file_ruleset: Default::default(),
        yara_ruleset: kumade::yara_scan::RuleSet::Core,
        output: Output::Directory,
        zip_image: false,
        zip_recipient: None,
        low_priority: false,
        output_explicit: true,
        threads: 2,
    };
    // Hibernation yes, broad paging no, entropy no, file YARA no, unsigned PE no, persistence no,
    // low priority no, workers default, no case details, start yes.
    let mut io = Prompt::new(Cursor::new(b"y\nn\nn\nn\nn\nn\n\n\n\n\n"), Vec::new());
    let selected =
        wizard::run(&mut io, |_| Ok(plan.clone()), &rules, choices, false, false).unwrap();
    assert_eq!(selected.artifacts, ["windows.hibernation"]);
    drop(temp);
}

#[test]
fn raw_ntfs_hibernation_fallback_preserves_nonresident_bytes_without_native_access() {
    let temp = tempfile::tempdir().unwrap();
    let image = temp.path().join("source.img");
    let compressed = include_bytes!("fixtures/hibernation-ntfs.img.gz");
    let mut decoder = flate2::read::GzDecoder::new(&compressed[..]);
    let mut file = fs::File::create(&image).unwrap();
    std::io::copy(&mut decoder, &mut file).unwrap();
    drop(file);
    let root = temp.path().join("native-view-unavailable");
    fs::create_dir(&root).unwrap();
    let mut source = discovery::directory_source(&root, "C", "HIBERNATION-RAW").unwrap();
    source.raw_device = Some(image);
    let plan = discovery::build_plan(
        vec![source],
        &Rules::load(DEFAULT_CATALOG).unwrap(),
        &["windows.hibernation".into()],
        false,
    )
    .unwrap();
    assert_eq!(plan.files.len(), 1);
    assert!(!root.join("hiberfil.sys").exists());
    let options = kumade::collect::Options {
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
        early: None,
        file_scan: None,
        persistence: None,
        entropy: None,
        unsigned_pe: None,
    };
    let (output, summary) =
        kumade::collect::collect(&plan, &temp.path().join("results"), &options).unwrap();
    assert_eq!(summary.collected, 1);
    assert_eq!(summary.failed, 0);
    assert_eq!(summary.metadata_errors, 0);
    let record: Record = serde_json::from_str(
        fs::read_to_string(output.join(kumade::paths::record("Manifest.jsonl")))
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(record.method, "RawNTFS");
    assert!(record.verified);
    let bytes: Vec<u8> = (0..131_089).map(|i| (i % 251) as u8).collect();
    assert_eq!(
        record.sha256.as_deref(),
        Some(kumade::model::sha256(&bytes).as_str())
    );
    assert_eq!(
        fs::read(output.join(record.relative_output_path.as_ref().unwrap())).unwrap(),
        bytes
    );
    assert_eq!(kumade::verify::verify(&output).unwrap(), (1, true));
}

#[test]
fn disk_switches_select_one_family_and_can_exclude_it_from_the_bundle() {
    let (temp, source) = fixture();
    for (enable, disable, family, path) in [
        (
            "--swapfile",
            "--no-swapfile",
            "windows.swapfile",
            "swapfile.sys",
        ),
        (
            "--hibernation",
            "--no-hibernation",
            "windows.hibernation",
            "hiberfil.sys",
        ),
        (
            "--crash-dump",
            "--no-crash-dump",
            "windows.crashdump",
            "Windows/MEMORY.DMP",
        ),
        (
            "--minidumps",
            "--no-minidumps",
            "windows.minidumps",
            "Windows/Minidump/001.dmp",
        ),
    ] {
        let result = invoke(
            temp.path(),
            &source,
            "collect-test",
            &["--artifact", "windows.prefetch", enable],
            None,
        );
        assert!(
            result.status.success(),
            "{enable}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let plan = read_plan(temp.path());
        assert_eq!(plan.files.len(), 2, "{enable}");
        assert!(
            plan.files
                .iter()
                .any(|f| f.relative_path == Path::new(path) && f.artifacts == [family])
        );
        let result = invoke(
            temp.path(),
            &source,
            "collect-test",
            &["--artifact", "windows.paging", disable],
            None,
        );
        assert!(
            result.status.success(),
            "{disable}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let plan = read_plan(temp.path());
        assert_eq!(plan.files.len(), 3, "{disable}");
        assert!(
            !plan
                .files
                .iter()
                .any(|f| f.relative_path == Path::new(path))
        );
        assert!(
            plan.coverage
                .iter()
                .any(|r| r.artifact_id == family && r.status == "Excluded")
        );
    }
    let result = invoke(
        temp.path(),
        &source,
        "collect-test",
        &["--artifact", "windows.crashdumps"],
        None,
    );
    assert!(result.status.success());
    assert_eq!(read_plan(temp.path()).files.len(), 2);
}

#[test]
fn shortcut_disk_swap_answers_do_not_change_ram_pairing_when_mail_is_toggled() {
    use kumade::shortcut::{Destination, Settings, collect_arguments};
    let rules = Rules::load(DEFAULT_CATALOG).unwrap();
    for (ram, disk_swap) in [(true, false), (true, true), (false, false)] {
        for mail in [true, false] {
            let (temp, source) = fixture();
            let mut prompt = Prompt::new(Cursor::new(b"\n".repeat(80)), Vec::new());
            let mut choices = wizard::shortcut_choices(&mut prompt, &rules).unwrap();
            choices.memory = ram;
            choices.artifacts.retain(|id| {
                (disk_swap || id != "windows.swapfile")
                    && (mail
                        || !rules
                            .catalog
                            .artifacts
                            .iter()
                            .any(|a| a.id == *id && a.category == "Mail"))
            });
            let settings = Settings {
                choices,
                destination: Destination::Zip(None),
                allow_same_volume: false,
                threads: None,
            };
            // Run the generated selection through the real planner, replacing only
            // the collect subcommand and ZIP destination with the offline fixture.
            let args = collect_arguments(&rules, &settings).unwrap();
            assert_eq!(args.first().unwrap(), "collect");
            assert_eq!(args.last().unwrap(), "--zip");
            let flags: Vec<_> = args[1..args.len() - 1].iter().map(String::as_str).collect();
            let result = invoke(temp.path(), &source, "collect-test", &flags, None);
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let plan = read_plan(temp.path());
            let live = plan.live_acquisition.unwrap();
            assert_eq!((live.paired_pagefiles, live.paired_swapfile), (ram, ram));
            assert_eq!(
                plan.files
                    .iter()
                    .any(|file| file.relative_path == Path::new("swapfile.sys")),
                disk_swap
            );
        }
    }
}

#[test]
fn dry_run_records_runtime_choices_separately_from_disk_files() {
    let (temp, source) = fixture();
    for (args, memory, pagefile, swapfile, disk_swap) in [
        (&[][..], false, false, false, true),
        (&["-m"][..], true, true, true, true),
        (&["-m", "--no-memory-swapfile"][..], true, true, false, true),
        (
            &["-m", "--no-swapfile", "--no-pagefile"][..],
            true,
            false,
            false,
            false,
        ),
    ] {
        let result = invoke(temp.path(), &source, "collect-test", args, None);
        assert!(
            result.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let plan = read_plan(temp.path());
        assert_eq!(plan.memory_requested, memory);
        let live = plan.live_acquisition.unwrap();
        assert_eq!(
            (live.paired_pagefiles, live.paired_swapfile),
            (pagefile, swapfile)
        );
        assert!(!live.live_source && !live.live_info && !live.process_yara);
        assert_eq!(
            plan.files
                .iter()
                .any(|f| f.relative_path == Path::new("swapfile.sys")),
            disk_swap
        );
        assert!(
            !plan
                .files
                .iter()
                .any(|f| f.relative_path == Path::new("pagefile.sys"))
        );
        let stdout = String::from_utf8(result.stdout).unwrap();
        assert!(stdout.contains(if memory {
            "Physical RAM dump (Memory.dmp) ( requested; unavailable on offline sources )"
        } else {
            "Physical RAM dump ( excluded ) — enable with -m"
        }));
        assert!(stdout.contains("High-entropy binaries [windows.binaries.high_entropy] ( excluded ) — enable with -e or --high-entropy"));
        assert_eq!(
            fs::read_dir(temp.path().join("results")).unwrap().count(),
            1
        );
    }
}

#[test]
fn disk_exclusions_apply_even_when_a_custom_family_matches_the_same_files() {
    let (temp, source) = fixture();
    fs::write(temp.path().join("custom.yml"), "SchemaVersion: 1\nArtifacts:\n - {Id: everything, Name: Everything, Category: Custom, Patterns: ['**']}\n").unwrap();
    let result = invoke(
        temp.path(),
        &source,
        "collect-test",
        &[
            "--catalog",
            "custom.yml",
            "--no-swapfile",
            "--no-crash-dump",
            "--no-minidumps",
        ],
        None,
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let files = read_plan(temp.path()).files;
    assert_eq!(files.len(), 2);
    assert!(files.iter().all(|f| {
        ["hiberfil.sys", "Windows/Prefetch/ONE.pf"]
            .iter()
            .any(|p| f.relative_path == Path::new(p))
    }));
    let mut rules = Rules::load("SchemaVersion: 1\nArtifacts:\n - {Id: raw, Name: Raw, Category: Custom, RawPaths: ['SWAPFILE.SYS', 'swapfile.sys:extra', 'PAGEFILE.SYS', 'pagefile.sys:extra', 'keep.bin']}").unwrap();
    rules.exclude_disk_path("swapfile.sys").unwrap();
    let mut volume = discovery::directory_source(&source, "C", "TEST").unwrap();
    volume.raw_device = Some(temp.path().join("unused"));
    let plan = discovery::build_plan(vec![volume], &rules, &[], false).unwrap();
    assert_eq!(plan.files.len(), 1);
    assert_eq!(plan.files[0].relative_path, Path::new("keep.bin"));
}
