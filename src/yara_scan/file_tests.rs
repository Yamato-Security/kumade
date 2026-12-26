// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
use super::*;
use crate::yara_scan::{self, Metrics};

fn engine(rule: &str) -> Engine {
    Engine {
        catalogs: Default::default(),
        excluded_paths: vec![],
        scanner: compile_rules(rule, ScanParams::default()).unwrap().0,
        excludes: globset::GlobSet::empty(),
        buffers: Buffers {
            available: Mutex::new(MIB),
            ready: Condvar::new(),
        },
        max_bytes: MIB,
    }
}

#[test]
fn failed_file_api_reads_use_the_same_ntfs_stream_as_collection() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = path_source(dir.path().to_owned(), "HOST".into());
    source.raw_device =
        Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ntfs-testfs1.img"));
    let engine = engine(r#"rule Raw {strings: $a="12345" condition: $a at 0 and filesize==5}"#);
    let outcome = engine.inspect(
        &source,
        Path::new("file-with-12345"),
        None,
        &mut HashMap::new(),
    );
    assert_eq!(outcome.file.status, "Scanned", "{}", outcome.file.note);
    assert_eq!(outcome.file.method, "RawNTFS");
    assert_eq!(outcome.file.sha256, model::sha256(b"12345"));
    assert_eq!(outcome.file.matches, 1);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn short_and_growing_reads_cannot_pass_as_complete_and_release_the_budget() {
    use std::io::Cursor;
    let engine = engine("rule Example {condition: true}");
    for n in [0, 2] {
        assert!(
            engine
                .evaluate(
                    &path_source(PathBuf::new(), String::new()),
                    &mut Cursor::new(b"a"),
                    n
                )
                .is_err()
        );
        assert_eq!(*engine.buffers.available.lock().unwrap(), MIB);
    }
    assert!(
        engine
            .evaluate(
                &path_source(PathBuf::new(), String::new()),
                &mut Cursor::new(b""),
                MIB + 1
            )
            .unwrap()
            .is_none()
    );
}

#[test]
fn verifies_captured_bytes_even_after_the_original_disappears() {
    let dir = tempfile::tempdir().unwrap();
    let root = platform::canonicalize(dir.path()).unwrap();
    let source = path_source(root.clone(), "HOST".into());
    let path = root.join("saved");
    fs::write(&path, b"sample").unwrap();
    let mut copy = CopyInput {
        root,
        path,
        sha256: model::sha256(b"sample"),
        before: None,
    };
    let engine = engine("rule Saved {condition: filesize == 6}");
    let original = Path::new("missing");
    let captured = engine.inspect(&source, original, Some(&copy), &mut HashMap::new());
    assert_eq!(captured.file.method, "CollectedCopy");
    assert_eq!(captured.file.matches, 1);
    let mut report = Report::default();
    let base = report.metadata_reserve();
    report.record(captured, None).unwrap();
    assert!(report.metadata_reserve() > base);
    copy.sha256 = model::sha256(b"untrusted");
    let changed = engine.inspect(&source, original, Some(&copy), &mut HashMap::new());
    assert_eq!(changed.file.status, "ReadError");
    assert_eq!(changed.file.matches, 0);
}

#[test]
fn reuses_the_exact_compiled_process_rules_but_restores_file_semantics() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sample.yar");
    fs::write(&path,"rule ForFiles {condition: filesize == 3} rule ForProcesses { condition: not defined filesize }").unwrap();
    let config = yara_scan::Options {
        output: dir.path().join("process"),
        ruleset: RuleSet::Core,
        rules_release: "latest".into(),
        rules: Some(path.clone()),
        format: Format::Csv,
        pids: vec![],
        threads: 1,
        timeout: 5,
        chunk_mib: 1,
        quiet: true,
    };
    let (_, compiled, _) = yara_scan::run_with(
        &config,
        || Ok(vec![(222, "example".into())]),
        |scanner, pid, name, _| {
            assert!(scanner.scan_params().get_process_memory());
            assert_eq!(
                scanner.scan_params().get_memory_chunk_size(),
                Some(1024 * 1024)
            );
            (yara_scan::ProcessResult::new(pid, name), vec![])
        },
        Metrics::default,
    )
    .unwrap();
    fs::write(&path, "these rules have changed").unwrap();
    let file_settings = Settings {
        rules: Some(path),
        ruleset: RuleSet::Core,
        release: "latest".into(),
        timeout: 1,
        max_file_mib: 1,
        excludes: vec![],
        outputs: vec![],
    };
    let files = file_rules(&file_settings, Some(compiled)).unwrap();
    assert!(!files.scanner.scan_params().get_process_memory());
    assert_eq!(files.scanner.scan_params().get_memory_chunk_size(), None);
    assert_eq!(
        files.scanner.scan_params().get_timeout_duration(),
        Some(&Duration::from_secs(1))
    );
    let result = files.scanner.scan_mem(b"abc").unwrap();
    assert_eq!(result.rules.len(), 1);
    assert_eq!(result.rules[0].name, "ForFiles");
}

#[cfg(windows)]
#[test]
fn windows_exclusively_open_file_is_scanned_in_place_from_a_live_source() {
    use std::{io::Write, os::windows::fs::OpenOptionsExt};
    platform::enable_backup_privilege().unwrap();
    let t = tempfile::tempdir().unwrap();
    let file = t.path().join("yara-locked-test.bin");
    let mut f = fs::File::create_new(&file).unwrap();
    f.write_all(b"Kumade-test").unwrap();
    f.sync_all().unwrap();
    drop(f);
    let file = platform::canonicalize(&file).unwrap();
    let text = file.to_str().unwrap();
    let drive = &text.strip_prefix(r"\\?\").unwrap_or(text)[..2];
    let mut source = path_source(
        platform::canonicalize(Path::new(&format!(r"{drive}\"))).unwrap(),
        "TEST".into(),
    );
    source.live = true;
    source.raw_device = Some(PathBuf::from(format!(r"\\.\{drive}")));
    let relative = file.strip_prefix(&source.root).unwrap();
    let _lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&file)
        .unwrap();
    let engine = engine(r#"rule Locked {strings: $s="Kumade-test" condition: $s at 0}"#);
    let result = engine.inspect(&source, relative, None, &mut HashMap::new());
    assert_eq!(result.file.status, "Scanned", "{}", result.file.note);
    assert_eq!(result.file.sha256, model::sha256(b"Kumade-test"));
    assert_eq!(result.file.matches, 1);
}
