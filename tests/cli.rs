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

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kumade"))
        .args(args)
        .output()
        .unwrap()
}
fn arg(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn help_allows_a_pager_to_exit_early() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let result = Command::new(env!("CARGO_BIN_EXE_kumade"))
        .arg("--help")
        .stdout(writer)
        .output()
        .unwrap();
    assert!(result.status.success());
    assert!(result.stderr.is_empty());
}

#[test]
fn receiver_requires_stdout_and_never_redirects_credentials_to_stderr() {
    let tmp = tempfile::tempdir().unwrap();
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let result = Command::new(env!("CARGO_BIN_EXE_kumade"))
        .args([
            "receive-sftp",
            "--listen",
            "127.0.0.1:0",
            "--expires",
            "1s",
            "-o",
        ])
        .arg(tmp.path())
        .stdout(writer)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(error.contains("Cannot display SFTP receiver connection details"));
    assert!(!error.contains("Temporary username"));
    assert!(!error.contains("Temporary password"));
}

#[test]
fn root_lists_commands_and_bare_commands_with_options_print_help() {
    let root = run(&[]);
    assert!(root.status.success());
    assert!(root.stderr.is_empty());
    let menu = String::from_utf8(root.stdout).unwrap();
    assert!(
        menu.lines()
            .any(|line| line == "Windows DFIR Triage Collector")
    );
    let names: Vec<_> = menu
        .lines()
        .skip_while(|line| *line != "Commands:")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .map(|line| line.split_whitespace().next().unwrap())
        .collect();
    for name in [
        "check-support",
        "collect",
        "collect-test",
        "create-encryption-keys",
        "custom-collector",
        "decrypt",
        "forensic-copy",
        "help",
        "list-artifacts",
        "receive-sftp",
        "resume-s3",
        "scan-files",
        "update-rules",
        "verify",
        "verify-delivery",
        "verify-s3",
    ] {
        assert!(names.contains(&name), "{name}");
    }
    for name in ["list-vss", "live-info", "scan-processes"] {
        assert_eq!(names.contains(&name), !cfg!(target_os = "linux"), "{name}");
    }
    assert!(names.is_sorted(), "command list is out of order: {names:?}");
    assert!(
        menu.lines()
            .any(|line| line.trim_start().starts_with("check-support ")
                && line.ends_with("Check platform support and acquisition prerequisites"))
    );
    assert!(!menu.contains("doctor"));
    assert!(!menu.contains("Options:"));
    assert!(!menu.contains("--vhdx"));
    for args in [["-h"], ["--help"], ["help"], ["--"]] {
        let output = run(&args);
        assert!(output.status.success());
        assert_eq!(output.stdout, menu.as_bytes());
    }
    let temp = tempfile::tempdir().unwrap();
    let binary_name = Path::new(env!("CARGO_BIN_EXE_kumade"))
        .file_name()
        .unwrap()
        .to_str()
        .unwrap();
    for command in [
        "collect",
        "create-encryption-keys",
        "decrypt",
        "forensic-copy",
        "list-artifacts",
        "list-vss",
        "live-info",
        "collect-test",
        "receive-sftp",
        "resume-s3",
        "scan-files",
        "scan-processes",
        "update-rules",
        "verify",
        "verify-delivery",
        "verify-s3",
    ] {
        let shown = Command::new(env!("CARGO_BIN_EXE_kumade"))
            .arg(command)
            .current_dir(temp.path())
            .output()
            .unwrap();
        assert!(shown.status.success(), "{command}: {:?}", shown.stderr);
        assert!(shown.stderr.is_empty(), "{command}");
        let help = String::from_utf8(shown.stdout).unwrap();
        assert!(
            help.contains(&format!("Usage: {binary_name} {command}")),
            "{command}"
        );
        assert!(help.contains("--help"), "{command}");
        if command == "verify-delivery" {
            assert_eq!(help.contains("--e01 "), cfg!(target_pointer_width = "64"));
        }
        assert_eq!(
            help.contains("--vhdx "),
            (command == "verify-delivery" && cfg!(target_pointer_width = "64"))
                || (command == "collect" && !cfg!(target_os = "linux"))
        );
        for line in help.lines().skip_while(|line| !line.starts_with("Usage:")) {
            if !line.starts_with(' ') {
                continue;
            }
            let row = line.trim_start();
            assert!(
                row.starts_with(['-', '<'])
                    && row
                        .split_once("  ")
                        .is_some_and(|(_, text)| !text.trim().is_empty()),
                "{command} should show the argument and its description on one line: {row}"
            );
        }
        for option in ["-h", "--help", "--"] {
            let explicit = run(&[command, option]);
            assert!(explicit.status.success());
            assert_eq!(help.as_bytes(), explicit.stdout, "{command} {option}");
        }
    }
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 0);
}

#[test]
fn collection_help_keeps_provider_options_with_their_acquisition_method() {
    for command in ["collect", "collect-test"] {
        let output = run(&[command, "-h"]);
        let help = String::from_utf8(output.stdout).unwrap();
        let windows_help = !cfg!(target_os = "linux");
        let collect = command == "collect";
        for flag in [
            "-a, --artifact <ID>",
            "-X, --allow-same-volume-output",
            "-P, --no-persistence-files",
        ] {
            assert!(help.contains(flag), "{command} should show {flag}");
        }
        assert_eq!(help.contains("-L, --no-live-info"), windows_help);
        for (heading, options, visible) in [
            ("Options", &["--quiet", "--verbose"][..], true),
            ("Input", &["--source"], true),
            ("Input", &["--volume"], windows_help),
            (
                "Artifact Selection",
                &["--catalog", "--artifact", "--hibernation"],
                true,
            ),
            ("Local Output", &["--output"], true),
            ("Local Output", &["--zip"], collect),
            (
                "Local Output",
                &[
                    "--vhdx",
                    "--e01",
                    "--vhdx-size-gib",
                    "--e01-volume-size-gib",
                ],
                windows_help && collect,
            ),
            (
                "RAM Acquisition",
                &[
                    "--memory",
                    "--memory-compress",
                    "--dumpit",
                    "--dumpit-sha256",
                    "--memory-staging-dir",
                    "--memory-timeout",
                    "--no-memory-pagefile",
                    "--no-memory-swapfile",
                ],
                windows_help,
            ),
            (
                "Live Response",
                &[
                    "--no-live-info",
                    "--live-info-format",
                    "--live-info-timeout",
                ],
                windows_help,
            ),
            (
                "Volume Shadow Copies",
                &["--create-vss-snapshot", "--vss-timeout"],
                windows_help && collect,
            ),
            ("YARA Process Scanning", &["--scan-processes"], windows_help),
            (
                "YARA File Scanning",
                &[
                    "--scan-files",
                    "--yara-max-file-mib",
                    "--yara-file-timeout",
                    "--yara-exclude",
                ],
                true,
            ),
            (
                "YARA Rules",
                &["--yara-rules", "--yara-ruleset", "--yara-release"],
                true,
            ),
            (
                "High-Entropy File Scanning",
                &["--high-entropy", "--entropy-scope"],
                true,
            ),
            ("Volume Shadow Copies", &["--vss-snapshots"], windows_help),
            ("SFTP Upload", &["--sftp", "--sftp-user"], collect),
            (
                "S3 Upload",
                &["--s3", "--s3-region", "--s3-part-mib"],
                collect,
            ),
        ] {
            if !visible {
                for option in options {
                    assert!(!help.contains(option), "{command} shouldn't show {option}");
                }
                continue;
            }
            let section = help
                .split("\n\n")
                .find(|section| section.lines().next() == Some(&format!("{heading}:")))
                .unwrap_or_else(|| panic!("{command} is missing {heading}"));
            for option in options {
                assert!(
                    section.lines().any(|line| {
                        line.trim_start().starts_with('-')
                            && line.split_whitespace().any(|word| word == *option)
                    }),
                    "{command} should show {option} under {heading}"
                );
            }
        }
    }
}

#[test]
fn check_support_runs_directly_and_help_is_explicit() {
    let report = run(&["check-support"]);
    assert!(report.status.success());
    assert!(report.stderr.is_empty());
    assert!(String::from_utf8_lossy(&report.stdout).contains("Raw NTFS acquisition:"));
    #[cfg(all(windows, target_arch = "x86"))]
    if std::env::var_os("PROCESSOR_ARCHITEW6432").is_some() {
        let text = String::from_utf8_lossy(&report.stdout);
        assert!(text.contains("Coverage warning:") && text.contains("WOW64"));
    }
    let terminated = run(&["check-support", "--"]);
    assert!(terminated.status.success());
    assert_eq!(terminated.stdout, report.stdout);

    for args in [
        ["check-support", "-h"],
        ["check-support", "--help"],
        ["help", "check-support"],
    ] {
        let help = run(&args);
        assert!(help.status.success());
        let text = String::from_utf8(help.stdout).unwrap();
        assert!(text.contains("Usage:"));
        assert!(!text.contains("Raw NTFS acquisition:"));
        assert!(!text.contains("--check"));
    }
}

#[test]
fn renamed_flags_reject_the_old_names() {
    for (command, old, new) in [
        ("collect", "--paging", "--swapfile"),
        ("collect-test", "--paging", "--hibernation"),
        ("receive-sftp", "--sources", "--collectors"),
        ("receive-sftp", "--max-files", "--max-upload-objects"),
        ("verify-delivery", "--sha256", "--delivery-sha256"),
        ("forensic-copy", "--hash", "--verify-sha256"),
        ("receive-sftp", "--max-gib", "--max-stored-gib"),
        (
            "receive-sftp",
            "--max-decoded-gib",
            "--max-uncompressed-gib",
        ),
        (
            "verify-delivery",
            "--max-decoded-gib",
            "--max-uncompressed-gib",
        ),
        ("verify-s3", "--max-decoded-gib", "--max-uncompressed-gib"),
    ] {
        let help = run(&[command, "--help"]);
        assert!(help.status.success());
        assert!(String::from_utf8_lossy(&help.stdout).contains(new));
        let rejected = run(&[command, old, "2"]);
        assert_eq!(rejected.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&rejected.stderr)
                .contains(&format!("unexpected argument '{old}'"))
        );
    }
}

#[test]
fn plan_help_requires_a_local_output_and_hides_acquisition_destinations() {
    for args in [["collect-test", "--help"], ["help", "collect-test"]] {
        let output = run(&args);
        assert!(output.status.success());
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(
            help.lines()
                .any(|line| line.starts_with("Usage:") && line.contains("--output <DIR>"))
        );
        for option in [
            "--zip",
            "--vhdx",
            "--e01",
            "--sftp",
            "--s3",
            "--case",
            "--examiner",
            "--note",
            "--create-vss-snapshot",
            "--vss-timeout",
        ] {
            assert!(!help.contains(option), "{args:?} still advertises {option}");
        }
    }

    let old = run(&["collect", "--e01-size-gib", "1"]);
    assert_eq!(old.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&old.stderr).contains("unexpected argument '--e01-size-gib'"));
}

#[test]
fn case_names_are_one_component_and_only_for_local_collections() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("C");
    let out = tmp.path().join("results");
    let prefetch = source.join("Windows/Prefetch");
    fs::create_dir_all(&prefetch).unwrap();
    fs::write(prefetch.join("TEST.pf"), b"test").unwrap();
    let id = r"IR/42\東京: A%";
    let plan = run(&[
        "collect-test",
        "-d",
        arg(&source),
        "-o",
        arg(&out),
        "--case",
        id,
    ]);
    assert!(!plan.status.success());
    assert!(String::from_utf8_lossy(&plan.stderr).contains("requires a sealed collection"));
    for (remote, destination) in [
        ("--sftp", "host"),
        ("--s3", "s3://example-bucket/evidence/"),
    ] {
        let remote = run(&[
            "collect",
            "-w",
            "--case",
            id,
            "--case-in-name",
            remote,
            destination,
        ]);
        assert!(String::from_utf8_lossy(&remote.stderr).contains("cannot be used with"));
    }
    assert!(!out.exists());
    let zip = run(&[
        "collect",
        "-w",
        "-P",
        "-X",
        "-d",
        arg(&source),
        "-c",
        "HOST",
        "--reserve-mib",
        "0",
        "-a",
        "windows.prefetch",
        "--zip",
        arg(&out),
        "--case",
        id,
        "--case-in-name",
    ]);
    assert!(zip.status.success(), "{zip:?}");
    let file = fs::read_dir(out).unwrap().next().unwrap().unwrap().path();
    let stem = file.file_stem().unwrap().to_str().unwrap();
    assert!(
        stem.starts_with("HOST_") && stem.ends_with("_IR%2F42%5C東京%3A A%25"),
        "{stem}"
    );
    let mut archive = zip::ZipArchive::new(fs::File::open(&file).unwrap()).unwrap();
    for record in ["Run.json", "Summary.json"] {
        let entry = archive.by_name(&format!("{stem}/Kumade/{record}")).unwrap();
        let data: serde_json::Value = serde_json::from_reader(entry).unwrap();
        assert_eq!(data["CaseId"], id);
    }
}

#[test]
fn explicit_flags_run_default_inspection_actions() {
    let catalog = run(&["list-artifacts", "--builtin"]);
    assert!(catalog.status.success());
    let output = String::from_utf8_lossy(&catalog.stdout);
    for label in [
        "windows.prefetch",
        "Web Browsers",
        "Browser history and download records [On by default · Tags: Sensitive]",
        "DPAPI keys and saved credentials [--dpapi · Tags: Sensitive]",
        "windows.dpapi",
        "[On by default · Tags: Default]",
        "[--browser-profiles · Tags: Sensitive, Large]",
        "[-a windows.thunderbird",
        "PotentiallyMalicious",
    ] {
        assert!(output.contains(label), "missing {label}");
    }
    for flag in ["-a", "--all"] {
        let conflict = run(&["list-vss", flag, "--volume", "C:"]);
        assert_eq!(conflict.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&conflict.stderr).contains("cannot be used with"));
    }
    for args in [
        &["unknown-command"][..],
        &["doctor"],
        &["check-support", "--check"],
        &["collect", "--unknown"],
        &["verify", "--unknown"],
    ] {
        let invalid = run(args);
        assert_eq!(invalid.status.code(), Some(2));
        assert!(!invalid.stderr.is_empty());
    }
}

#[test]
fn verbose_lists_every_file_with_parallel_workers_and_preserves_verification() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    fs::create_dir_all(source.join("Windows/Prefetch")).unwrap();
    // Several files exercise concurrent console writes without relying on order.
    for i in 0..24 {
        fs::write(source.join(format!("Windows/Prefetch/TEST-{i:02}.pf")), [i]).unwrap();
    }
    let parent = temp.path().join("results");
    for verbose in ["-v", "--verbose"] {
        let output = parent.join(verbose.trim_start_matches('-'));
        let out = run(&[
            "collect",
            "--allow-same-volume-output",
            "-d",
            arg(&source),
            "-o",
            arg(&output),
            "--artifact",
            "windows.prefetch",
            "--reserve-mib",
            "0",
            "-T",
            "4",
            "--no-wizard",
            verbose,
        ]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        let copies: Vec<_> = stdout
            .lines()
            .filter(|line| line.starts_with("Copying: "))
            .collect();
        assert_eq!(copies.len(), 24, "{stdout}");
        for i in 0..24 {
            assert_eq!(
                copies
                    .iter()
                    .filter(|line| line.ends_with(&format!("TEST-{i:02}.pf")))
                    .count(),
                1
            );
        }
        // The catalog can also put the result size in the 240–249 KiB range.
        // Only a progress-bar line begins with an elapsed time and count.
        assert!(
            !stdout
                .lines()
                .any(|line| line.starts_with('[') && line.contains(" / 24 "))
        );
        // Windows checkout can embed CRLF in the logo. Reject progress-bar
        // carriage returns, while allowing ordinary Windows line endings.
        assert!(!stdout.replace("\r\n", "\n").contains('\r'));
        assert!(!stdout.contains('\x1b'));
        for root in fs::read_dir(output).unwrap() {
            assert!(
                run(&["verify", arg(&root.unwrap().path())])
                    .status
                    .success()
            );
        }
    }
}

#[test]
fn verbose_and_quiet_conflict_and_zero_workers_are_rejected() {
    for args in [
        vec!["-v", "-q"],
        vec!["collect", "--verbose", "--quiet"],
        vec!["collect", "-T", "0"],
        vec!["collect", "-T", "129"],
    ] {
        assert_eq!(run(&args).status.code(), Some(2), "{args:?}");
    }
}
#[test]
fn root_and_subcommand_options_cannot_silently_conflict() {
    let o = run(&["--computer", "IGNORED", "collect-test"]);
    assert!(!o.status.success());
}

fn preview_one_byte_files(
    volume: &Path,
    dest: &Path,
    extra: &[&str],
) -> std::collections::BTreeMap<PathBuf, Vec<String>> {
    let mut args = vec![
        "collect-test",
        "-X",
        "-P",
        "-d",
        arg(volume),
        "-o",
        arg(dest),
        "-c",
        "HOST",
    ];
    args.extend(extra);
    let out = run(&args);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan: kumade::model::Plan =
        serde_json::from_slice(&fs::read(dest.join("Plan.json")).unwrap()).unwrap();
    let mut files = std::collections::BTreeMap::new();
    for f in plan.files {
        assert!(files.insert(f.relative_path, f.artifacts).is_none());
    }
    assert_eq!(plan.known_bytes, files.len() as u64);
    files
}

#[test]
fn browsers_default_to_history_with_independent_opt_ins_and_no_duplicates() {
    let temp = tempfile::tempdir().unwrap();
    let volume = temp.path().join("volume");
    let dest = temp.path().join("plan");
    let chrome = "Users/Alice/AppData/Local/Google/Chrome/User Data/Profile 2";
    let firefox = "Users/調査 用/AppData/Roaming/Mozilla/Firefox/Profiles/a.default-release";
    let history = format!("{chrome}/History-wal");
    let download = format!("{firefox}/downloads.sqlite-journal");
    let core = [
        history.clone(), download.clone(),
        format!("{firefox}/places.sqlite-shm"),
        "Users/Alice/AppData/Local/Microsoft/Edge/User Data/Default/History".into(),
        "Users/Alice/AppData/Roaming/Opera Software/Opera Stable/History".into(),
        "Users/Alice/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat".into(),
        "Users/Alice/AppData/Local/Microsoft/Windows/WebCache/V01.log".into(),
        "Windows/System32/config/systemprofile/AppData/Local/Google/Chrome/User Data/Default/History".into(),
    ];
    let session = format!("{chrome}/Sessions/Tabs_1");
    let extra = [
        session.clone(),
        "Users/Alice/AppData/Local/Google/Chrome Beta/User Data/Profile 1/History".into(),
        "Users/Alice/AppData/Local/Coowon/Coowon/User Data/Default/History".into(),
        format!("{firefox}/sessionstore-backups/recovery.jsonlz4"),
    ];
    let caches = [
        format!("{chrome}/Cache/Cache_Data/f_1"),
        format!("{chrome}/IndexedDB/store/000001.ldb"),
        "Users/Alice/AppData/Local/Microsoft/Windows/INetCache/IE/abc/page.htm".into(),
    ];
    let manifest = format!("{chrome}/Extensions/example/1/manifest.json");
    let private = [
        format!("{chrome}/Network/Cookies"),
        format!("{chrome}/Login Data"),
        format!("{firefox}/logins.json"),
        format!("{firefox}/key4.db"),
        format!("{chrome}/History.bak"),
        format!("{firefox}/places.sqlite-wal-old"),
    ];
    let unrelated = [
        "Users/Alice/Downloads/sample.bin".to_owned(),
        "Users/Alice/AppData/Local/Google/Chrome Other/User Data/Default/History".into(),
        "Users/Alice/AppData/Roaming/Mozilla/Thunderbird/Profiles/one/logins.json".into(),
    ];
    for file in core
        .iter()
        .chain(&extra)
        .chain(&caches)
        .chain(&private)
        .chain(&unrelated)
        .chain([&manifest])
    {
        let path = volume.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"x").unwrap();
    }
    let preview = |args: &[&str]| preview_one_byte_files(&volume, &dest, args);
    let defaults = preview(&[]);
    assert_eq!(defaults.len(), core.len(), "{defaults:?}");
    for path in &core {
        assert!(defaults.contains_key(Path::new(path)), "{path}");
    }
    let activity = preview(&["--browser-activity"]);
    assert_eq!(activity.len(), core.len() + extra.len() + 1);
    assert!(extra.iter().all(|p| activity.contains_key(Path::new(p))));
    assert_eq!(
        activity[Path::new(&manifest)],
        ["windows.browser-activity.chrome"]
    );
    let content = preview(&["--browser-content"]);
    assert_eq!(content.len(), core.len() + caches.len() + 1);
    assert!(caches.iter().all(|p| content.contains_key(Path::new(p))));
    assert_eq!(
        content[Path::new(&manifest)],
        ["windows.browser-content.chrome"]
    );
    let full = preview(&["--browser-profiles"]);
    assert_eq!(
        full.len(),
        core.len() + extra.len() + caches.len() + private.len() + 1
    );
    assert!(private.iter().all(|p| full.contains_key(Path::new(p))));
    let all = preview(&[
        "--browser-activity",
        "--browser-content",
        "--browser-profiles",
    ]);
    assert_eq!(
        all.keys().collect::<Vec<_>>(),
        full.keys().collect::<Vec<_>>()
    );
    assert_eq!(
        all[Path::new(&history)],
        [
            "windows.browsers.chromium",
            "windows.browser-activity.chrome",
            "windows.browser-profiles.chrome"
        ]
    );
    assert_eq!(
        all[Path::new(&manifest)],
        [
            "windows.browser-activity.chrome",
            "windows.browser-content.chrome",
            "windows.browser-profiles.chrome"
        ]
    );
    let edge = preview(&["-a", "windows.browser-activity.edge"]);
    assert_eq!(edge.len(), 1);
    assert_eq!(edge[Path::new(&core[3])], ["windows.browser-activity.edge"]);
    let just_caches = preview(&["-a", "windows.browser-content"]);
    assert_eq!(just_caches.len(), caches.len() + 1);
    assert!(!just_caches.contains_key(Path::new(&history)));
}

#[test]
fn storage_switches_are_independent_and_never_sweep_all_volume_information() {
    let temp = tempfile::tempdir().unwrap();
    let volume = temp.path().join("volume");
    let dest = temp.path().join("plan");
    let normal = "Users/Alice/NTUSER.DAT";
    let helium = "Users/Alice/AppData/Local/Packages/Demo/SystemAppData/Helium/User.dat.LOG2";
    let wsl = "Users/Alice/AppData/Local/Packages/Demo/LocalState/ext4.vhdx";
    let rootfs = "Users/Alice/AppData/Local/wsl/Example/rootfs/etc/os-release";
    // The original Windows 10 WSL release mounted both homes outside rootfs.
    let user_history = "Users/Alice/AppData/Local/Lxss/home/linux-user/.bash_history";
    let root_history = "Users/Alice/AppData/Local/Lxss/root/.bash_history";
    let catalog = "System Volume Information/{3808876b-c176-4e48-b7ae-04046e6cc752}";
    let store = "System Volume Information/{12345678-9abc-def0-1234-56789abcdef0}{3808876b-c176-4e48-b7ae-04046e6cc752}";
    let dump = "Windows/LiveKernelReports/WATCHDOG/test.dmp";
    let controls = [
        "System Volume Information/Other.bin",
        "System Volume Information/_restore{123}/RP1/snapshot/_REGISTRY_MACHINE_SYSTEM",
        "System Volume Information/_restore{123}/RP1/test.lnk",
        "System Volume Information/{3808876b-c176-4e48-b7ae-04046e6cc752}.bak",
        "System Volume Information/foo{3808876b-c176-4e48-b7ae-04046e6cc752}",
        "Windows/LiveKernelReports/WATCHDOG/deeper/test.dmp",
        "Windows/LiveKernelReports/readme.txt",
        "Windows/System32/CatRoot/payload.exe",
        "WSL/Example/other.vhdx",
        "Users/Alice/AppData/Local/Lxss/home-backup/user/.bash_history",
        "Users/Alice/AppData/Local/Lxss/root.old/.bash_history",
        "Users/Alice/AppData/Local/Lxss/other.txt",
        "Users/Alice/Downloads/ext4.vhdx",
        "Users/Alice/AppData/Local/MEGAcmd/.megaCmd/session",
        "Users/Alice/AppData/Roaming/Microsoft/Crypto/RSA/Example/key",
        "pagefile.sys",
    ];
    for file in [
        normal, helium, wsl, rootfs, catalog, store, dump, "$MFTMirr",
    ]
    .into_iter()
    .chain([user_history, root_history])
    .chain(controls)
    {
        let p = volume.join(file);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"x").unwrap();
    }
    let preview = |args: &[&str]| preview_one_byte_files(&volume, &dest, args);
    let baseline = preview(&[]);
    assert_eq!(baseline.len(), 1);
    assert!(baseline.contains_key(Path::new(normal)));
    for (flag, group, expected) in [
        ("--storage", "windows.storage", &[helium, "$MFTMirr"][..]),
        ("--storage-content", "windows.storage-content", &[dump][..]),
        (
            "--wsl",
            "windows.wsl",
            &[wsl, rootfs, user_history, root_history][..],
        ),
        (
            "--vss-store-files",
            "windows.vss-store-files",
            &[catalog, store][..],
        ),
    ] {
        let mut files = preview(&[flag]);
        assert_eq!(
            files.remove(Path::new(normal)),
            Some(vec!["windows.registry.profiles".to_owned()])
        );
        assert_eq!(files.len(), expected.len(), "{flag}");
        assert!(expected.iter().all(|p| files.contains_key(Path::new(p))));
        assert_eq!(files, preview(&["-a", group]));
    }
    let all = preview(&[
        "--storage",
        "--storage-content",
        "--wsl",
        "--vss-store-files",
        "--software",
        "--appx-packages",
    ]);
    assert_eq!(all.len(), 10);
    for file in [user_history, root_history] {
        assert_eq!(all[Path::new(file)], ["windows.wsl.rootfs"]);
    }
    assert_eq!(
        all[Path::new(helium)],
        [
            "windows.software.package-registry",
            "windows.appx-packages.user",
            "windows.storage.package-hives"
        ]
    );
    assert_eq!(
        all[Path::new(wsl)],
        ["windows.appx-packages.user", "windows.wsl.disks"]
    );
    assert!(controls.iter().all(|p| !all.contains_key(Path::new(p))));
    let focused = preview(&["-a", "windows.vss-store-files.catalog"]);
    assert_eq!(focused.len(), 1);
    assert!(focused.contains_key(Path::new(catalog)));
}

#[test]
fn security_logs_and_quarantine_can_be_added_or_selected_separately() {
    let temp = tempfile::tempdir().unwrap();
    let volume = temp.path().join("volume");
    let dest = temp.path().join("plan");
    let antivirus = "ProgramData/Avast Software/Avast/Log/scan.log";
    let defender = "ProgramData/Microsoft/Windows Defender/Quarantine/Entries/item";
    let logs = [
        "ProgramData/Avast Software/Avast/Chest/index.xml",
        "Program Files (x86)/ossec-agent/ossec.log",
        "Windows/ServiceProfiles/LocalService/AppData/Local/Temp/MpCmdRun.log",
        "ProgramData/Tenable/Nessus/nessus/logs/nessusd.messages",
        "Windows/System32/CodeIntegrity/CiPolicies/Active/{policy}.CIP",
    ];
    let content = [
        "Program Files (x86)/ossec-agent/ossec.conf",
        "ProgramData/Tenable/Nessus/nessus/conf/nessusd.rules",
        "Windows/System32/config/systemprofile/AppData/Local/ESET/ESET Security/Quarantine/data.NDF",
        "Users/Alice/AppData/Local/ESET/ESET Security/Quarantine/data.NQF",
        ".equarantine/00/item",
        "ProgramData/Cyvera/Temp/queued",
        "Windows/System32/FCache.bin",
    ];
    let excluded = [
        "Program Files (x86)/ossec-agent/client.keys",
        "Program Files (x86)/ossec-agent/authd.pass",
        "Program Files (x86)/ossec-agent/wazuh-agent.exe",
        "ProgramData/Tenable/Nessus/nessus/conf/server.key",
        "ProgramData/Tenable/Nessus/conf/other.conf",
        "ProgramData/Avast Software/Avast/Chest/unrelated.bin",
        "ProgramData/Trend Micro/definitions/update.dat",
        "ProgramData/Cyvera/other/file.bin",
        "Program Files/Confer/sensor.exe",
        "ProgramData/Kaspersky Lab/KES/Bases/update.avc",
        "Windows/System32/CodeIntegrity/CiPolicies/Active/other.txt",
        "Windows/System32/FCache.bin.bak",
        "Windows/System32/c_1252.nls",
        "Documents and Settings/Alice/Application Data/SUPERAntiSpyware/Logs/scan.log",
    ];
    for file in [antivirus, defender]
        .into_iter()
        .chain(logs)
        .chain(content)
        .chain(excluded)
    {
        let path = volume.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"x").unwrap();
    }
    let preview = |args: &[&str]| preview_one_byte_files(&volume, &dest, args);
    let baseline = preview(&[]);
    assert_eq!(baseline[Path::new(antivirus)], ["windows.antivirus"]);
    assert_eq!(baseline[Path::new(defender)], ["windows.defender"]);
    assert!(
        content
            .iter()
            .chain(&excluded)
            .all(|p| !baseline.contains_key(Path::new(p)))
    );
    let only_logs = preview(&["-a", "windows.security-logs"]);
    let only_content = preview(&["-a", "windows.security-content"]);
    for (actual, shared, paths) in [
        (&only_logs, antivirus, &logs[..]),
        (&only_content, defender, &content[..]),
    ] {
        assert_eq!(actual.len(), paths.len() + 1);
        assert!(actual.contains_key(Path::new(shared)));
        for path in paths {
            assert!(actual.contains_key(Path::new(path)), "{path}");
        }
    }
    let combined = preview(&["--security-logs", "--security-content"]);
    assert_eq!(combined.len(), only_logs.len() + only_content.len());
    assert_eq!(
        combined[Path::new(antivirus)],
        ["windows.antivirus", "windows.security-logs.avast"]
    );
    assert_eq!(
        combined[Path::new(defender)],
        ["windows.defender", "windows.security-content.defender"]
    );
    assert!(
        excluded
            .iter()
            .all(|p| !combined.contains_key(Path::new(p)))
    );
    assert_eq!(
        preview(&["-a", "windows.security-logs", "--security-content"]),
        preview(&["-a", "windows.security-content", "--security-logs"])
    );
    let wazuh = preview(&["-a", "windows.security-logs.wazuh"]);
    assert_eq!(wazuh.len(), 1);
    assert!(wazuh.contains_key(Path::new(logs[1])));
}

#[test]
fn remote_choices_separate_session_records_from_profiles_content_and_program_files() {
    let temp = tempfile::tempdir().unwrap();
    let volume = temp.path().join("volume");
    let dest = temp.path().join("plan");
    let service =
        "Windows/ServiceProfiles/LocalService/AppData/Roaming/RustDesk/log/server/service.log";
    let user = "Users/Alice/AppData/Roaming/AnyDesk/user.conf";
    let logs = [
        service,
        "Windows/SysWOW64/config/systemprofile/AppData/Roaming/AnyDesk/ad.trace",
        "Program Files/ScreenConnect/App_Data/Session.db",
        "Program Files/ScreenConnect/App_Data/Session.db-wal",
        "Program Files (x86)/ScreenConnect Client (1234)/Logs/Agent.LOG",
        "ProgramData/Breeze/logs/agent.log",
        "Users/Alice/AppData/Local/Temp/QuickAssist/EBWebView/Default/History",
        "Users/Alice/AppData/Local/Temp/QuickAssist/EBWebView/Default/History-journal",
    ];
    let profiles = [
        user,
        "ProgramData/ScreenConnect Client (1234)/user.config",
        "ProgramData/AnyDesk/service.conf",
        "Users/Alice/Downloads/Portable/WinSCP.ini",
    ];
    let content = [
        "Users/Alice/Videos/AnyDesk/example.anydesk",
        "ProgramData/SupremoRemoteDesktop/Inbox/received/example.txt",
        "Users/Alice/AppData/Local/Temp/QuickAssist/EBWebView/Default/Session Storage/000003.log",
    ];
    let programs = [
        "Windows/Action1/scripts/example.ps1",
        "Program Files (x86)/Google/Chrome Remote Desktop/1.0/remoting_host.exe",
        "Windows/System32/mstsc.exe",
        "Windows/SysWOW64/mstsc.exe",
        "Windows/System32/TermSrv.DLL",
    ];
    let excluded = [
        "Windows/System32/termsrv.exe",
        "Windows/System32/termsrv.dll.bak",
        "Other/termsrv.dll",
        "Program Files/ScreenConnect/App_Data/Session.db.zip",
        "ProgramData/ScreenConnect Client Backup/user.config",
        "ProgramData/Breeze/secrets.yaml",
        "ProgramData/Breeze/agent.env",
        "Users/Alice/AppData/Local/Temp/QuickAssist/EBWebView/Default/Login Data",
        "Users/Alice/AppData/Local/Temp/QuickAssist/EBWebView/Default/Network/Cookies",
        "Users/Alice/AppData/Local/Temp/QuickAssist/EBWebView/Default/Local Storage/leveldb/000003.log",
        "ProgramData/Beacon/credential.json",
        "ProgramData/RMMAgent/credentials.dat",
        "ProgramData/ZeroTier/One/identity.secret",
        "Program Files/Robo-FTP 3.12/ProgramData/SSH Keys/private.key",
        "Program Files/TeamViewer/TeamViewer.exe",
        "ProgramData/LogMeIn/Logs/event.log.1.exe",
        "Users/Alice/AppData/Roaming/Other/tool.exe",
        "Documents and Settings/Alice/Application Data/AnyDesk/ad.trace",
        "Other/Portable/WinSCP.ini",
    ];
    let private_key = "Users/Alice/.ssh/id_rsa";
    for file in logs
        .into_iter()
        .chain(profiles)
        .chain(content)
        .chain(programs)
        .chain(excluded)
        .chain([private_key])
    {
        let path = volume.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"x").unwrap();
    }
    let preview = |args: &[&str]| preview_one_byte_files(&volume, &dest, args);
    let normal = preview(&[]);
    assert_eq!(normal.len(), 4);
    for f in [user, service, logs[1]] {
        assert_eq!(normal[Path::new(f)], ["windows.remoteaccess"]);
    }
    // Existing SSH coverage is independent. None of the four additions selects private keys.
    assert_eq!(normal[Path::new(private_key)], ["windows.ssh"]);
    let mut combined = normal.clone();
    for (group, flag, paths) in [
        ("windows.remote-logs", "--remote-logs", &logs[..]),
        (
            "windows.remote-profiles",
            "--remote-profiles",
            &profiles[..],
        ),
        ("windows.remote-content", "--remote-content", &content[..]),
        (
            "windows.remote-binaries",
            "--remote-binaries",
            &programs[..],
        ),
    ] {
        let only = preview(&["-a", group]);
        assert_eq!(only.len(), paths.len(), "{group}");
        let mut added = normal.clone();
        for path in paths {
            let ids = &only[Path::new(path)];
            assert_eq!(ids.len(), 1);
            assert!(ids[0].starts_with(&format!("{group}.")));
            added.entry(path.into()).or_default().extend_from_slice(ids);
            combined
                .entry(path.into())
                .or_default()
                .extend_from_slice(ids);
        }
        assert_eq!(preview(&[flag]), added);
    }
    assert_eq!(
        preview(&[
            "--remote-logs",
            "--remote-profiles",
            "--remote-content",
            "--remote-binaries"
        ]),
        combined
    );
    let screenconnect = preview(&["-a", "windows.remote-logs.screenconnect"]);
    assert_eq!(screenconnect.len(), 3);
    let portable = preview_one_byte_files(
        &volume.join("Other/Portable"),
        &dest,
        &["-a", "windows.remote-profiles.winscp"],
    );
    assert_eq!(
        portable[Path::new("WinSCP.ini")],
        ["windows.remote-profiles.winscp"]
    );
}

#[test]
fn network_choices_keep_logs_profiles_jobs_and_backups_separate() {
    let temp = tempfile::tempdir().unwrap();
    let volume = temp.path().join("volume");
    let dest = temp.path().join("plan");
    let hosts = "Windows/System32/drivers/etc/hosts";
    let evtx = "Windows/System32/winevt/Logs/Microsoft-Windows-PrintService%4Operational.evtx";
    let metadata = "Windows/SysWOW64/config/systemprofile/AppData/LocalLow/Microsoft/CryptnetUrlCache/MetaData/abc";
    let content = "Windows/SysWOW64/config/systemprofile/AppData/LocalLow/Microsoft/CryptnetUrlCache/Content/abc";
    let logs = [
        evtx,
        metadata,
        "Users/Alice/OpenVPN/log/office.log",
        "Windows/ServiceProfiles/NetworkService/AppData/Local/Microsoft/Windows/DeliveryOptimization/Logs/trace.etl.1",
    ];
    let profiles = [
        hosts,
        "Users/Alice/OpenVPN/config/office/office.OVPN",
        "Program Files/WireGuard/Data/Configurations/tunnel.conf.dpapi",
        "Users/Alice/Downloads/portable/NetScan.xml",
    ];
    let jobs = [
        "Windows/System32/spool/PRINTERS/001.shd",
        "Windows/System32/spool/PRINTERS/001.SPL",
    ];
    let backups = [
        "Users/Alice/Apple/MobileSync/Backup/id/Manifest.db",
        "Users/Alice/AppData/Roaming/Apple Computer/MobileSync/Backup/id/ab/abcdef",
    ];
    let excluded = [
        "Windows/setupapi.log",
        "Users/Alice/OpenVPN/config/office/office.key",
        "Users/Alice/OpenVPN/config/office/credentials.txt",
        "Program Files/WireGuard/Data/Configurations/plain.conf",
        "Users/Alice/AppData/Local/Proton/Proton VPN/Storage/Token.json",
        "Users/Alice/AppData/Local/Mullvad VPN/account-history.json",
        "ProgramData/Cisco/Cisco Secure Client/VPN/Profile/other.pem",
        "Program Files/Palo Alto Networks/GlobalProtect/other.login",
        "Other/Folder/netscan.xml",
        "Windows/System32/spool/PRINTERS/001.SPL.old",
        "Users/Alice/Apple/MobileSync/Backup-old/id/Manifest.db",
        "Documents and Settings/Alice/Apple/MobileSync/Backup/id/Manifest.db",
    ];
    for file in logs
        .into_iter()
        .chain(profiles)
        .chain(jobs)
        .chain(backups)
        .chain(excluded)
        .chain([content])
    {
        let path = volume.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"x").unwrap();
    }
    let preview = |args: &[&str]| preview_one_byte_files(&volume, &dest, args);
    let normal = preview(&[]);
    assert_eq!(normal.len(), 4);
    assert_eq!(normal[Path::new(hosts)], ["windows.network"]);
    assert_eq!(normal[Path::new(evtx)], ["windows.eventlogs"]);
    for path in [metadata, content] {
        assert_eq!(normal[Path::new(path)], ["windows.cryptnet"]);
    }
    assert_eq!(preview(&["-a", "windows.network"]).len(), 1);
    let mut combined = normal.clone();
    for (id, flag, paths) in [
        ("windows.network-logs", "--network-logs", &logs[..]),
        (
            "windows.network-profiles",
            "--network-profiles",
            &profiles[..],
        ),
        ("windows.print-jobs", "--print-jobs", &jobs[..]),
        ("windows.mobile-backups", "--mobile-backups", &backups[..]),
    ] {
        let focused = preview(&["-a", id]);
        assert_eq!(focused.len(), paths.len(), "{id}");
        let mut added = normal.clone();
        for path in paths {
            let ids = &focused[Path::new(path)];
            assert_eq!(ids.len(), 1);
            assert!(ids[0].starts_with(&format!("{id}.")));
            added.entry(path.into()).or_default().extend_from_slice(ids);
            combined
                .entry(path.into())
                .or_default()
                .extend_from_slice(ids);
        }
        assert_eq!(preview(&[flag]), added);
    }
    assert_eq!(
        preview(&[
            "--network-logs",
            "--network-profiles",
            "--print-jobs",
            "--mobile-backups"
        ]),
        combined
    );
    let shadow = preview(&["-a", "windows.print-jobs.shadow"]);
    assert_eq!(shadow.len(), 1);
    assert!(shadow.contains_key(Path::new(jobs[0])));
    let custom = preview_one_byte_files(
        &volume.join("Other/Folder"),
        &dest,
        &["-a", "windows.network-profiles.softperfect"],
    );
    assert_eq!(
        custom[Path::new("netscan.xml")],
        ["windows.network-profiles.softperfect"]
    );
}

#[test]
fn built_in_choices_skip_pre_vista_locations_but_keep_supported_layouts() {
    let temp = tempfile::tempdir().unwrap();
    let volume = temp.path().join("volume");
    let dest = temp.path().join("plan");
    let wmi = "Windows/System32/wbem/Repository/OBJECTS.DATA";
    let current = [
        "Windows/System32/winevt/Logs/Security.evtx",
        "Windows/System32/config/ExampleHive",
        "Windows/System32/config/SYSTEM.LOG2",
        wmi,
        "Windows/System32/wbem/Repository/MAPPING1.MAP",
        "Windows/System32/wbem/Repository/Backup/OBJECTS.DATA",
        "Windows/System32/wbem/Logs/Wbemprov.log",
        "Windows/System32/Tasks/Example",
        "Windows/Tasks/Compatible.job",
        "Windows/System32/config.nt",
        "$Recycle.Bin/S-1-5-21-123/$I000001.txt",
        "ProgramData/Microsoft/Network/Downloader/qmgr0.dat",
        "Users/Alice/AppData/Roaming/Microsoft/Windows/Recent/note.lnk",
        "Users/Alice/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/test.lnk",
        "Users/Alice/AppData/Local/Microsoft/Windows/History/History.IE5/index.dat",
        "Windows/ServiceProfiles/NetworkService/NTUSER.DAT",
    ];
    let obsolete = [
        "Windows/System32/config/SecEvent.EVT",
        "Windows/System32/wbem/Repository/FS/OBJECTS.DATA",
        "Windows/System32/wbem/Repository/MAPPING.VER",
        "Documents and Settings/Alice/NTUSER.DAT",
        "Documents and Settings/All Users/Application Data/Microsoft/Network/Downloader/qmgr0.dat",
        "Users/Alice/Recent/note.lnk",
        "Users/Alice/Start Menu/Programs/Startup/test.lnk",
        "Users/Alice/Local Settings/History/History.IE5/index.dat",
        "Windows/PCHealth/HelpCtr/Database/HCdata.edb",
        "RECYCLER/S-1-5-21-123/INFO2",
        "RECYCLED/INFO2",
        "Windows/config.nt",
        "config.sys",
    ];
    for file in current.into_iter().chain(obsolete) {
        let p = volume.join(file);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"x").unwrap();
    }
    let files = preview_one_byte_files(
        &volume,
        &dest,
        &[
            "--browser-activity",
            "--browser-profiles",
            "--software",
            "--storage",
            "--storage-content",
        ],
    );
    for p in current {
        assert!(files.contains_key(Path::new(p)), "missing {p}");
    }
    for p in obsolete {
        assert!(!files.contains_key(Path::new(p)), "unexpected {p}");
    }
    let persistence = preview_one_byte_files(
        &volume,
        &dest,
        &[
            "-C",
            concat!(env!("CARGO_MANIFEST_DIR"), "/artifacts/persistence.yaml"),
        ],
    );
    assert!(persistence.contains_key(Path::new(wmi)));
    assert!(
        obsolete
            .iter()
            .all(|p| !persistence.contains_key(Path::new(p)))
    );
}

#[test]
fn software_choices_separate_activity_from_caches_and_full_package_trees() {
    let temp = tempfile::tempdir().unwrap();
    let volume = temp.path().join("volume");
    let dest = temp.path().join("plan");
    let core = [
        "Windows/System32/config/SOFTWARE",
        "Users/Alice/NTUSER.DAT",
        "Windows/System32/GroupPolicy/Machine/Registry.pol",
        "Windows/Panther/setuperr.log",
        "ProgramData/Microsoft/IntuneManagementExtension/Logs/IntuneManagementExtension.log",
        "Windows/Temp/DFServiceInit.log",
    ];
    let settings = "Users/Alice/AppData/Local/Packages/Example/Settings/settings.dat";
    let package =
        "Users/Alice/AppData/Local/Packages/Example/SystemAppData/Helium/UserClasses.dat.LOG1";
    let unrelated_app = "Users/Alice/AppData/Local/Packages/Example/LocalState/private.bin";
    let android = "Users/Alice/AppData/Local/Packages/MicrosoftCorporationII.WindowsSubsystemForAndroid_8wekyb3d8bbwe/LocalCache/userdata.vhdx";
    let db =
        "ProgramData/Microsoft/Windows/AppRepository/Packages/Test/StateRepository-Demo.srd-wal";
    let cache = "Users/Alice/AppData/Local/npm-cache/_cacache/item";
    let npm = "Users/Alice/AppData/Local/npm-cache/_logs/install.log";
    let ignored = [
        "Program Files/WindowsApps/Installed/App.exe",
        "Program Files/WindowsApps/Installed/Registry.data",
        "Program Files/WindowsApps/Installed/sub/Registry.dat",
        "Windows/SoftwareDistribution/Download/update.cab",
        "ProgramData/Microsoft/Windows/AppRepository/other/StateRepository-Demo.srd",
        "ProgramData/Microsoft/Windows/AppRepository/StateRepository-Demo.srd.bak",
        "Windows/AppPatch/Custom/a.txt",
        "Users/Alice/NTUSER.manual",
        "Users/Alice/Downloads/Packages/Example/LocalState/private.bin",
        "Other/Boot/BCD",
        "Windows/System32/catroot2/Backup/catdb",
    ];
    for file in core
        .into_iter()
        .chain([settings, package, unrelated_app, android, db, cache, npm])
        .chain(ignored)
    {
        let path = volume.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"x").unwrap();
    }
    let preview = |args: &[&str]| preview_one_byte_files(&volume, &dest, args);
    let defaults = preview(&[]);
    assert_eq!(defaults.len(), core.len() + 1);
    assert!(core.iter().all(|p| defaults.contains_key(Path::new(p))));
    assert_eq!(defaults[Path::new(settings)], ["windows.registry.packages"]);
    let activity = preview(&["--software"]);
    assert_eq!(activity.len(), defaults.len() + 3);
    assert_eq!(
        activity[Path::new(package)],
        ["windows.software.package-registry"]
    );
    assert_eq!(activity[Path::new(db)], ["windows.software.apprepository"]);
    assert_eq!(activity[Path::new(npm)], ["windows.software.npm"]);
    let content = preview(&["--software-content"]);
    assert_eq!(content.len(), defaults.len() + 3);
    assert_eq!(
        content[Path::new(android)],
        ["windows.software-content.wsa"]
    );
    assert_eq!(content[Path::new(cache)], ["windows.software-content.npm"]);
    assert_eq!(content[Path::new(npm)], ["windows.software-content.npm"]);
    let packages = preview(&["--appx-packages"]);
    assert_eq!(packages.len(), defaults.len() + 3);
    for p in [package, unrelated_app, android] {
        assert_eq!(packages[Path::new(p)], ["windows.appx-packages.user"]);
    }
    let all = preview(&["--software", "--software-content", "--appx-packages"]);
    assert_eq!(all.len(), defaults.len() + 6);
    assert!(ignored.iter().all(|p| !all.contains_key(Path::new(p))));
    assert_eq!(
        all[Path::new(settings)],
        ["windows.registry.packages", "windows.appx-packages.user"]
    );
    assert_eq!(
        all[Path::new(package)],
        [
            "windows.software.package-registry",
            "windows.appx-packages.user"
        ]
    );
    assert_eq!(
        all[Path::new(android)],
        ["windows.software-content.wsa", "windows.appx-packages.user"]
    );
    assert_eq!(
        all[Path::new(npm)],
        ["windows.software.npm", "windows.software-content.npm"]
    );
    let only = preview(&["-a", "windows.software.apprepository"]);
    assert_eq!(only.len(), 1);
    assert_eq!(only[Path::new(db)], ["windows.software.apprepository"]);
    let grouped = preview(&["-a", "windows.software", "-a", "windows.software-content"]);
    assert_eq!(grouped.len(), 5);
    assert_eq!(
        grouped,
        preview(&["-a", "windows.software", "--software-content"])
    );
}

#[test]
fn server_log_and_content_choices_preserve_defaults_and_limit_scope() {
    let temp = tempfile::tempdir().unwrap();
    let volume = temp.path().join("volume");
    let dest = temp.path().join("plan");
    let sql = "Program Files/Microsoft SQL Server/MSSQL16.EXAMPLE/MSSQL/LOG/ERRORLOG";
    let overlap = "inetpub/wwwroot/SecretServer/log/service.log";
    let mail = "Program Files/Microsoft/Exchange Server/V15/TransportRoles/Logs/MessageTracking/MSGTRK.log";
    let transfer = "MOVEitTransfer/Logs/Dmz_web.ol3";
    let page = "MOVEitTransfer/wwwroot/human2.aspx";
    let data = "data/db/collection-1.wt";
    let audit = "Users/Alice/AppData/Local/Veeam/Backup/Example/job.log";
    let other = [
        "Unrelated/logs/access.log",
        "MOVEitTransfer/Logs/DMZ_WEB.OL5",
        "MOVEitTransfer/wwwroot/normal.aspx",
        "ProgramData/Veeam/Backup/Jobs/test.vbk",
        "Backup/Jobs/test.vib",
        "data/db/other.bin",
        "Program Files/Apache Software Foundation/Tomcat 10/conf/tomcat-users.xml",
        "Users/Alice/.BuildServer/config/database.properties",
        "Users/Alice/AppData/Roaming/FileZilla Server/users.xml",
    ];
    for file in [sql, overlap, mail, transfer, page, data, audit]
        .into_iter()
        .chain(other)
    {
        let path = volume.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"x").unwrap();
    }
    let preview = |args: &[&str]| preview_one_byte_files(&volume, &dest, args);
    let defaults = preview(&[]);
    assert_eq!(defaults.len(), 2, "{defaults:?}");
    assert_eq!(defaults[Path::new(sql)], ["windows.sql"]);
    assert_eq!(defaults[Path::new(overlap)], ["windows.iis"]);
    let logs = preview(&["--server-logs"]);
    assert_eq!(logs.len(), 5, "{logs:?}");
    assert_eq!(
        logs[Path::new(overlap)],
        ["windows.iis", "windows.server-logs.delinea"]
    );
    assert_eq!(logs[Path::new(mail)], ["windows.server-logs.exchange"]);
    assert_eq!(logs[Path::new(transfer)], ["windows.server-logs.moveit"]);
    assert_eq!(logs[Path::new(audit)], ["windows.server-logs.veeam"]);
    let content = preview(&["--server-content"]);
    assert_eq!(content.len(), 4, "{content:?}");
    assert_eq!(content[Path::new(page)], ["windows.server-content.moveit"]);
    assert_eq!(content[Path::new(data)], ["windows.server-content.mongodb"]);
    let combined = preview(&["--server-logs", "--server-content"]);
    assert_eq!(combined.len(), 7, "{combined:?}");
    assert!(other.iter().all(|f| !combined.contains_key(Path::new(f))));
    let only = preview(&[
        "-a",
        "windows.server-logs.moveit",
        "-a",
        "windows.server-content.moveit",
    ]);
    assert_eq!(only.len(), 2);
    assert!(only.contains_key(Path::new(transfer)) && only.contains_key(Path::new(page)));
    let grouped = preview(&["-a", "windows.server-logs", "-a", "windows.server-content"]);
    assert_eq!(grouped.len(), 6);
    assert_eq!(grouped[Path::new(overlap)], ["windows.server-logs.delinea"]);
    assert_eq!(
        grouped,
        preview(&["-a", "windows.server-logs", "--server-content"])
    );
}

#[test]
fn default_office_copies_survive_browser_cache_opt_out() {
    let temp = tempfile::tempdir().unwrap();
    let volume = temp.path().join("volume");
    let dest = temp.path().join("plan");
    let cache = Path::new("Users/Bob/AppData/Local/Microsoft/Windows/INetCache");
    let attachment = cache.join("Content.Outlook/ABCD/invoice.docm");
    let office = cache.join("Content.MSO/web.docx");
    let word = cache.join("content.WORD/nested/temp.tmp");
    let page = cache.join("IE/ABCD/page.html");
    let lookalike = cache.join("Content.MSO.old/unrelated.txt");
    for file in [&attachment, &office, &word, &page, &lookalike] {
        let path = volume.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"x").unwrap();
    }
    let preview = |args: &[&str]| preview_one_byte_files(&volume, &dest, args);
    let normal = preview(&[]);
    assert_eq!(normal.len(), 3, "{normal:?}");
    assert_eq!(normal[&attachment], ["windows.outlook"]);
    for file in [&office, &word] {
        assert_eq!(normal[file], ["windows.office-cache"]);
    }
    assert_eq!(
        preview(&["-a", "windows.outlook", "-a", "windows.office-cache"]),
        normal
    );
    // The preview helper also checks that each path and byte is counted once.
    let combined = preview(&["--comms-content", "--browser-content", "--browser-profiles"]);
    assert_eq!(combined.len(), 5);
    assert_eq!(
        combined[&attachment],
        [
            "windows.outlook",
            "windows.comms-content.outlook",
            "windows.browser-content.ie",
            "windows.browser-profiles.ie",
        ]
    );
    for file in [&office, &word] {
        assert_eq!(
            combined[file],
            [
                "windows.office-cache",
                "windows.browser-content.ie",
                "windows.browser-profiles.ie",
            ]
        );
    }
    for file in [&page, &lookalike] {
        assert_eq!(
            combined[file],
            ["windows.browser-content.ie", "windows.browser-profiles.ie"]
        );
    }
}

#[test]
fn communications_preserve_signal_settings_and_require_opt_in_for_full_thunderbird() {
    let tmp = tempfile::tempdir().unwrap();
    let volume = tmp.path().join("volume");
    let dest = tmp.path().join("plan");
    let teams = "Users/Alice/AppData/Roaming/Microsoft/Teams/desktop-config.json";
    let mailbox = "Users/Alice/Documents/Outlook Files/archive.pst";
    let chat = "Users/調査 用/AppData/Roaming/Signal/sql/db.sqlite-wal";
    let media = "Users/調査 用/AppData/Roaming/Signal/attachments.noindex/ab/file";
    let sms = "ProgramData/Microsoft/SmsRouter/MessageStore/SmsInterceptStore.db";
    let config = "Users/調査 用/AppData/Roaming/Signal/config.json";
    let logins = "Users/Alice/AppData/Roaming/Thunderbird/Profiles/one/logins.json";
    let keys = "Users/Alice/AppData/Roaming/Thunderbird/Profiles/one/key4.db";
    let prefs = "Users/Alice/AppData/Roaming/Thunderbird/Profiles/one/prefs.js";
    for name in [
        teams,
        mailbox,
        chat,
        media,
        sms,
        logins,
        keys,
        prefs,
        config,
        "Users/Alice/AppData/Roaming/Signal/config.json.bak",
        "Users/Alice/AppData/Roaming/Signal/other.json",
        "Users/Alice/AppData/Roaming/Signal/sql/db.sqlite.bak",
        "Users/Alice/AppData/Roaming/Telegram Desktop/tdata/other",
        "Users/Alice/Documents/ZoomBackup/recording.mp4",
        "Users/Alice/AppData/Local/Packages/Other/LocalState/shared/transfers/item",
    ] {
        let p = volume.join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"1").unwrap();
    }
    let preview = |extra: &[&str]| preview_one_byte_files(&volume, &dest, extra);
    let normal = preview(&[]);
    assert_eq!(normal.len(), 2);
    assert_eq!(normal[Path::new(mailbox)], ["windows.outlook"]);
    assert_eq!(normal[Path::new(teams)], ["windows.collaboration"]);
    assert_eq!(normal, preview(&["--dpapi"]));
    let activity = preview(&["--comms"]);
    assert_eq!(activity.len(), 6);
    assert_eq!(activity[Path::new(config)], ["windows.comms.signal"]);
    assert_eq!(activity[Path::new(prefs)], ["windows.comms.thunderbird"]);
    assert_eq!(
        activity[Path::new(teams)],
        ["windows.collaboration", "windows.comms.teams"]
    );
    assert_eq!(activity[Path::new(chat)], ["windows.comms.signal"]);
    assert_eq!(activity[Path::new(sms)], ["windows.comms.sms-router"]);
    let content = preview(&["--comms-content"]);
    assert_eq!(content.len(), 3);
    assert!(!content.contains_key(Path::new(config)));
    assert_eq!(
        content[Path::new(mailbox)],
        ["windows.outlook", "windows.comms-content.outlook"]
    );
    assert_eq!(content[Path::new(media)], ["windows.comms-content.signal"]);
    let narrow = preview(&["-a", "windows.comms.signal"]);
    assert_eq!(narrow.len(), 2);
    assert!(narrow.contains_key(Path::new(chat)));
    assert!(narrow.contains_key(Path::new(config)));
    let both = preview(&["-a", "windows.comms", "-a", "windows.comms-content"]);
    assert_eq!(both.len(), 7);
    let bundles = preview(&[
        "--ai",
        "--apps",
        "--app-content",
        "--dpapi",
        "--comms",
        "--comms-content",
    ]);
    let full = preview(&["-a", "windows.thunderbird"]);
    assert_eq!(full.len(), 3);
    for file in [logins, keys] {
        assert!(!both.contains_key(Path::new(file)));
        assert!(!bundles.contains_key(Path::new(file)));
        assert_eq!(full[Path::new(file)], ["windows.thunderbird"]);
    }
    assert_eq!(both[Path::new(teams)], ["windows.comms.teams"]);
    assert_eq!(
        both,
        preview(&["-a", "windows.comms", "--comms-content", "--comms"])
    );
}

#[test]
fn app_bundles_are_independent_additive_and_never_duplicate_legacy_files() {
    let tmp = tempfile::tempdir().unwrap();
    let volume = tmp.path().join("volume");
    let dest = tmp.path().join("plan");
    let history = "Users/Alice/AppData/Roaming/Code/User/History/abc/item.rs";
    let db = "Users/Alice/AppData/Roaming/TeraCopy/History/job.db-wal";
    let log = "ProgramData/NetBird/client.log";
    let content = "Users/Bob/Documents/My SugarSync/Folder/test.txt";
    let backup = "Users/Bob/AppData/Roaming/Notepad++/backup/unsaved";
    let hive = "Users/Bob/NTUSER.DAT";
    for p in [
        history,
        db,
        log,
        content,
        backup,
        hive,
        "Users/Bob/Documents/Other/test.txt",
        "Users/Bob/AppData/Roaming/Code/Network/Cookies",
        "Users/Bob/AppData/Roaming/TeraCopy/History/job.db.notes",
        "ProgramData/NetBird/config.json",
        "ProgramData/docker/windowsfilter/layer/document.bin",
        "var/lib/kubelet/pods/project/volume/data.bin",
    ] {
        let path = volume.join(p);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"1").unwrap();
    }
    let preview = |extra: &[&str]| preview_one_byte_files(&volume, &dest, extra);
    let ordinary = preview(&[]);
    assert_eq!(ordinary.len(), 2);
    assert_eq!(ordinary[Path::new(history)], ["windows.developer"]);
    assert_eq!(ordinary[Path::new(hive)], ["windows.registry.profiles"]);
    let activity = preview(&["--apps"]);
    assert_eq!(activity.len(), 4);
    assert_eq!(
        activity[Path::new(history)],
        ["windows.developer", "windows.apps.vscode"]
    );
    assert_eq!(activity[Path::new(db)], ["windows.apps.teracopy"]);
    assert_eq!(activity[Path::new(log)], ["windows.apps.netbird"]);
    let bulk = preview(&["--app-content"]);
    assert_eq!(bulk.len(), 4);
    assert_eq!(bulk[Path::new(content)], ["windows.app-content.sugarsync"]);
    assert_eq!(
        bulk[Path::new(backup)],
        ["windows.app-content.notepad-plus-plus"]
    );
    assert_eq!(preview(&["--apps", "--app-content"]).len(), 6);
    assert_eq!(preview(&["-a", "windows.apps.teracopy"]).len(), 1);
    let explicit = preview(&["-a", "windows.apps", "-a", "windows.app-content"]);
    assert_eq!(explicit.len(), 5);
    assert!(!explicit.contains_key(Path::new(hive)));
    assert_eq!(
        explicit,
        preview(&[
            "-a",
            "windows.apps",
            "--apps",
            "--app-content",
            "-a",
            "windows.apps.vlc"
        ])
    );
    let path = tmp.path().join("other.yaml");
    fs::write(&path, "SchemaVersion: 1\nArtifacts:\n - {Id: other, Name: Other, Category: Other, Patterns: ['Other/**']}\n").unwrap();
    for flag in [
        "--apps",
        "--app-content",
        "--comms",
        "--comms-content",
        "--browser-activity",
        "--browser-content",
        "--browser-profiles",
        "--server-logs",
        "--server-content",
        "--software",
        "--software-content",
        "--appx-packages",
        "--storage",
        "--storage-content",
        "--wsl",
        "--vss-store-files",
        "--security-logs",
        "--security-content",
        "--network-logs",
        "--network-profiles",
        "--print-jobs",
        "--mobile-backups",
        "--remote-logs",
        "--remote-profiles",
        "--remote-content",
        "--remote-binaries",
        "--system-logs",
        "--system-traces",
        "--wer-content",
        "--account-logs",
        "--account-profiles",
        "--account-history",
        "--startup-files",
        "--startup-binaries",
        "--driver-files",
        "--wmi-backups",
        "--file-activity",
        "--transfer-history",
        "--file-content",
        "--sync-content",
        "--execution-traces",
        "--command-history",
        "--command-output",
        "--clipboard",
    ] {
        let out = run(&[
            "collect-test",
            "-X",
            "-d",
            arg(&volume),
            "-o",
            arg(&dest),
            flag,
            "-C",
            arg(&path),
        ]);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains(&format!("{flag} requires")));
    }
}

#[test]
fn ai_selection_is_additive_or_targeted_and_keeps_shared_files_once() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    let codex = "Users/Alice/.CODEX/sessions/2026/12/rollout.jsonl";
    let gemini = "Users/調査 用/.gemini/tmp/project/chats/one.json";
    let cursor = "ProgramData/Cursor/hooks.json";
    let hive = "Users/Alice/NTUSER.DAT";
    let settings = "Users/Alice/AppData/Local/Packages/OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0/Settings/settings.dat";
    // A legacy workspace can have serialized chats only in its state database.
    let vscode = [
        "Users/Alice/AppData/Roaming/Code/User/workspaceStorage/abc/state.vscdb",
        "Users/Alice/AppData/Roaming/Code/User/workspaceStorage/abc/state.vscdb-wal",
        "Users/Alice/AppData/Roaming/Code/User/workspaceStorage/abc/workspace.json",
        "Users/Alice/AppData/Roaming/Code/User/globalStorage/state.vscdb.backup",
        "Users/Alice/AppData/Roaming/Code - Insiders/User/profiles/named/globalStorage/STATE.VSCDB",
    ];
    for path in [
        codex,
        gemini,
        cursor,
        hive,
        settings,
        "Users/Alice/other/random.txt",
        "Users/Alice/AppData/Roaming/Code/User/workspaceStorage/abc/state.vscdb.notes",
    ]
    .into_iter()
    .chain(vscode)
    {
        let dest = source.join(path);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(dest, b"sample").unwrap();
    }
    let preview = |extra: &[&str]| {
        let output = temp.path().join("preview");
        let mut args = vec![
            "collect-test",
            "-X",
            "-P",
            "-d",
            arg(&source),
            "-o",
            arg(&output),
            "-c",
            "TEST",
        ];
        args.extend(extra);
        let out = run(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let plan: kumade::model::Plan =
            serde_json::from_slice(&fs::read(output.join("Plan.json")).unwrap()).unwrap();
        let mut paths = std::collections::BTreeMap::new();
        for file in plan.files {
            assert!(paths.insert(file.relative_path, file.artifacts).is_none());
        }
        assert_eq!(plan.known_bytes, paths.len() as u64 * 6);
        paths
    };
    let ordinary = preview(&[]);
    assert_eq!(ordinary.len(), 3);
    assert_eq!(ordinary[Path::new(codex)], ["windows.developer"]);
    assert_eq!(ordinary[Path::new(hive)], ["windows.registry.profiles"]);
    assert_eq!(ordinary[Path::new(settings)], ["windows.registry.packages"]);

    let added = preview(&["--ai"]);
    assert_eq!(added.len(), 5 + vscode.len());
    assert_eq!(
        added[Path::new(codex)],
        ["windows.developer", "windows.ai.codex"]
    );
    assert_eq!(
        added[Path::new(settings)],
        ["windows.registry.packages", "windows.ai.chatgpt"]
    );
    assert_eq!(added[Path::new(gemini)], ["windows.ai.gemini"]);
    assert_eq!(added[Path::new(cursor)], ["windows.ai.cursor"]);

    let bundle = preview(&["-a", "windows.ai"]);
    assert_eq!(bundle.len(), 4 + vscode.len());
    assert!(!bundle.contains_key(Path::new(hive)));
    assert_eq!(
        bundle,
        preview(&["--ai", "-a", "windows.ai.cursor", "-a", "windows.ai"])
    );
    let editor = preview(&["-a", "windows.ai.vscode"]);
    assert_eq!(editor.len(), vscode.len());
    for path in vscode {
        assert_eq!(editor[Path::new(path)], ["windows.ai.vscode"]);
        assert_eq!(added[Path::new(path)], editor[Path::new(path)]);
    }
    assert!(preview(&["-a", "windows.ai.copilot"]).is_empty());
    let only = preview(&["-a", "windows.ai.gemini"]);
    assert_eq!(only.len(), 1);
    assert!(only.contains_key(Path::new(gemini)));
    assert_eq!(
        preview(&["-a", "windows.registry.profiles", "--ai"]).len(),
        5 + vscode.len()
    );

    let catalog = temp.path().join("custom.yaml");
    fs::write(&catalog, "SchemaVersion: 1\nArtifacts:\n - {Id: other, Name: Other, Category: Other, Patterns: ['Other/**']}\n").unwrap();
    let out = run(&[
        "collect-test",
        "-X",
        "-d",
        arg(&source),
        "-o",
        arg(&temp.path().join("bad")),
        "--ai",
        "-C",
        arg(&catalog),
    ]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--ai requires AI assistant definitions")
    );
}

#[test]
fn dpapi_planning_respects_opt_in_and_explicit_exclusions() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    let protect = Path::new("Users/analyst/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/key");
    let registry = Path::new("Users/analyst/NTUSER.DAT");
    for path in [protect, registry] {
        fs::create_dir_all(source.join(path).parent().unwrap()).unwrap();
        fs::write(source.join(path), b"fixture").unwrap();
    }
    let plan = |name: &str, extra: &[&str]| {
        let output = temp.path().join(name);
        let mut args = vec![
            "collect-test",
            "--allow-same-volume-output",
            "-d",
            arg(&source),
            "-o",
            arg(&output),
            "--computer",
            "HOST01",
        ];
        args.extend(extra);
        let out = run(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let plan: kumade::model::Plan =
            serde_json::from_slice(&fs::read(output.join("Plan.json")).unwrap()).unwrap();
        let has = |path: &Path| {
            plan.files
                .iter()
                .any(|f| f.relative_path.ends_with(path) || f.source_path.ends_with(path))
        };
        (has(protect), has(registry))
    };
    assert_eq!(plan("default", &[]), (false, true));
    assert_eq!(plan("short", &["-k"]), (true, true));
    assert_eq!(plan("long", &["--dpapi"]), (true, true));
    // Both fixtures are sensitive. Only one belongs to Accounts.DPAPI.
    assert_eq!(plan("all", &["-A"]), (true, true));
    assert_eq!(
        plan("excluded", &["-A", "--exclude-category", "Accounts.DPAPI"]),
        (false, true)
    );
    assert_eq!(
        plan("sensitive", &["-A", "--exclude-sensitivity", "Sensitive"]),
        (false, false)
    );
    // An explicit scope stays narrow. --dpapi only adds the DPAPI family to it.
    assert_eq!(
        plan("narrow", &["-a", "windows.prefetch", "--dpapi"]),
        (true, false)
    );
    let catalog = temp.path().join("catalog.yaml");
    fs::write(
        &catalog,
        "SchemaVersion: 1\nArtifacts:\n - {Id: windows.prefetch, Name: Prefetch, Category: Core, Patterns: ['Windows/Prefetch/*']}\n",
    )
    .unwrap();
    let out = run(&[
        "collect-test",
        "--allow-same-volume-output",
        "-d",
        arg(&source),
        "-o",
        arg(&temp.path().join("custom")),
        "--catalog",
        arg(&catalog),
        "--dpapi",
    ]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--dpapi requires the windows.dpapi family")
    );
}

#[test]
fn dpapi_plans_every_file_juntei_parse_dpapi_reads() {
    // Synthetic names in the layouts Windows uses. No real key material.
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    let key = "992d432a-b92a-4d07-a632-2dc2617e7d6f";
    let vault = "4BF4C442-9B8A-41A0-B380-DD4A704DDB28";
    let user = "Users/analyst/AppData";
    let wanted = [
        format!("{user}/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-1001/{key}"),
        format!("{user}/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-1001/Preferred"),
        format!("{user}/Roaming/Microsoft/Protect/CREDHIST"),
        format!("{user}/Roaming/Microsoft/Credentials/DFBE70A7E5CC19A398EBF1B96859CE5D"),
        format!("{user}/Local/Microsoft/Credentials/7504A53D0751D8117D90C05765D711E8"),
        format!("{user}/Local/Microsoft/Vault/{vault}/Policy.vpol"),
        format!("{user}/Local/Microsoft/Vault/{vault}/3CCD5499-87A8-4B10-A215-608888DD3B55.vsch"),
        format!("{user}/Roaming/Microsoft/Vault/{vault}/0D3A0E2C-6E76-4A5B-9C3B-3E2A1B9C7D11.vcrd"),
        format!("{user}/Local/Google/Chrome/User Data/Local State"),
        format!("{user}/Local/Microsoft/Edge/User Data/Local State"),
        format!("{user}/Local/BraveSoftware/Brave-Browser/User Data/Local State"),
        format!("{user}/Local/Vivaldi/User Data/Local State"),
        format!("{user}/Local/Maxthon/Application/User Data/Local State"),
        format!("{user}/Roaming/Opera Software/Opera Stable/Local State"),
        format!("{user}/Roaming/Example Electron App/Local State"),
        format!("{user}/Roaming/Fenrir Inc/Sleipnir5/setting/modules/ChromiumViewer/Local State"),
        format!(
            "{user}/Local/Packages/TheBrowserCompany.Arc_ttt1ap7aakyb4/LocalCache/Local/Arc/User Data/Local State"
        ),
        format!("Windows/System32/Microsoft/Protect/S-1-5-18/{key}"),
        format!("Windows/System32/Microsoft/Protect/S-1-5-18/User/{key}"),
        "Windows/System32/Microsoft/Protect/S-1-5-18/User/Preferred".into(),
        "Windows/System32/config/systemprofile/AppData/Local/Microsoft/Credentials/AB12CD34EF56AB12CD34EF56AB12CD34".into(),
        format!("Windows/System32/config/systemprofile/AppData/Local/Microsoft/Vault/{vault}/Policy.vpol"),
        format!("Windows/ServiceProfiles/LocalService/AppData/Roaming/Microsoft/Protect/S-1-5-19/{key}"),
        format!("Windows/ServiceProfiles/NetworkService/AppData/Roaming/Microsoft/Protect/S-1-5-20/{key}"),
        "Windows/ServiceProfiles/NetworkService/AppData/Local/Microsoft/Credentials/0123456789ABCDEF0123456789ABCDEF".into(),
        format!("ProgramData/Microsoft/Vault/{vault}/Policy.vpol"),
    ];
    let unwanted = [
        // Browser stores and Store-app LocalState folders are not DPAPI keys.
        format!("{user}/Local/Google/Chrome/User Data/Default/Login Data"),
        format!("{user}/Local/Google/Chrome/User Data/Default/Network/Cookies"),
        format!("{user}/Local/Packages/Example.App_8wekyb3d8bbwe/LocalState/settings.dat"),
        format!("{user}/Local/Example/Deep/Folder/Local State"),
    ];
    // SYSTEM comes from the same definition as SECURITY. A synthetic SYSTEM
    // hive would fail the NTDS path lookup, so the fixture leaves it out.
    let standard = [
        "Windows/System32/config/SECURITY",
        "ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{11111111-2222-3333-4444-555555555555}/{66666666-7777-8888-9999-000000000000}.xml",
    ];
    for path in wanted
        .iter()
        .chain(&unwanted)
        .map(String::as_str)
        .chain(standard)
    {
        let path = source.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"fixture").unwrap();
    }
    let plan = |name: &str, extra: &[&str]| {
        let output = temp.path().join(name);
        let mut args = vec![
            "collect-test",
            "--allow-same-volume-output",
            "-d",
            arg(&source),
            "-o",
            arg(&output),
            "--computer",
            "HOST01",
        ];
        args.extend(extra);
        let out = run(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let plan: kumade::model::Plan =
            serde_json::from_slice(&fs::read(output.join("Plan.json")).unwrap()).unwrap();
        plan.files
    };
    let has = |files: &[kumade::model::PlannedFile], path: &str| {
        files
            .iter()
            .any(|f| f.source_path.ends_with(path) || f.relative_path.ends_with(path))
    };

    let narrow = plan("narrow", &["-a", "windows.prefetch", "--dpapi"]);
    for path in &wanted {
        assert!(has(&narrow, path), "not planned: {path}");
    }
    for path in &unwanted {
        assert!(!has(&narrow, path), "planned: {path}");
    }
    assert_eq!(narrow.len(), wanted.len());
    assert!(
        narrow
            .iter()
            .all(|f| f.artifacts.iter().any(|a| a == "windows.dpapi"))
    );
    // The standard collection adds the hives that hold DPAPI_SYSTEM and the
    // WLAN profiles. Without -k, it leaves the DPAPI files out.
    let with_k = plan("standard-k", &["-k"]);
    let without = plan("standard", &[]);
    for path in standard {
        assert!(has(&with_k, path), "not planned with -k: {path}");
        assert!(has(&without, path), "not planned: {path}");
    }
    for path in &wanted {
        assert!(has(&with_k, path), "not planned with -k: {path}");
        assert!(!has(&without, path), "planned without -k: {path}");
    }
}

#[test]
fn cli_can_plan_collect_and_verify_offline() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    fs::create_dir_all(source.join("Windows/Prefetch")).unwrap();
    fs::write(source.join("Windows/Prefetch/EXAMPLE.pf"), b"fixture").unwrap();
    let planned = temp.path().join("planned");
    let out = run(&[
        "collect-test",
        "--allow-same-volume-output",
        "-d",
        arg(&source),
        "-o",
        arg(&planned),
        "--computer",
        "HOST01",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(planned.join("Plan.json").exists());
    let output = temp.path().join("results");
    let out = run(&[
        "--allow-same-volume-output",
        "-d",
        arg(&source),
        "-o",
        arg(&output),
        "--computer",
        "HOST01",
        "--reserve-mib",
        "0",
        "--no-wizard",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.lines().any(|line| line == "Completeness: Complete"));
    let seconds = stdout
        .lines()
        .find_map(|line| line.strip_prefix("Elapsed: "))
        .unwrap();
    assert!(
        seconds.strip_suffix('s').unwrap().parse::<u64>().is_ok(),
        "{seconds}"
    );
    let root = fs::read_dir(output)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let verified = run(&["verify", arg(&root)]);
    assert!(verified.status.success());
    assert!(
        String::from_utf8(verified.stdout)
            .unwrap()
            .lines()
            .any(|line| line == "Acquisition completeness: Complete")
    );
}

#[test]
fn collect_test_lists_every_source_and_family_and_counts_shared_files_once() {
    let temp = tempfile::tempdir().unwrap();
    let c = temp.path().join("C");
    let d = temp.path().join("D");
    fs::create_dir_all(&c).unwrap();
    fs::create_dir_all(&d).unwrap();
    fs::write(c.join("example.one"), b"test").unwrap();
    fs::write(d.join("bigger.two"), b"larger").unwrap();
    let catalog = temp.path().join("catalog.yaml");
    fs::write(
        &catalog,
        "SchemaVersion: 1
Artifacts:
  - { Id: one, Name: First, Category: File, Patterns: ['*.one'] }
  - { Id: two, Name: Second, Category: File, Patterns: ['*.one', '*.two'] }
  - { Id: three, Name: Third, Category: File, Patterns: ['*.three'] }
  - { Id: four, Name: Fourth, Category: File, Patterns: ['*.one'] }
",
    )
    .unwrap();
    let output = temp.path().join("plans");
    let args = [
        "collect-test",
        "--allow-same-volume-output",
        "-d",
        arg(&c),
        "-d",
        arg(&d),
        "--computer",
        "HOST",
        "--catalog",
        arg(&catalog),
        "-a",
        "one",
        "-a",
        "two",
        "--artifact",
        "three",
        "-o",
        arg(&output),
    ];
    let result = run(&args);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let text = String::from_utf8(result.stdout).unwrap();
    let lines: Vec<_> = text.lines().collect();
    for expected in [
        "Sources: 2",
        "Artifacts: 8",
        "Live acquisitions: 5",
        "Planned files/streams: 2",
        "Known bytes: 10 B",
    ] {
        assert!(lines.contains(&expected), "{text}");
    }
    let rows: Vec<_> = lines
        .iter()
        .copied()
        .filter(|line| line.starts_with(" - "))
        .collect();
    assert_eq!(rows.len(), 15);
    assert!(rows[0].starts_with(" - D ( 6 B / 1 file/stream ) | HOST |"));
    assert!(rows[1].starts_with(" - C ( 4 B / 1 file/stream ) | HOST |"));
    assert_eq!(
        &rows[2..10],
        [
            " - Second [two] ( 10 B / 2 files/streams )",
            " - First [one] ( 4 B / 1 file/stream )",
            " - Files that persistence entries start [windows.persistence.files] ( found during collection )",
            " - Third [three] ( no matches )",
            " - Fourth [four] ( excluded ) — enable with -a four or --artifact four",
            " - High-entropy binaries [windows.binaries.high_entropy] ( excluded ) — enable with -e or --high-entropy",
            " - Unsigned EXE candidates [windows.binaries.unsigned_pe] ( excluded ) — enable with -u or --unsigned-pe",
            " - YARA-matched files [windows.files.yara] ( excluded ) — enable with -f or --scan-files",
        ]
    );
    let colored = Command::new(env!("CARGO_BIN_EXE_kumade"))
        .args(args)
        .env_remove("NO_COLOR")
        .env("CLICOLOR_FORCE", "1")
        .output()
        .unwrap();
    assert!(colored.status.success());
    let colored = String::from_utf8(colored.stdout).unwrap();
    for (row, rgb) in rows.iter().zip([
        "0;255;0",
        "0;255;0",
        "0;255;0",
        "0;255;0",
        "80;160;255",
        "255;165;0",
        "255;0;0",
    ]) {
        assert!(
            colored
                .lines()
                .any(|line| line == format!("\x1b[38;2;{rgb}m{row}\x1b[0m"))
        );
    }
    let mut quiet = args.to_vec();
    quiet.push("-q");
    let result = run(&quiet);
    assert!(result.status.success());
    assert!(!String::from_utf8(result.stdout).unwrap().contains(" - "));
}

#[test]
fn collect_test_refreshes_its_plan_and_names_blocked_destinations() {
    let temp = tempfile::tempdir().unwrap();
    let src = temp.path().join("source");
    fs::create_dir_all(src.join("Windows/Prefetch")).unwrap();
    let dst = temp.path().join("plans");
    fs::create_dir(&dst).unwrap();
    let other = dst.join("Notes.txt");
    fs::write(&other, b"analyst notes").unwrap();
    let path = dst.join("Plan.json");
    let args = [
        "collect-test",
        "--allow-same-volume-output",
        "-d",
        arg(&src),
        "-o",
        arg(&dst),
        "--artifact",
        "windows.prefetch",
    ];
    assert!(run(&args).status.success());
    fs::write(src.join("Windows/Prefetch/SECOND.pf"), b"fixture").unwrap();
    let second = run(&args);
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let saved = fs::read(&path).unwrap();
    let plan: kumade::model::Plan = serde_json::from_slice(&saved).unwrap();
    assert_eq!(plan.files.len(), 1);
    assert!(plan.files[0].source_path.ends_with("SECOND.pf"));
    assert_eq!(fs::read(&other).unwrap(), b"analyst notes");
    assert_eq!(fs::read_dir(&dst).unwrap().count(), 2);

    let seal = dst.join("Seal.json");
    fs::write(&seal, b"seal").unwrap();
    let blocked = run(&args);
    assert_eq!(blocked.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("Plan.json"));
    assert_eq!(fs::read(&path).unwrap(), saved);
    fs::remove_file(seal).unwrap();
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    let blocked = run(&args);
    assert_eq!(blocked.status.code(), Some(2));
    let resolved_path = kumade::paths::resolve_future(&dst)
        .unwrap()
        .join("Plan.json");
    let error = String::from_utf8_lossy(&blocked.stderr);
    assert!(error.contains(arg(&resolved_path)), "{error}");
    assert!(path.is_dir());
}
#[test]
fn memory_request_has_nonzero_partial_exit() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    fs::create_dir_all(source.join("Windows/Prefetch")).unwrap();
    fs::write(source.join("Windows/Prefetch/EXAMPLE.pf"), b"fixture").unwrap();
    let output = temp.path().join("results");
    let out = run(&[
        "collect",
        "--allow-same-volume-output",
        "-d",
        arg(&source),
        "-o",
        arg(&output),
        "--memory",
        "--reserve-mib",
        "0",
        "--no-wizard",
    ]);
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn planning_header_precedes_discovery_in_color_and_plain_text() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    fs::create_dir(&source).unwrap();
    for color in [true, false] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kumade"));
        cmd.env("CLICOLOR_FORCE", "1");
        if color {
            cmd.env_remove("NO_COLOR");
        } else {
            cmd.env("NO_COLOR", "1");
        }
        let output = cmd
            .args([
                "collect-test",
                "--allow-same-volume-output",
                "-d",
                arg(&source),
                "-o",
                arg(&temp.path().join("plan")),
                "--computer",
                "HOST01",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains("Discovering artifacts…"));
        assert_eq!(
            stdout.contains("\x1b[38;2;255;255;255mDiscovering artifacts…\x1b[0m"),
            color
        );
        let plain = console::strip_ansi_codes(&stdout);
        assert!(plain.contains("Timezone: UTC\nHostname: HOST01\nHard drive size: Unavailable (original source volume usage is unknown)\n\nDiscovering artifacts…"));
    }
}

#[test]
fn runtime_errors_use_red_on_stderr_with_a_blank_line_before_and_after() {
    let bin = env!("CARGO_BIN_EXE_kumade");
    for color in [true, false] {
        let mut cmd = Command::new(bin);
        cmd.env("CLICOLOR_FORCE", "1");
        if color {
            cmd.env_remove("NO_COLOR");
        } else {
            cmd.env("NO_COLOR", "1");
        }
        let output = cmd
            .args(["collect-test", "-o", ".", "--threads", "0"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(stderr.starts_with("\n\x1b[38;2;255;0;0mError:"), color);
        assert_eq!(stderr.contains('\x1b'), color);
        let stderr = console::strip_ansi_codes(&stderr);
        assert!(stderr.starts_with("\nError: --threads"), "{stderr:?}");
        assert!(stderr.ends_with("\n\n"), "{stderr:?}");
    }
}

#[test]
fn requested_terminal_colors_do_not_change_redirected_or_no_color_output() {
    let output = Command::new(env!("CARGO_BIN_EXE_kumade"))
        .arg("check-support")
        .env("CLICOLOR_FORCE", "1")
        .env_remove("NO_COLOR")
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("\x1b[38;2;0;255;0mVersion:\x1b[0m \x1b[38;2;255;255;255m"));
    let output = Command::new(env!("CARGO_BIN_EXE_kumade"))
        .arg("check-support")
        .env("CLICOLOR_FORCE", "1")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains('\x1b'));
    assert!(text.contains("by Yamato Security"));
    let output = Command::new(env!("CARGO_BIN_EXE_kumade"))
        .arg("check-support")
        .env_remove("CLICOLOR_FORCE")
        .env_remove("NO_COLOR")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(!String::from_utf8(output.stdout).unwrap().contains('\x1b'));
}

#[test]
fn support_colors_every_unavailable_value_and_keeps_the_plain_text_readable() {
    let bin = env!("CARGO_BIN_EXE_kumade");
    let plain = Command::new(bin)
        .arg("check-support")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let colored = Command::new(bin)
        .arg("check-support")
        .env_remove("NO_COLOR")
        .env("CLICOLOR_FORCE", "1")
        .output()
        .unwrap();
    assert!(plain.status.success() && colored.status.success());
    let plain = String::from_utf8(plain.stdout).unwrap();
    let colored = String::from_utf8(colored.stdout).unwrap();
    assert!(!plain.contains('\x1b'));
    assert_eq!(console::strip_ansi_codes(&colored), plain);
    for line in plain.lines() {
        if let Some((label, value)) = line.split_once(": ") {
            let line = colored
                .lines()
                .find(|text| console::strip_ansi_codes(text).starts_with(&format!("{label}: ")))
                .unwrap();
            let should_be_red = label == "Coverage warning"
                || value.starts_with("Not available (")
                || value.starts_with("Unknown (")
                || (label == "Bundled YARA Forge"
                    && value == "None; use a local ZIP or download rules");
            assert_eq!(
                line.contains("\x1b[38;2;255;0;0m"),
                should_be_red,
                "{label}"
            );
            if should_be_red {
                assert!(
                    line.ends_with(&format!("\x1b[38;2;255;0;0m{value}\x1b[0m")),
                    "{label}"
                );
            }
        }
    }
}

#[test]
fn version_remains_a_single_machine_readable_line() {
    let output = run(&["--version"]);
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        concat!("kumade ", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn vhdx_options_reject_ambiguous_destinations_and_invalid_capacity() {
    for args in [
        vec!["--vhdx", "evidence.vhdx", "-o", "output"],
        vec!["--vhdx-size-gib", "1"],
        vec!["--vhdx", "evidence.vhdx", "--vhdx-size-gib", "0"],
        vec!["--vhdx", "evidence.vhdx", "--vhdx-size-gib", "65537"],
        vec!["collect-test", "--vhdx", "evidence.vhdx"],
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn e01_options_reject_conflicts_and_invalid_capacity() {
    for args in [
        vec!["--e01", "case.E01", "-o", "out"],
        vec!["--e01", "case.E01", "--vhdx", "case.vhdx"],
        vec!["--e01-volume-size-gib", "1"],
        vec!["--e01", "case.E01", "--e01-volume-size-gib", "0"],
        vec!["--e01", "case.E01", "--e01-volume-size-gib", "65537"],
        vec!["collect-test", "--e01", "case.E01"],
    ] {
        assert_eq!(run(&args).status.code(), Some(2), "{args:?}");
    }
}

#[cfg(not(windows))]
#[test]
fn e01_collection_requires_windows() {
    let result = run(&["--e01", "case.E01"]);
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("E01 collection requires Windows"));
}

#[cfg(not(windows))]
#[test]
fn vhdx_is_explicitly_unsupported_on_other_platforms() {
    for args in [vec!["--vhdx", "evidence.vhdx"], vec!["--vhdx"]] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("VHDX creation requires Windows"));
    }
}

#[test]
fn offline_source_directories_cannot_shadow_collection_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("LiveInfo");
    fs::create_dir_all(source.join("Windows/Prefetch")).unwrap();
    fs::write(source.join("Windows/Prefetch/EXAMPLE.pf"), b"fixture").unwrap();
    let output = temp.path().join("results");
    let out = run(&[
        "--allow-same-volume-output",
        "-d",
        arg(&source),
        "-o",
        arg(&output),
        "--computer",
        "HOST01",
        "--reserve-mib",
        "0",
        "--no-wizard",
        "-q",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let root = fs::read_dir(&output)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(
        root.join("LiveInfo-1/Windows/Prefetch/EXAMPLE.pf")
            .is_file()
    );
    assert!(!root.join("LiveInfo").exists());
    assert!(run(&["verify", arg(&root)]).status.success());
}

#[test]
fn forensic_copy_help_and_required_arguments() {
    let help = run(&["forensic-copy", "--help"]);
    assert!(help.status.success());
    let text = String::from_utf8(help.stdout).unwrap();
    assert!(text.contains(if cfg!(target_os = "linux") {
        "--source <PARTITION>"
    } else {
        "--source <VOLUME>"
    }));
    assert!(text.contains("--output <DIR>"));
    assert!(text.contains("external physical drive"));
    assert!(text.contains("--sftp <HOST>"));
    assert!(!text.contains("--sftp-staging-dir"));
    for args in [
        vec!["forensic-copy", "-s", "C:"],
        vec![
            "forensic-copy",
            "-s",
            "C:",
            "-o",
            "local",
            "--sftp",
            "remote",
        ],
        vec![
            "forensic-copy",
            "-s",
            "C:",
            "-o",
            "local",
            "--sftp-user",
            "test",
        ],
        vec![
            "forensic-copy",
            "-s",
            "C:",
            "--sftp",
            "remote",
            "--reserve-mib",
            "10",
        ],
        vec!["forensic-copy", "-o", "E:\\Evidence"],
    ] {
        assert_eq!(run(&args).status.code(), Some(2));
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
#[test]
fn forensic_copy_rejects_unsupported_hosts_without_creating_output() {
    let temp = tempfile::tempdir().unwrap();
    let output = temp.path().join("not-created");
    let result = run(&["forensic-copy", "-s", "C:", "-o", arg(&output)]);
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("requires elevated Windows"));
    assert!(!output.exists());
}

#[test]
fn vss_flags_reject_offline_plans_and_invalid_timeouts_without_writing() {
    let temp = tempfile::tempdir().unwrap();
    let output = temp.path().join("no-output");
    for extra in [
        vec!["collect-test", "--create-vss-snapshot"],
        vec!["collect", "--create-vss-snapshot", "-d", "offline"],
        vec!["collect", "--vss-timeout", "30"],
        vec!["collect", "--create-vss-snapshot", "--vss-timeout", "0"],
        vec!["collect", "--volume", "C:", "-d", "offline"],
    ] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kumade"));
        cmd.args(&extra).arg("-o").arg(&output);
        let result = cmd.output().unwrap();
        assert!(!result.status.success(), "{extra:?}");
        assert!(!output.exists());
    }
    let help = run(&["collect", "--help"]);
    let text = String::from_utf8(help.stdout).unwrap();
    assert_eq!(
        text.contains("--create-vss-snapshot"),
        !cfg!(target_os = "linux")
    );
    assert_eq!(text.contains("--volume"), !cfg!(target_os = "linux"));
    let help = run(&["forensic-copy", "--help"]);
    assert_eq!(
        String::from_utf8(help.stdout)
            .unwrap()
            .contains("--create-vss-snapshot"),
        !cfg!(target_os = "linux")
    );
}

#[test]
fn offline_memory_never_runs_a_provider_on_the_analyst_host() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    fs::create_dir_all(source.join("Windows/Prefetch")).unwrap();
    fs::write(source.join("Windows/Prefetch/EXAMPLE.pf"), b"fixture").unwrap();
    let output = temp.path().join("results");
    let out = run(&[
        "collect",
        "--allow-same-volume-output",
        "-d",
        arg(&source),
        "-o",
        arg(&output),
        "--memory",
        "--dumpit",
        "DO-NOT-RUN.exe",
        "--reserve-mib",
        "0",
        "--no-wizard",
    ]);
    assert_eq!(out.status.code(), Some(3));
    let root = fs::read_dir(&output)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let data = fs::read_to_string(root.join(kumade::paths::record("Manifest.jsonl"))).unwrap();
    let first: serde_json::Value = serde_json::from_str(data.lines().next().unwrap()).unwrap();
    assert_eq!(first["Status"], "Failed");
    assert!(
        first["Reason"]
            .as_str()
            .unwrap()
            .contains("analyst computer")
    );
    assert!(!root.join("Memory/Memory.dmp").exists());
}

#[test]
fn explicit_volatile_staging_cannot_write_inside_offline_evidence() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    fs::create_dir_all(source.join("Windows/Prefetch")).unwrap();
    let output = temp.path().join("results");
    let out = run(&[
        "collect",
        "--allow-same-volume-output",
        "-d",
        arg(&source),
        "-o",
        arg(&output),
        "--memory",
        "--memory-staging-dir",
        arg(&source.join("forbidden")),
        "--no-wizard",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!source.join("forbidden").exists());
}

#[test]
fn planning_reports_the_requested_ram_filename_in_console_json_and_csv() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    fs::create_dir_all(source.join("Windows")).unwrap();
    let out = temp.path().join("preview");
    for (flags, expected) in [
        (vec![], None),
        (vec!["-m"], Some("Memory.dmp")),
        (vec!["-m", "--memory-compress"], Some("Memory.zdmp")),
    ] {
        for format in ["json", "csv"] {
            let mut args = vec![
                "collect-test",
                "--allow-same-volume-output",
                "-d",
                arg(&source),
                "-o",
                arg(&out),
                "--plan-format",
                format,
                "--artifact",
                "windows.prefetch",
            ];
            args.extend(&flags);
            let result = run(&args);
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let console = String::from_utf8(result.stdout).unwrap();
            for filename in ["Memory.dmp", "Memory.zdmp"] {
                assert_eq!(console.contains(filename), expected == Some(filename));
            }
            if format == "json" {
                let mut plan: serde_json::Value =
                    serde_json::from_reader(fs::File::open(out.join("Plan.json")).unwrap())
                        .unwrap();
                assert_eq!(plan["MemoryRequested"], expected.is_some());
                assert_eq!(
                    plan["LiveAcquisition"]["MemoryOutputFile"].as_str(),
                    expected
                );
                // An older plan is still readable when the setting was never recorded.
                plan["LiveAcquisition"]
                    .as_object_mut()
                    .unwrap()
                    .remove("MemoryOutputFile");
                let old: kumade::model::Plan = serde_json::from_value(plan).unwrap();
                assert!(old.live_acquisition.unwrap().memory_output_file.is_none());
            } else {
                let mut table = csv::Reader::from_path(out.join("Plan-Summary.csv")).unwrap();
                let summary: std::collections::HashMap<String, String> =
                    table.deserialize().next().unwrap().unwrap();
                assert_eq!(summary["MemoryOutputFile"], expected.unwrap_or(""));
            }
        }
    }
}

#[test]
fn csv_preview_exports_files_coverage_and_live_choices_and_can_be_refreshed() {
    let temp = tempfile::tempdir().unwrap();
    let src = temp.path().join("C");
    let out = temp.path().join("preview");
    let dest = temp.path().join("collection");
    let prefetch = src.join("Windows/Prefetch");
    fs::create_dir_all(&prefetch).unwrap();
    let file = prefetch.join("日本語,zero.pf");
    fs::write(&file, []).unwrap();

    let preview = || {
        run(&[
            "collect-test",
            "--allow-same-volume-output",
            "-d",
            arg(&src),
            "-o",
            arg(&out),
            "--artifact",
            "windows.prefetch",
            "--plan-format",
            "csv",
            "-m",
        ])
    };
    let result = preview();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("Plan-Files.csv"));
    assert!(!out.join("Plan.json").exists());
    assert_eq!(fs::read_dir(&out).unwrap().count(), 5);
    let read = |name: &str| {
        let mut table = csv::Reader::from_path(out.join(name)).unwrap();
        let headers = table.headers().unwrap().clone();
        let rows: Vec<std::collections::HashMap<String, String>> =
            table.deserialize().collect::<Result<_, _>>().unwrap();
        (headers, rows)
    };
    let (_, files) = read("Plan-Files.csv");
    assert_eq!(files.len(), 1);
    assert_eq!(
        Path::new(&files[0]["SourcePath"]).file_name().unwrap(),
        "日本語,zero.pf"
    );
    assert_eq!(files[0]["SizeBytes"], "0");
    assert_eq!(files[0]["Artifacts"], "windows.prefetch");
    let (_, sources) = read("Sources.csv");
    assert_eq!(sources[0]["SourceId"], files[0]["SourceId"]);
    assert_eq!(sources[0]["Live"], "false");
    assert_eq!(sources[0]["SnapshotId"], "");
    let (_, summary) = read("Plan-Summary.csv");
    assert_eq!(summary[0]["MemoryRequested"], "true");
    assert_eq!(summary[0]["PairedPagefiles"], "true");
    assert_eq!(summary[0]["LiveSource"], "false");
    let (_, coverage) = read("Coverage.csv");
    assert!(
        coverage
            .iter()
            .any(|r| r["ArtifactId"] == "windows.prefetch" && r["Discovered"] == "1")
    );
    let (headers, issues) = read("DiscoveryIssues.csv");
    assert!(headers.iter().eq(["SourceId", "Path", "Status", "Reason"]));
    assert!(issues.is_empty());
    fs::remove_file(&file).unwrap();
    assert!(preview().status.success());
    assert!(read("Plan-Files.csv").1.is_empty());
    assert_eq!(read("Plan-Summary.csv").1[0]["PlannedFilesStreams"], "0");

    let result = run(&[
        "collect",
        "-w",
        "--allow-same-volume-output",
        "-d",
        arg(&src),
        "-o",
        arg(&dest),
        "--plan-format",
        "csv",
    ]);
    assert!(!result.status.success());
    assert!(!dest.exists());
    let result = run(&[
        "collect",
        "-w",
        "--allow-same-volume-output",
        "-d",
        arg(&src),
        "-o",
        arg(&dest),
        "--reserve-mib",
        "0",
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let root = fs::read_dir(&dest).unwrap().next().unwrap().unwrap().path();
    assert!(root.join(kumade::paths::record("Plan.json")).is_file());
    let saved = fs::read(root.join(kumade::paths::record("Coverage.csv"))).unwrap();
    let blocked = run(&[
        "collect-test",
        "--allow-same-volume-output",
        "-d",
        arg(&src),
        "-o",
        arg(&root),
        "--plan-format",
        "csv",
    ]);
    assert!(!blocked.status.success());
    assert_eq!(
        fs::read(root.join(kumade::paths::record("Coverage.csv"))).unwrap(),
        saved
    );
    assert!(run(&["verify", arg(&root)]).status.success());
}

#[cfg(unix)]
#[test]
fn csv_preview_rolls_back_if_an_existing_report_cannot_be_replaced() {
    let temp = tempfile::tempdir().unwrap();
    let out = temp.path().join("preview");
    let src = temp.path().join("source");
    fs::create_dir_all(&out).unwrap();
    fs::create_dir_all(&src).unwrap();
    let previous = out.join("Plan-Files.csv");
    fs::write(&previous, b"prior discovery").unwrap();
    let note = temp.path().join("analyst-note");
    fs::write(&note, b"keep this note").unwrap();
    std::os::unix::fs::symlink(&note, out.join("Sources.csv")).unwrap();

    let result = run(&[
        "collect-test",
        "--allow-same-volume-output",
        "-d",
        arg(&src),
        "-o",
        arg(&out),
        "--plan-format",
        "csv",
    ]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("Sources.csv"));
    assert_eq!(fs::read(previous).unwrap(), b"prior discovery");
    assert_eq!(
        fs::read(out.join("Sources.csv")).unwrap(),
        b"keep this note"
    );
    assert!(out.join("Sources.csv").is_symlink());
    assert_eq!(fs::read_dir(out).unwrap().count(), 2);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_imaging_needs_a_block_partition_and_refuses_vss_before_writing() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("source");
    fs::write(&src, b"ordinary file").unwrap();
    let dest = tmp.path().join("output");
    for (extra, expected) in [
        (None, "partition block device"),
        (
            Some("--create-vss-snapshot"),
            "VSS snapshots require Windows",
        ),
    ] {
        let mut args = vec!["forensic-copy", "-s", arg(&src), "-o", arg(&dest)];
        args.extend(extra);
        let out = run(&args);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains(expected));
        assert!(!dest.exists());
    }
    let support = run(&["check-support"]);
    assert!(String::from_utf8_lossy(&support.stdout).contains("Partition imaging: forensic-copy"));
}

#[test]
fn background_collects_without_stdout_or_wizard_and_keeps_exit_status() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    fs::create_dir_all(source.join("Windows/Prefetch")).unwrap();
    fs::write(source.join("Windows/Prefetch/EXAMPLE.pf"), b"fixture").unwrap();

    for (name, command, flag, extra, code) in [
        ("plan", Some("collect-test"), "-b", None, 0),
        ("complete", Some("collect"), "--background", None, 0),
        ("shorthand", None, "-b", None, 0),
        ("partial", Some("collect"), "-b", Some("--memory"), 3),
    ] {
        let dest = temp.path().join(name);
        let mut args: Vec<_> = command.into_iter().collect();
        args.extend([
            flag,
            "-T",
            "8",
            "--allow-same-volume-output",
            "-d",
            arg(&source),
            "-o",
            arg(&dest),
            "--reserve-mib",
            "0",
        ]);
        args.extend(extra);
        let out = run(&args);
        assert_eq!(
            out.status.code(),
            Some(code),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty(), "{name}: {:?}", out.stdout);
        if name == "plan" {
            assert!(dest.join("Plan.json").is_file());
        } else {
            let case = fs::read_dir(dest).unwrap().next().unwrap().unwrap().path();
            assert!(case.join(kumade::paths::record("Manifest.jsonl")).is_file());
            let metadata: serde_json::Value = serde_json::from_slice(
                &fs::read(case.join(kumade::paths::record("Run.json"))).unwrap(),
            )
            .unwrap();
            assert_eq!(metadata["LowPriorityRequested"], true);
            assert_eq!(metadata["AcquisitionWorkers"], 2);
            let policies = &metadata["PriorityAdjustments"];
            let warnings = policies["Warnings"].as_array().unwrap();
            for (key, label) in [("CPU", "CPU"), ("IO", "I/O")] {
                if policies[key].is_null() {
                    let warning = warnings
                        .iter()
                        .find(|w| w.as_str().unwrap().contains(label))
                        .expect("a denied priority change must be recorded");
                    assert!(
                        String::from_utf8_lossy(&out.stderr).contains(warning.as_str().unwrap())
                    );
                } else {
                    assert!(policies[key].is_string());
                }
            }
            if code == 0 {
                assert!(run(&["verify", arg(&case)]).status.success());
            }
        }
    }

    let invalid = run(&[
        "collect-test",
        "--background",
        "--allow-same-volume-output",
        "-d",
        arg(&source),
        "-o",
        arg(&source),
    ]);
    assert!(!invalid.status.success());
    assert!(invalid.stdout.is_empty());
    assert!(!invalid.stderr.is_empty());
}

#[test]
fn visible_low_priority_caps_workers_without_changing_normal_or_invalid_limits() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    fs::create_dir_all(source.join("Windows/Prefetch")).unwrap();
    fs::write(source.join("Windows/Prefetch/A.pf"), b"fixture").unwrap();
    for (label, command, args, requested, workers) in [
        ("normal", "collect", &["-w", "-q", "-T4"][..], false, 4),
        (
            "low",
            "collect",
            &["-w", "--low-priority", "-T128"][..],
            true,
            2,
        ),
        (
            "single",
            "collect",
            &["-w", "--low-priority", "-T1"][..],
            true,
            1,
        ),
        (
            "plan",
            "collect-test",
            &["--low-priority", "-T8"][..],
            true,
            2,
        ),
    ] {
        let dest = temp.path().join(label);
        let mut argv = vec![
            command,
            "-X",
            "-d",
            arg(&source),
            "-o",
            arg(&dest),
            "-P",
            "--reserve-mib",
            "0",
        ];
        argv.extend_from_slice(args);
        let out = run(&argv);
        assert!(
            out.status.success(),
            "{label}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let output = String::from_utf8_lossy(&out.stdout);
        if requested {
            assert!(output.contains(&format!("Threads: {workers}")), "{output}");
        }
        if command == "collect" {
            let case = fs::read_dir(dest).unwrap().next().unwrap().unwrap().path();
            let metadata: serde_json::Value = serde_json::from_slice(
                &fs::read(case.join(kumade::paths::record("Run.json"))).unwrap(),
            )
            .unwrap();
            assert_eq!(metadata["LowPriorityRequested"], requested);
            assert_eq!(metadata["AcquisitionWorkers"], workers);
            assert_eq!(metadata.get("PriorityAdjustments").is_some(), requested);
        }
    }
    for count in ["0", "129"] {
        let out = run(&[
            "collect",
            "-b",
            "-T",
            count,
            "-d",
            arg(&source),
            "-o",
            arg(temp.path()),
        ]);
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("--threads must be between 1 and 128")
        );
    }
}

#[test]
fn background_sftp_never_prompts_for_a_password() {
    let args = [
        "--background",
        "--sftp",
        "localhost",
        "--sftp-user",
        "test",
        "--sftp-host-key",
        "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ];
    for command in ["collect", "forensic-copy"] {
        let mut argv = vec![command];
        argv.extend(args);
        if command == "forensic-copy" {
            argv.extend(["--source", "invalid-test-partition"]);
        }
        let out = run(&argv);
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("--sftp-password-stdin"));
    }
}

#[test]
fn collection_refuses_same_volume_output_before_creating_any_files() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    fs::create_dir(&source).unwrap();
    for (action, flag) in [
        ("collect", "-o"),
        ("collect", "--zip"),
        ("collect-test", "-o"),
    ] {
        let output = temp.path().join("uncreated").join("result");
        let result = run(&[action, "-d", arg(&source), flag, arg(&output)]);
        assert_eq!(result.status.code(), Some(2));
        let error = String::from_utf8_lossy(&result.stderr);
        for detail in [
            "same volume",
            "-X or --allow-same-volume-output",
            "recoverable evidence",
            "uncreated",
            "source",
        ] {
            assert!(error.contains(detail), "{error}");
        }
        assert!(!String::from_utf8_lossy(&result.stdout).contains("Collection wizard:"));
        assert!(!output.parent().unwrap().exists());
    }
}

#[test]
fn same_volume_upload_staging_names_the_option_that_moves_it() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    fs::create_dir(&source).unwrap();
    let staging = temp.path().join("staging");
    for (option, args) in [
        (
            "--sftp-staging-dir",
            vec![
                "--sftp",
                "localhost",
                "--sftp-user",
                "test",
                "--sftp-host-key",
                "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ],
        ),
        (
            "--s3-staging-dir",
            vec![
                "--s3",
                "s3://example-ir-evidence/cases/IR-042/",
                "--s3-direct",
            ],
        ),
    ] {
        let mut argv = vec!["collect", "-w", "-d", arg(&source)];
        argv.extend(args);
        argv.extend([option, arg(&staging)]);
        let result = run(&argv);
        assert_eq!(result.status.code(), Some(2));
        let error = String::from_utf8_lossy(&result.stderr);
        for detail in [
            "same volume",
            &format!("with {option}"),
            "--allow-same-volume-output",
        ] {
            assert!(error.contains(detail), "{error}");
        }
        assert!(!staging.exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn checks_every_source_and_resolves_future_paths_across_mounts() {
    use std::os::unix::{fs::MetadataExt, fs::symlink};
    let temp = tempfile::tempdir().unwrap();
    let Ok(other) = tempfile::tempdir_in("/dev/shm") else {
        return;
    };
    if temp.path().metadata().unwrap().dev() == other.path().metadata().unwrap().dev() {
        return;
    }
    let source = temp.path().join("C");
    let second = other.path().join("D");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&second).unwrap();
    let link = temp.path().join("mounted");
    symlink(other.path(), &link).unwrap();
    let output = link.join("new/plan");
    let result = run(&[
        "collect-test",
        "-d",
        arg(&source),
        "-d",
        arg(&second),
        "-o",
        arg(&output),
    ]);
    assert_eq!(result.status.code(), Some(2));
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(error.contains(arg(&second)), "{error}");
    assert!(!output.exists());
    let different = run(&["collect-test", "-d", arg(&source), "-o", arg(&output)]);
    assert!(
        different.status.success(),
        "{}",
        String::from_utf8_lossy(&different.stderr)
    );
    assert!(output.join("Plan.json").exists());
    // An unused path inside the evidence must not be resolved, rejected, or created.
    let unused = source.join("unused");
    let prefetch = source.join("Windows/Prefetch");
    fs::create_dir_all(&prefetch).unwrap();
    fs::write(prefetch.join("SAMPLE.pf"), b"sample").unwrap();
    for (command, switches) in [
        ("collect", vec!["-w", "--no-live-info"]),
        ("collect-test", vec!["-m"]),
    ] {
        let dest = link.join("unused-staging").join(command);
        let mut args = vec![
            command,
            "-d",
            arg(&source),
            "-o",
            arg(&dest),
            "--reserve-mib",
            "0",
            "--artifact",
            "windows.prefetch",
            "--memory-staging-dir",
            arg(&unused),
        ];
        args.extend(switches);
        let result = run(&args);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(!unused.exists());
    }
    let staging = source.with_file_name("memory-staging");
    let result = run(&[
        "collect",
        "-w",
        "-m",
        "-d",
        arg(&source),
        "-o",
        arg(&link.join("new/collection")),
        "--memory-staging-dir",
        arg(&staging),
    ]);
    assert_eq!(result.status.code(), Some(2));
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(
        error.contains(arg(&staging)) && error.contains("with --memory-staging-dir"),
        "{error}"
    );
    assert!(!staging.exists());
}

/// Run `custom-collector` with these answers on stdin.
fn custom_collector(args: &[&str], answers: &str) -> Output {
    use std::io::Write;
    let mut child = Command::new(env!("CARGO_BIN_EXE_kumade"))
        .arg("custom-collector")
        .args(args)
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(answers.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// The command-line arguments stored in a shell link written by `custom-collector`.
fn link_arguments(link: &[u8]) -> String {
    let mut at = 76 + 2 + usize::from(u16::from_le_bytes([link[76], link[77]]));
    let mut strings = Vec::new();
    for _ in 0..3 {
        let count = usize::from(u16::from_le_bytes([link[at], link[at + 1]]));
        let units: Vec<u16> = link[at + 2..at + 2 + count * 2]
            .chunks(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        strings.push(String::from_utf16(&units).unwrap());
        at += 2 + count * 2;
    }
    assert_eq!(strings[1], r".\kumade.exe");
    strings.pop().unwrap()
}

// Clap builds a second command to validate a generated shortcut. Exercise
// the actual debug binary with the Windows main-thread stack budget. Only
// the child gets the limit, and no paths or arguments enter the shell code.
#[cfg(target_os = "linux")]
#[test]
fn custom_collector_validates_a_shortcut_on_a_one_mib_main_stack() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("Kit.lnk");
    let answers = temp.path().join("answers.txt");
    fs::write(&answers, "\n".repeat(128)).unwrap();
    let output = Command::new("/bin/sh")
        .args(["-c", r#"ulimit -s 1024 && exec "$@""#, "stack-check"])
        .arg(env!("CARGO_BIN_EXE_kumade"))
        .args(["custom-collector", "-o"])
        .arg(&path)
        .stdin(fs::File::open(answers).unwrap())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "shortcut validation failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        link_arguments(&fs::read(path).unwrap()),
        "collect --no-wizard --pause-on-exit --zip"
    );
}

#[test]
fn custom_collector_saves_an_unattended_collection_and_never_overwrites_silently() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("Kit.lnk");
    // Every question takes its default. The program name defaults to kumade.exe.
    let answers = "\n".repeat(100);
    let output = custom_collector(&["-o", arg(&path)], &answers);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("RAM capture? (y/N/?): "));
    assert!(stdout.contains("Run as administrator? (Y/n/?): "));
    assert!(stdout.contains("kumade.exe collect --no-wizard --pause-on-exit --zip"));
    assert!(path.metadata().unwrap().permissions().readonly());
    let link = fs::read(&path).unwrap();
    assert_eq!(
        link_arguments(&link),
        "collect --no-wizard --pause-on-exit --zip"
    );
    assert_ne!(
        u32::from_le_bytes(link[20..24].try_into().unwrap()) & 0x2000,
        0
    );

    // The file exists, so the default answer to the replace question keeps it.
    let output = custom_collector(&["-o", arg(&path)], &answers);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("Wizard cancelled; no shortcut was created")
    );
    assert_eq!(fs::read(&path).unwrap(), link);
}

#[test]
fn bare_custom_collector_starts_the_wizard_instead_of_printing_help() {
    let output = custom_collector(&[], "");
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Custom collector wizard:"), "{stdout}");
    assert!(!stdout.contains("Usage:"));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("Wizard input ended; no shortcut was created")
    );
}

#[test]
fn encrypted_zip_requires_post_quantum_key_and_zip_destination() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("collection");
    let source = temp.path().join("source");
    fs::create_dir_all(&source).unwrap();
    let keyfile = temp.path().join("encryption-key.pub");
    let public = age::pq::Identity::generate().to_public().to_string();
    #[allow(deprecated)]
    let classic = age::x25519::Identity::generate().to_public().to_string();
    for text in [
        classic,
        "AGE-SECRET-KEY-PQ-1private-data-not-to-echo".into(),
        format!("{public}\n{public}"),
        format!("{public}\n# AGE-SECRET-KEY-PQ-1private-data-not-to-echo"),
        "# just a comment".into(),
        "age1pq1corrupted".into(),
        "x".repeat(8193),
    ] {
        fs::write(&keyfile, text).unwrap();
        let out = run(&[
            "collect",
            "-X",
            "-w",
            "-d",
            arg(&source),
            "--zip",
            arg(&dir),
            "--zip-recipient",
            arg(&keyfile),
        ]);
        assert_eq!(out.status.code(), Some(2));
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(error.contains("key"), "{error}");
        assert!(!error.contains("private-data-not-to-echo"));
        assert!(!dir.exists());
    }
    for flags in [
        vec!["collect", "-w", "-Z", &public],
        vec!["collect", "-w", "-Z", &public, "-o", arg(&dir)],
        vec!["collect-test", "-w", "--zip", arg(&dir), "-Z", &public],
    ] {
        assert_eq!(run(&flags).status.code(), Some(2));
        assert!(!dir.exists());
    }
}

#[test]
fn image_zip_never_downgrades_a_bad_key_or_accepts_two_destinations() {
    for flag in ["--vhdx", "--e01"] {
        let out = run(&["collect", flag, "--zip-recipient", "age1pq1invalid", "-w"]);
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("public key"));
        let out = run(&["collect", flag, "first", "--zip", "other", "-w"]);
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("only once"));
    }
}

#[cfg(target_pointer_width = "64")]
#[test]
fn verify_delivery_zip_options_need_an_image_and_exclude_directory_restore() {
    let base = [
        "verify-delivery",
        "--incoming",
        "incoming",
        "--receipt",
        "receipt",
        "--delivery",
        "delivery",
        "--delivery-sha256",
        "sha",
        "--uploader-revoked",
    ];
    for args in [
        vec!["--zip"],
        vec!["-Z", "pub"],
        vec!["--restore", "here", "--zip"],
        vec!["--restore", "here", "-Z", "pub"],
        vec!["--zip", "--vhdx", "a.vhdx", "--e01", "b.e01"],
    ] {
        let out = run(&[base.as_slice(), &args].concat());
        assert_eq!(out.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("Usage:"),
            "unexpected error: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn create_key_pair(dir: &Path) -> (PathBuf, PathBuf) {
    let out = run(&["create-encryption-keys", "-o", arg(dir)]);
    assert!(out.status.success(), "key generation failed");
    let private = dir.join("private-encryption-key");
    let public = dir.join("encryption-key.pub");
    let console = String::from_utf8_lossy(&out.stdout);
    assert!(out.stderr.is_empty() && !console.contains("AGE-SECRET-KEY"));
    assert!(console.contains("private-encryption-key") && console.contains("encryption-key.pub"));
    let key = fs::read_to_string(&public).unwrap();
    assert!(key.starts_with("age1pq1") && !key.contains("AGE-SECRET-KEY"));
    assert!(console.contains(&kumade::model::sha256(key.trim().as_bytes())));
    let secret = fs::read_to_string(&private).unwrap();
    assert!(secret.starts_with("AGE-SECRET-KEY-PQ-"));
    let identity = secret.trim().parse::<age::pq::Identity>().unwrap();
    assert_eq!(key.trim(), identity.to_public().to_string());
    assert_eq!(fs::read_dir(dir).unwrap().count(), 2);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&private).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    (private, public)
}

fn decrypt_zip(input: &Path, keyfile: &Path, output: &Path) -> Output {
    run(&[
        "decrypt",
        "-f",
        arg(input),
        "-k",
        arg(keyfile),
        "-o",
        arg(output),
    ])
}

#[test]
fn generated_key_directories_are_unique_and_never_replaced() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("investigator 鍵");
    let (secret, public) = create_key_pair(&dir);
    let saved = fs::read(&secret).unwrap();
    let (_, other) = create_key_pair(&temp.path().join("other"));
    assert_ne!(fs::read(public).unwrap(), fs::read(other).unwrap());
    for used in [&dir, &secret] {
        let out = run(&["create-encryption-keys", "--output", arg(used)]);
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
        assert!(fs::read(&secret).unwrap() == saved);
    }
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 2);
}

#[cfg(unix)]
#[test]
fn neither_key_generation_nor_decryption_follows_a_dangling_destination_link() {
    let temp = tempfile::tempdir().unwrap();
    let target = temp.path().join("missing");
    let link = temp.path().join("existing.zip");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    for out in [
        run(&["create-encryption-keys", "-o", arg(&link)]),
        decrypt_zip(&target, &target, &link),
    ] {
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
        assert!(link.is_symlink() && !target.exists());
    }
}

#[test]
fn decrypt_rejects_invalid_keys_and_non_zip_payloads_without_disclosing_secrets() {
    use age::secrecy::ExposeSecret;
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("collection.zip.age");
    let output = temp.path().join("collection.zip");
    let keyfile = temp.path().join("invalid.key");
    let identity = age::pq::Identity::generate();
    let secret = identity.to_string();
    let key = secret.expose_secret();
    fs::write(
        &input,
        age::encrypt(&identity.to_public(), b"plain text").unwrap(),
    )
    .unwrap();
    #[allow(deprecated)]
    let classic = age::x25519::Identity::generate().to_string();
    for invalid in [
        "# Empty\n".to_owned(),
        "AGE-SECRET-KEY-PQ-1never-echo".to_owned(),
        format!("{key}\n{key}"),
        classic.expose_secret().to_owned(),
        identity.to_public().to_string(),
        format!("# {}\n{key}", "x".repeat(8192)),
    ] {
        fs::write(&keyfile, invalid).unwrap();
        let out = decrypt_zip(&input, &keyfile, &output);
        assert_eq!(out.status.code(), Some(2));
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(error.contains("key"));
        assert!(!error.contains("AGE-SECRET") && !error.contains("never-echo"));
        assert!(!output.exists());
    }
    fs::write(&keyfile, format!("\u{feff}# comment\r\n\r\n{key}\r\n")).unwrap();
    let out = decrypt_zip(&input, &keyfile, &output);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a ZIP"));
    fs::write(
        &input,
        b"age-encryption.org/v1\n-> "
            .iter()
            .copied()
            .chain(std::iter::repeat_n(b'x', 65536))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let out = decrypt_zip(&input, &keyfile, &output);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("header"));
    assert!(!output.exists());
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 2);
}

#[test]
fn split_zip_volumes_stay_under_the_limit_and_decrypt_from_the_first_volume() {
    use ring::rand::{SecureRandom, SystemRandom};

    const MIB: u64 = 1024 * 1024;
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("C");
    let pf = input.join("Windows/Prefetch");
    fs::create_dir_all(&pf).unwrap();
    // About 2.5 MiB of incompressible data needs three 1 MiB volumes.
    let mut data = vec![0; (5 * MIB / 2) as usize];
    SystemRandom::new().fill(&mut data).unwrap();
    fs::write(pf.join("LARGE.EXE-0000BEEF.pf"), &data).unwrap();
    let (private, public) = create_key_pair(&temp.path().join("keys"));
    let volumes = |base: &Path| -> Vec<PathBuf> {
        let mut found = Vec::new();
        loop {
            let mut name = base.as_os_str().to_owned();
            name.push(format!(".{:03}", found.len() + 1));
            let path = PathBuf::from(name);
            if !path.exists() {
                break found;
            }
            found.push(path);
        }
    };
    for encrypted in [false, true] {
        let parent = temp
            .path()
            .join(if encrypted { "encrypted" } else { "plain" });
        let base = parent.join(if encrypted {
            "case.zip.age"
        } else {
            "case.zip"
        });
        let target = parent.join("case.zip");
        let mut args = vec![
            "collect",
            "-w",
            "-X",
            "-P",
            "-a",
            "windows.prefetch",
            "-c",
            "TEST",
            "-d",
            arg(&input),
            "-z",
            arg(&target),
            "--zip-split-mib",
            "1",
            "--reserve-mib",
            "0",
        ];
        if encrypted {
            args.extend(["-Z", arg(&public)]);
        }
        let out = run(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let console = String::from_utf8_lossy(&out.stdout);
        assert!(
            console.contains("ZIP volumes") && console.contains("files /"),
            "{console}"
        );
        let found = volumes(&base);
        assert!(found.len() >= 3, "{found:?}");
        assert!(!base.exists());
        // Only the volumes are published. The workspace is gone.
        assert_eq!(fs::read_dir(&parent).unwrap().count(), found.len());
        let (last, full) = found.split_last().unwrap();
        assert!(full.iter().all(|p| fs::metadata(p).unwrap().len() == MIB));
        assert!(fs::metadata(last).unwrap().len() <= MIB);
        let zip = temp.path().join(if encrypted {
            "decrypted.zip"
        } else {
            "joined.zip"
        });
        if encrypted {
            let out = decrypt_zip(&found[0], &private, &zip);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        } else {
            let mut joined = Vec::new();
            for volume in &found {
                joined.extend(fs::read(volume).unwrap());
            }
            fs::write(&zip, joined).unwrap();
        }
        let mut archive = zip::ZipArchive::new(fs::File::open(&zip).unwrap()).unwrap();
        let name = archive
            .file_names()
            .filter_map(Result::ok)
            .find(|n| n.ends_with("LARGE.EXE-0000BEEF.pf"))
            .unwrap()
            .into_owned();
        let mut restored = Vec::new();
        std::io::Read::read_to_end(&mut archive.by_name(&name).unwrap(), &mut restored).unwrap();
        assert!(restored == data);
        // A second run must not mix with the existing volumes.
        let again = run(&args);
        assert!(!again.status.success());
        assert!(String::from_utf8_lossy(&again.stderr).contains("already exists"));
        assert_eq!(volumes(&base).len(), found.len());
    }
    let encrypted = volumes(&temp.path().join("encrypted/case.zip.age"));
    // Never substitute .001 for a different name, even if the latter is absent.
    let alias = encrypted[0].with_extension("0001");
    let rejected = temp.path().join("rejected.zip");
    for create_alias in [false, true] {
        if create_alias {
            fs::write(&alias, b"unrelated file").unwrap();
        }
        let out = decrypt_zip(&alias, &private, &rejected);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains(".001"));
        assert!(!rejected.exists());
    }
    fs::remove_file(alias).unwrap();
    // An intact archive followed by a distant stray part must also be rejected.
    let extra = encrypted[0].with_extension("007");
    fs::write(&extra, b"another archive").unwrap();
    let out = decrypt_zip(&encrypted[0], &private, &rejected);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Missing ZIP volume"));
    assert!(!rejected.exists());
    fs::remove_file(extra).unwrap();
    // Decryption reports a missing middle volume rather than guessing.
    fs::rename(&encrypted[1], temp.path().join("moved")).unwrap();
    let out = decrypt_zip(&encrypted[0], &private, &temp.path().join("gap.zip"));
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Missing ZIP volume"));
    assert!(!temp.path().join("gap.zip").exists());
}

#[test]
fn zip_split_needs_a_zip_target_and_a_positive_size() {
    for args in [
        &["collect", "-w", "-o", "out", "--zip-split-mib", "100"][..],
        &["collect", "-w", "--zip-split-mib", "100"],
        &["collect", "-w", "--zip", "out", "--zip-split-mib", "0"],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn encrypted_zip_includes_reports_preserves_data_and_rejects_tampering() {
    use ring::rand::{SecureRandom, SystemRandom};

    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("C");
    let pf = input.join("Windows/Prefetch");
    fs::create_dir_all(&pf).unwrap();
    // Incompressible data exceeds the in-memory threshold for a staged member.
    let mut data = vec![0; 1024 * 1024 + 65537];
    SystemRandom::new().fill(&mut data).unwrap();
    fs::write(pf.join("SENSITIVE.EXE.pf"), &data).unwrap();
    fs::write(pf.join("空.pf"), []).unwrap();
    let (private, public_file) = create_key_pair(&temp.path().join("analysis keys"));
    let identity = fs::read_to_string(&private)
        .unwrap()
        .trim()
        .parse::<age::pq::Identity>()
        .unwrap();
    let public = fs::read_to_string(&public_file).unwrap().trim().to_owned();
    let keyfile = temp.path().join("analyst public.txt");
    fs::write(&keyfile, format!("\u{feff}# DFIR\r\n\r\n{public}\r\n")).unwrap();
    let parent = temp.path().join("collections");
    let zip = parent.join("case.zip");
    let result = parent.join("case.zip.age");
    let collect = |target: &Path, recipient: &str| {
        run(&[
            "collect",
            "-w",
            "-X",
            "-P",
            "-a",
            "windows.prefetch",
            "-c",
            "TEST",
            "-d",
            arg(&input),
            "-z",
            arg(target),
            "-Z",
            recipient,
            "--reserve-mib",
            "0",
        ])
    };
    let out = collect(&zip, arg(&public_file));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let console = String::from_utf8_lossy(&out.stdout);
    assert!(console.contains("ML-KEM-768 + X25519"));
    assert!(console.contains(&kumade::model::sha256(public.as_bytes())));
    assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);
    assert!(!zip.exists());
    let mut bytes = fs::read(&result).unwrap();
    assert!(bytes.starts_with(b"age-encryption.org/v1\n-> mlkem768x25519 "));
    for name in ["SENSITIVE.EXE.pf", "Manifest.jsonl", "Seal.json"] {
        assert!(!bytes.windows(name.len()).any(|s| s == name.as_bytes()));
    }
    assert!(!collect(&result, &public).status.success());
    assert_eq!(fs::read(&result).unwrap(), bytes);
    assert!(age::decrypt(&age::pq::Identity::generate(), &bytes).is_err());
    let plain = age::decrypt(&identity, &bytes).unwrap();
    assert_eq!(
        kumade::zip_output::Recipient::resolve(arg(&keyfile))
            .unwrap()
            .public_key(),
        public
    );
    let (wrong, _) = create_key_pair(&temp.path().join("wrong key"));
    for key in [&wrong, &public_file] {
        let out = decrypt_zip(&result, key, &zip);
        assert_eq!(out.status.code(), Some(2));
        assert!(!zip.exists());
    }
    let out = decrypt_zip(&result, &private, &zip);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(&zip).unwrap(), plain);
    assert_eq!(fs::read(&result).unwrap(), bytes);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&zip).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let existing = parent.join("existing.zip");
    fs::write(&existing, b"keep").unwrap();
    assert!(!decrypt_zip(&result, &private, &existing).status.success());
    assert_eq!(fs::read(&existing).unwrap(), b"keep");
    // ZIP64 and sequential readers must get the final sizes in local headers.
    assert_eq!(&plain[..4], b"PK\x03\x04");
    assert_eq!(plain[6] & 8, 0, "unexpected data descriptor");
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(plain)).unwrap();
    let extracted = temp.path().join("extracted");
    archive.extract(&extracted).unwrap();
    let root = fs::read_dir(&extracted)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(kumade::verify::verify(&root).unwrap().0, 2);
    assert_eq!(
        fs::read(root.join("C/Windows/Prefetch/SENSITIVE.EXE.pf")).unwrap(),
        data
    );
    assert_eq!(
        fs::metadata(root.join("C/Windows/Prefetch/空.pf"))
            .unwrap()
            .len(),
        0
    );
    let damaged = parent.join("damaged.zip.age");
    let rejected = parent.join("rejected.zip");
    let reject = |data: &[u8]| {
        fs::write(&damaged, data).unwrap();
        assert_eq!(
            decrypt_zip(&damaged, &private, &rejected).status.code(),
            Some(2)
        );
        assert!(!rejected.exists());
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 4);
    };
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    assert!(age::decrypt(&identity, &bytes).is_err());
    reject(&bytes);
    bytes[middle] ^= 1;
    bytes.pop();
    assert!(age::decrypt(&identity, &bytes).is_err());
    reject(&bytes);
}

// Exercise the actual CLI selectors. Overlapping defaults may add another ID
// to a file, but should never add a second copy of its bytes to the plan.
fn check_optional_groups(groups: &[(&str, &[&str])], outside: &[&str]) {
    let temp = tempfile::tempdir().unwrap();
    let volume = temp.path().join("volume");
    let dest = temp.path().join("preview");
    let default = "Users/Alice/NTUSER.DAT";
    for &path in groups
        .iter()
        .flat_map(|(_, paths)| paths.iter())
        .chain(outside)
        .chain([&default])
    {
        let file = volume.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, b"x").unwrap();
    }
    let preview = |args: &[&str]| preview_one_byte_files(&volume, &dest, args);
    let original = preview(&[]);
    assert!(original.contains_key(Path::new(default)));
    for &(group, paths) in groups {
        let id = format!("windows.{group}");
        let prefix = format!("{id}.");
        let only = preview(&["-a", &id]);
        assert_eq!(only.len(), paths.len(), "{group}: {only:?}");
        for path in paths {
            assert!(
                only[Path::new(path)]
                    .iter()
                    .all(|key| key.starts_with(&prefix)),
                "{path}"
            );
        }
        let mut expected = original.clone();
        for (path, keys) in only {
            let old = expected.entry(path).or_default();
            assert!(old.iter().all(|key| !key.starts_with(&prefix)));
            old.extend(keys);
        }
        let mut actual = preview(&[&format!("--{group}")]);
        for values in actual.values_mut().chain(expected.values_mut()) {
            values.sort();
        }
        assert_eq!(actual, expected, "{group}");
    }
}

#[test]
fn optional_logs_traces_and_wer_attachments_stay_independent() {
    check_optional_groups(
        &[
            (
                "system-logs",
                &[
                    "Windows/CCM/Logs/AppEnforce.LO_",
                    "Windows/PFRO.log",
                    "ProgramData/Microsoft/Search/Data/Applications/Windows/GatherLogs/SystemIndex.1.gthr",
                ],
            ),
            (
                "system-traces",
                &[
                    "Windows/System32/WDI/LogFiles/ShutdownCKCL.etl.001",
                    "Windows/Logs/WindowsUpdate/WindowsUpdate.20261221.etl",
                    "ProgramData/USOShared/Logs/UpdateSessionOrchestration.etl",
                    "Windows/System32/WDI/{86432a0b-3c7d-4ddf-a89c-172faa90485d}/20260101/Test.etl",
                ],
            ),
            (
                "wer-content",
                &[
                    "ProgramData/Microsoft/Windows/WER/ReportQueue/AppCrash/report.dmp",
                    "Users/調査 用/AppData/Local/Microsoft/Windows/WER/ReportArchive/Crash/App.hdmp",
                ],
            ),
        ],
        &[
            "Windows/System32/config/AppEvent.evt",
            "Windows/System32/config/SecEvent.evt",
            "Windows/System32/config/SysEvent.evt",
            "Windows/System32/LogFiles/WMI/boot.etl.exe",
            "Windows/System32/WDI/Other/Test.etl",
            "Windows/System32/WDI/LogFiles/Test.etl.001.cmd",
            "Windows/CCM/Logs/ccmexec.exe",
            "WindowsAzure/Logs/Plugins/Agent/1.0/protectedSettings.json",
            "ProgramData/Microsoft/Windows/WER/Other/Application.dmp",
            "PerfLogs/Admin/program.exe",
            "Users/Alice/AppData/Local/Temp/Diagnostics/WORD/document.docx",
            "Users/Alice/AppData/Local/Temp/Other/Example.etl",
        ],
    );
}

#[test]
fn account_scopes_exclude_vaults_and_unrelated_temporary_files() {
    check_optional_groups(
        &[
            (
                "account-logs",
                &[
                    "Windows/System32/winevt/Logs/Security.evtx",
                    "Users/Alice/AppData/Local/1Password/logs/2026-12-20.LOG",
                    "Users/Alice/.sf/sf-2026-12-20.log",
                ],
            ),
            (
                "account-profiles",
                &[
                    "Users/Alice/AppData/Roaming/GitHub CLI/config.yml",
                    "Users/Alice/AppData/Roaming/KeePassXC/keepassxc.ini",
                    "Program Files/KeePass Password Safe 2/KeePass.exe.config",
                    "Users/調査 用/.azure/azureProfile.json",
                ],
            ),
            (
                "account-history",
                &[
                    "Users/Alice/.aws/cli/history/history.db-WAL",
                    "Users/Alice/.snowsql/history",
                    "Users/Alice/.azure/commands/2026-12-21.log",
                ],
            ),
        ],
        &[
            "Users/Alice/.aws/credentials",
            "Users/Alice/.aws/sso/cache/token.json",
            "Users/Alice/.aws/cli/history/history.db.txt",
            "Users/Alice/.azure/accessTokens.json",
            "Users/Alice/.azure/msal_token_cache.bin",
            "Users/Alice/AppData/Roaming/gcloud/application_default_credentials.json",
            "Users/Alice/AppData/Roaming/GitHub CLI/hosts.yml",
            "Users/Alice/.oci/sessions/dev/token",
            "Users/Alice/AppData/Local/1Password/data/1password10.sqlite",
            "Users/Alice/AppData/Local/1Password/backups/1Password10.sqlite",
            "Users/Alice/AppData/Local/KeePassXC/Passwords.kdbx",
            "Users/Alice/AppData/Roaming/KeePass/Vault.kdbx",
            "Users/Alice/AppData/Roaming/Microsoft/Protect/Example/key",
            "Users/Alice/AppData/Roaming/SQL Developer/system23.1/o.jdeveloper.db.connection.23/connections.json",
            "Users/Alice/.sfdx/example@example.test.json",
            "Windows/Temp/other.tmp",
            "Windows/Temp/__output",
            "Windows/Temp/execute.bat",
            "Users/Alice/AppData/Local/Temp/execute.bat",
            "Windows/Temp/execute.bat.bak",
            "Windows/System32/config/SecEvent.evt",
        ],
    );
}

#[test]
fn startup_collection_is_bounded_and_independent_of_hunting() {
    check_optional_groups(
        &[
            (
                "startup-files",
                &[
                    "Program Files (x86)/PowerShell/7/profile.ps1",
                    "Users/Alice/AppData/Roaming/Microsoft/Outlook/VBAPROJECT.OTM",
                    "Users/Alice/AppData/Local/lxss/home/alice/.bashrc",
                    "Users/Alice/AppData/Local/lxss/home/alice/.bash_login",
                    "Users/Alice/AppData/Local/lxss/root/.login",
                    "WSL/Debian/rootfs/home/alice/.kshrc",
                    "rootfs/root/.tcshrc",
                    "actions-runner/_diag/Runner_Test.log",
                    "Windows/System32/WDI/LogFiles/StartupInfo/Test.xml",
                ],
            ),
            (
                "startup-binaries",
                &[
                    "program.exe",
                    "Windows/ZIPFLDR.DLL",
                    "Windows/ntshrui.dll",
                    "Windows/System32/Magnify.exe",
                    "Users/調査 用/AppData/Roaming/Example.exe",
                ],
            ),
            ("driver-files", &["Windows/System32/drivers/test.SYS"]),
            (
                "wmi-backups",
                &["Windows/System32/wbem/Repository.001/OBJECTS.DATA"],
            ),
        ],
        &[
            "Windows/System32/magnifier.exe",
            "Windows/System32/rover.dll",
            "Windows/SchedLgU.txt",
            "autoexec.bat",
            "Windows/dosstart.bat",
            "Windows/Temp/random.tmp",
            "Windows/System32/ntshrui.dll",
            "Windows/other.dll",
            "Windows/zipfldr.dll.bak",
            "Windows/System32/drivers/etc/other.sys",
            "Windows/System32/drivers/other.sys.txt",
            "Windows/System32/wbem/Repository/FS/OBJECTS.DATA",
            "Windows/System32/wbem/Repository.001.bak/OBJECTS.DATA",
            "Windows/System32/wbem/Repository.001/FS/Old.dat",
            "actions-runner/.credentials",
            "actions-runner/_work/project/notes.txt",
            "Users/Alice/AppData/Roaming/Microsoft/Outlook/backup.otm",
            "Users/Alice/AppData/Roaming/Microsoft/Outlook/VbaProject.otm.bak",
            "Users/Alice/AppData/Local/Temp/Other.xml",
            "Users/Alice/AppData/Local/lxss/root/.bash_history",
            "Users/Alice/AppData/Local/lxss/root/.ksh",
            "rootfs/home/alice/.tcsh",
            "rootfs/root/.login.bak",
            "Users/Alice/AppData/Roaming/Other/Example.exe",
            "Users/Alice/Documents/profile.ps1",
            "Users/Alice/Documents/PowerShell/backup-profile.ps1",
        ],
    );
}

#[test]
fn file_history_transfers_and_synced_content_have_independent_scopes() {
    check_optional_groups(
        &[
            (
                "file-activity",
                &[
                    "Users/Alice/AppData/Local/Microsoft/Windows/FileHistory/Configuration/Catalog2.edb",
                    "Users/花子/AppData/Local/Google/DriveFS/123/mirror_sqlite.db-shm",
                    "Users/Alice/AppData/Local/Dropbox/instance1/sync/nucleus.sqlite3-wal",
                    "Users/Alice/Nextcloud - Example/.sync_A.db-journal",
                    "Users/Chris/AppData/Roaming/Microsoft/Office/Recent/index.dat",
                ],
            ),
            (
                "transfer-history",
                &[
                    "Users/Alice/AppData/Local/qBittorrent/BT_backup/example.FASTRESUME",
                    "Users/Alice/AppData/Local/qBittorrent/torrents.db-journal",
                    "Users/Alice/AppData/Roaming/nicotine/uploads.json.old",
                    "ProgramData/NZBGet/nzbget.log",
                ],
            ),
            (
                "file-content",
                &[
                    "Users/Alice/AppData/Roaming/Microsoft/Word/example.asd",
                    "Users/Alice/Pictures/Screenshots/example.png",
                    "Users/花子/AppData/Local/Microsoft/Office/UnsavedFiles/example.xlsb",
                    "Windows/Temp/wdiag2.exe",
                ],
            ),
            (
                "sync-content",
                &[
                    "Users/Alice/OneDrive - Example/Documents/Report.pdf",
                    "Users/Alice/Dropbox (Team)/Docs/record.csv",
                    "Users/Alice/AppData/Local/Google/DriveFS/lost_and_found/123/record.sqlite",
                    "Users/Alice/Box Sync/Work/record.docx",
                ],
            ),
        ],
        &[
            "Users/Alice/DropboxBackup/private.txt",
            "Users/Alice/OneDriveBackup/private.docx",
            "Users/Alice/Google Drive Copy/Example.txt",
            "Users/Alice/My Box/Secret.pdf",
            "Users/Alice/Nextcloud/notes.txt",
            "Users/Alice/Documents/Other.docx",
            "Temp/Other.tmp",
            "ProgramData/Other/Other.exe",
            "Windows/Temp/Other.tmp",
            "RECYCLER/Example/INFO2",
            "Users/Alice/AppData/Local/Temp/random.tmp",
            "Users/Alice/AppData/Local/Temp/app/config/bank.xml",
            "Users/Alice/AppData/Local/Google/DriveFS/123/tokens.dat",
            "Users/Alice/AppData/Local/Microsoft/OneDrive/update/setup.exe",
            "Users/Alice/AppData/Local/Microsoft/Windows/FileHistory/Configuration/Catalog9.edb",
            "Users/Alice/AppData/Local/qBittorrent/BT_backup/movie.mkv",
            "Users/Alice/AppData/Local/qBittorrent/GeoDB/Unrelated.mmdb",
            "Users/Alice/AppData/Local/Packages/Unrelated/TempState/ScreenClip/file.png",
            "Users/Alice/AppData/Roaming/Microsoft/Word/STARTUP/Example.dotm",
            "Users/Alice/AppData/Roaming/nicotine/downloads/example.docx",
            "Users/Alice/AppData/Roaming/Dropbox/anything.txt",
            "Users/Alice/Pictures/Private.png",
        ],
    );
}

#[test]
fn execution_traces_histories_job_results_and_clipboard_are_independent() {
    check_optional_groups(
        &[
            (
                "execution-traces",
                &[
                    "Users/Alice/AppData/Local/Microsoft/CLR_v4.0_32/UsageLogs/Client.exe.log",
                    "Windows/System32/config/systemprofile/AppData/Local/Microsoft/CLR_v4.0/UsageLogs/Tool.exe.log",
                    "Windows/ServiceProfiles/LocalService/AppData/Local/Microsoft/CLR_v4.0/UsageLogs/Service.exe.LOG",
                    "Users/Alice/AppData/Local/Microsoft/CLR_v4.0/ngen.log",
                    "Users/Public/Desktop/Example.lnk",
                    "Users/花子/AppData/Roaming/Microsoft/Search/Data/Applications/S-1-5-21-1002/Windows-gather.db-wal",
                    "ProgramData/Microsoft/Diagnosis/EventTranscript/EventTranscript.db-shm",
                    "Users/Alice/AppData/Local/Microsoft/Windows/PowerShell/ScheduledJobs/Report/ScheduledJobDefinition.xml",
                    "Users/Chris/Desktop/Example.LNK",
                    "Windows/SysWOW64/Wbem/WinAppXRT.dll",
                ],
            ),
            (
                "command-history",
                &[
                    "Users/Alice/.zsh_history",
                    "Users/Alice/AppData/Local/lxss/root/.bash_history",
                    "Users/Alice/source/repos/Example/.git/logs/refs/heads/main",
                    "Users/Alice/AppData/Roaming/Microsoft/PowerShell/PSReadLine/Visual Studio Code Host_history.txt",
                ],
            ),
            (
                "command-output",
                &[
                    "Users/Alice/Documents/PowerShell_transcript.Sample.txt",
                    "Users/Alice/AppData/Local/Microsoft/Windows/PowerShell/ScheduledJobs/Report/Output/20261221/Results.xml",
                    "Windows/__1760000123.35",
                    "Windows/PSEXEC-Sample",
                    "Windows/Temp/__output",
                    "Windows/Temp/execute.bat",
                    "Users/Alice/AppData/Local/Temp/execute.bat",
                ],
            ),
            (
                "clipboard",
                &[
                    "Users/Alice/AppData/Local/Microsoft/Windows/Clipboard/Storage/example.dat",
                    "Users/Alice/AppData/Roaming/Jumping Bytes/ClipboardMaster/Clipboard.clm4.bak",
                    "Users/花子/AppData/Roaming/Jumping Bytes/ClipboardMaster/pics/example.png",
                ],
            ),
        ],
        &[
            "Windows/__private.txt",
            "Windows/PSEXEC.EXE",
            "etc/WinAppXRT.dll",
            "Windows/System32/Wbem/WinAppXRT.dll.bak",
            "Users/Alice/AppData/Local/Diagnostics/Other.xml",
            "Users/Alice/AppData/Local/Microsoft/CLR_v4.0/Copy.tmp",
            "Users/Alice/AppData/Local/Microsoft/CLR_v4.0/UsageLogs/Copy.log.tmp",
            "Users/Alice/AppData/Local/Microsoft/CLR_v4.0/Other/Client.exe.log",
            "Users/Alice/AppData/Local/Microsoft/CLR_v4.0/UsageLogs/Other/Client.exe.log",
            "Windows/Temp/__output.bak",
            "Windows/Temp/execute.bat.bak",
            "Users/Alice/AppData/Local/Temp/unrelated.bat",
            "Users/Alice/AppData/Local/Python/.sh_history",
            "Users/Alice/AppData/Local/lxss/home/alice/.bashrc",
            "Users/Alice/Desktop/report.pdf",
            "Users/Alice/Other.txt",
            "Users/Alice/Documents/Other.txt",
            "Users/Alice/Documents/20261221/Other.log",
            "Users/Alice/Documents/Personal/.git/config",
            "Users/Alice/source/repos/Project/.git/objects/00/000",
            "Users/Alice/source/repos/Project/.env",
            "Users/Alice/source/repos/Project/README.md",
            "Users/Alice/AppData/Local/Microsoft/Windows/PowerShell/ScheduledJobs/Report/Other.xml",
            "Users/Alice/AppData/Local/Microsoft/OneDrive/ListSync/personal/unrelated.db",
            "Users/Alice/AppData/Local/Microsoft/Windows/Clipboard.old/data.bin",
            "Users/Alice/AppData/Roaming/Jumping Bytes/ClipboardMaster/settings.ini",
            "Users/Alice/AppData/Roaming/Jumping Bytes/ClipboardMaster/Clipboard.clm4.txt",
            "Users/Alice/AppData/Roaming/Jumping Bytes/ClipboardMaster/extra/private.png",
            "Users/Alice/AppData/Local/Packages/Sample/LocalState/appcompatdb.json",
            "Windows/System32/config/Other.evt",
        ],
    );
}
