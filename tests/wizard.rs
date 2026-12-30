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
        case: Default::default(),
        memory: false,
        memory_compress: false,
        memory_bytes: None,
        artifacts: vec!["windows.prefetch".into()],
        restrict_artifacts: false,
        excluded_artifacts: vec![],
        file_yara: false,
        persistence: true,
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
        no_yara_file_scan: false,
        file_ruleset: Default::default(),
        yara_ruleset: kumade::yara_scan::RuleSet::Core,
        output: Output::Directory,
        zip_image: false,
        zip_recipient: None,
        low_priority: false,
        output_explicit: false,
        threads: 4,
    }
}
#[test]
fn yes_no_defaults_reprompt_and_eof_are_safe() {
    let mut p = Prompt::new(Cursor::new(b"maybe\nYES\n\nn\n"), Vec::new());
    assert!(p.yes("one", false, "help").unwrap());
    assert!(p.yes("two", true, "help").unwrap());
    assert!(!p.yes("three", true, "help").unwrap());
    assert!(p.yes("EOF", true, "help").is_err());
    let mut q = Prompt::new(Cursor::new(b"q\n"), Vec::new());
    assert!(q.yes("cancel", true, "help").is_err());
}
#[test]
fn question_mark_explains_the_question_and_asks_again() {
    let mut output = Vec::new();
    let mut p = Prompt::new(Cursor::new(b"?\nmaybe\ny\n"), &mut output);
    assert!(p.yes("Feature", false, "First line\nSecond line").unwrap());
    let text = String::from_utf8(output).unwrap();
    assert_eq!(text.matches("Feature? (y/N/?): ").count(), 3, "{text}");
    assert!(text.contains("  First line\n  Second line\n"), "{text}");
    assert!(text.contains("Enter y, n, ? for an explanation, or q to cancel."));
}
#[test]
fn the_shortcut_wizard_says_that_no_shortcut_was_created() {
    for (input, message) in [
        (&b"q\n"[..], "Wizard cancelled; no shortcut was created"),
        (&b""[..], "Wizard input ended; no shortcut was created"),
    ] {
        let mut p = Prompt::new(Cursor::new(input), Vec::new()).for_shortcut();
        let error = p.yes("Feature", false, "help").unwrap_err();
        assert_eq!(error.to_string(), message);
    }
    let error = Prompt::new(Cursor::new(b"q\n"), Vec::new())
        .yes("Feature", false, "help")
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "Wizard cancelled; collection was not started"
    );
}
#[test]
fn default_selection_excludes_paging_but_honors_explicit_selection() {
    let r = rules();
    assert_eq!(wizard::default_artifacts(&r, &[]), vec!["windows.prefetch"]);
    assert_eq!(
        wizard::default_artifacts(&r, &["windows.paging".into()]),
        vec!["windows.paging"]
    );
}
#[test]
fn ai_prompt_defaults_to_no_explains_privacy_and_respects_a_narrow_selection() {
    let root = tempfile::tempdir().unwrap();
    let rules = Rules::load(kumade::catalog::DEFAULT_CATALOG).unwrap();
    for name in [
        "Windows/Prefetch/ONE.pf",
        "Users/Alice/.gemini/tmp/project/chats/session.json",
        "Users/Alice/.cursor/projects/work/terminals/one.txt",
    ] {
        let path = root.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"test").unwrap();
    }
    let source = discovery::directory_source(root.path(), "C", "HOST").unwrap();
    let run = |ids: &[String], answers: &str| {
        let initial = Choices {
            artifacts: wizard::default_artifacts(&rules, ids),
            restrict_artifacts: !ids.is_empty(),
            persistence: false,
            ..choices()
        };
        let preview = discovery::build_plan(vec![source.clone()], &rules, ids, false).unwrap();
        let mut output = Vec::new();
        let mut prompt = Prompt::new(
            Cursor::new(format!("{answers}{}", "\n".repeat(15))),
            &mut output,
        );
        let selected =
            wizard::run(&mut prompt, |_| Ok(preview), &rules, initial, false, false).unwrap();
        let plan =
            wizard::build_plan(vec![source.clone()], &rules, &selected.artifacts, false).unwrap();
        (plan.files, String::from_utf8(output).unwrap())
    };
    // Accept Prefetch, read the next prompt's help, then use the default.
    let (ordinary, text) = run(&[], "\n?\n");
    assert_eq!(ordinary.len(), 1);
    assert_eq!(ordinary[0].artifacts, ["windows.prefetch"]);
    assert!(text.contains("Additional AI assistant data"));
    assert!(text.contains("May include private chats"));
    assert_eq!(run(&[], "\ny\n").0.len(), 3);
    let (narrow, _) = run(&["windows.ai.gemini".into()], "");
    assert_eq!(narrow.len(), 1);
    assert_eq!(narrow[0].artifacts, ["windows.ai.gemini"]);
}

#[test]
fn app_activity_and_content_ask_separately_and_default_to_no() {
    let rules = Rules::load(kumade::catalog::DEFAULT_CATALOG).unwrap();
    let selected = |answers: &str, explicit: &[String]| {
        let initial = Choices {
            artifacts: wizard::default_artifacts(&rules, explicit),
            restrict_artifacts: !explicit.is_empty(),
            ..choices()
        };
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("Windows/Prefetch")).unwrap();
        fs::write(root.path().join("Windows/Prefetch/ONE.pf"), b"test").unwrap();
        for name in [
            "AppData/Roaming/vlc/vlc-qt-interface.ini",
            "Videos/vlc-case.avi",
            "AppData/Roaming/TeraCopy/main.db",
        ] {
            let p = root.path().join("Users/Alice").join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, b"test").unwrap();
        }
        let source = discovery::directory_source(root.path(), "C", "HOST").unwrap();
        let preview = discovery::build_plan(vec![source], &rules, explicit, false).unwrap();
        let mut text = Vec::new();
        let mut prompt = Prompt::new(
            Cursor::new(format!("{answers}{}", "\n".repeat(16))),
            &mut text,
        );
        let picked =
            wizard::run(&mut prompt, |_| Ok(preview), &rules, initial, false, false).unwrap();
        (picked.artifacts, String::from_utf8(text).unwrap())
    };
    let (defaults, prompts) = selected("\n?\n\n?\n\n", &[]);
    assert!(!defaults.iter().any(|id| id.starts_with("windows.app")));
    assert!(prompts.contains("May include private notes"));
    assert!(prompts.contains("May include synchronized documents"));
    let (activity, _) = selected("\ny\n\n", &[]);
    assert!(activity.contains(&"windows.apps.teracopy".into()));
    assert!(!activity.contains(&"windows.app-content.vlc".into()));
    let (content, _) = selected("\n\ny\n", &[]);
    assert!(content.contains(&"windows.app-content.vlc".into()));
    assert!(!content.contains(&"windows.apps.vlc".into()));
    let narrow = ["windows.apps.vlc".to_owned()];
    assert_eq!(selected("", &narrow).0, narrow);
}

#[test]
fn browser_estimates_distinguish_history_from_opt_ins_and_count_overlap_once() {
    let root = tempfile::tempdir().unwrap();
    let profile = root
        .path()
        .join("Users/Alice/AppData/Local/Google/Chrome/User Data/Default");
    for (name, size) in [
        ("History", 2),
        ("Bookmarks", 3),
        ("Cache/entry", 5),
        ("Cookies", 7),
    ] {
        let path = profile.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![0; size]).unwrap();
    }
    let rules = Rules::load(kumade::catalog::DEFAULT_CATALOG).unwrap();
    let source = discovery::directory_source(root.path(), "C", "HOST").unwrap();
    let preview = discovery::build_plan(vec![source], &rules, &[], false).unwrap();
    let run = |answers: &str| {
        let initial = Choices {
            artifacts: wizard::default_artifacts(&rules, &[]),
            ..choices()
        };
        let mut text = Vec::new();
        let mut prompt = Prompt::new(
            Cursor::new(format!("{answers}{}", "\n".repeat(24))),
            &mut text,
        );
        let picked = wizard::run(
            &mut prompt,
            |_| Ok(preview.clone()),
            &rules,
            initial,
            false,
            false,
        )
        .unwrap();
        (picked.artifacts, String::from_utf8(text).unwrap())
    };
    let (normal, text) = run("?\n\n?\n\n?\n\n?\n\n");
    for msg in [
        "Browser history and download records (2 B; 1 files/streams)? (Y/n/?)",
        "Additional browser activity and extension metadata (5 B; 2 files/streams)? (y/N/?)",
        "Browser caches, site storage and extensions (can be large) (5 B; 1 files/streams)? (y/N/?)",
        "Full browser profiles including saved logins and cookies (17 B; 4 files/streams)? (y/N/?)",
        "Only select this if authorized",
        "Estimated transfer: 2 B (1 files/streams)",
    ] {
        assert!(text.contains(msg), "missing {msg}");
    }
    assert!(normal.iter().any(|id| id == "windows.browsers.chromium"));
    assert!(!normal.iter().any(|id| id.starts_with("windows.browser-")));
    for (answers, bytes, count) in [
        ("n\ny\n\n\n", 5, 2),
        ("n\n\ny\n\n", 5, 1),
        ("n\n\n\ny\n", 17, 4),
        ("y\ny\ny\ny\n", 17, 4),
    ] {
        let (_, text) = run(answers);
        assert!(
            text.contains(&format!(
                "Estimated transfer: {bytes} B ({count} files/streams)"
            )),
            "{answers:?}"
        );
    }
}

fn preview_choices(root: &Path) -> impl Fn(&str) -> (Vec<String>, String) {
    let rules = Rules::load(kumade::catalog::DEFAULT_CATALOG).unwrap();
    let source = discovery::directory_source(root, "C", "HOST").unwrap();
    let preview = discovery::build_plan(vec![source], &rules, &[], false).unwrap();
    move |answers: &str| {
        let initial = Choices {
            artifacts: wizard::default_artifacts(&rules, &[]),
            ..choices()
        };
        let mut text = Vec::new();
        let mut prompt = Prompt::new(
            Cursor::new(format!("{answers}{}", "\n".repeat(24))),
            &mut text,
        );
        let picked = wizard::run(
            &mut prompt,
            |_| Ok(preview.clone()),
            &rules,
            initial,
            false,
            false,
        )
        .unwrap();
        (picked.artifacts, String::from_utf8(text).unwrap())
    }
}

#[test]
fn remote_choices_explain_sensitivity_and_count_overlapping_traces_once() {
    let root = tempfile::tempdir().unwrap();
    for (file, bytes) in [
        ("ProgramData/AnyDesk/ad_svc.trace", 1),
        ("Program Files/ScreenConnect/App_Data/Session.db", 2),
        ("ProgramData/ScreenConnect Client (1234)/user.config", 4),
        ("Users/Alice/Videos/AnyDesk/example.anydesk", 8),
        ("Windows/Action1/scripts/test.ps1", 16),
    ] {
        let path = root.path().join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![0; bytes]).unwrap();
    }
    let run = preview_choices(root.path());
    let (normal, text) = run(&"?\n\n".repeat(5));
    for msg in [
        "Remote access logs and session databases (3 B; 2 files/streams)? (y/N/?)",
        "Remote access settings and saved connections (may contain secrets) (4 B; 1 files/streams)? (y/N/?)",
        "Remote session recordings, chats, transfers and caches (large and private) (8 B; 1 files/streams)? (y/N/?)",
        "Remote tool programs, installers and deployed scripts (16 B; 1 files/streams)? (y/N/?)",
        "Includes connection and transfer traces",
        "can include saved credentials",
        "recorded screens",
        "without running them",
        "Estimated transfer: 1 B (1 files/streams)",
    ] {
        assert!(text.contains(msg), "missing {msg} in {text}");
    }
    assert!(normal.iter().any(|id| id == "windows.remoteaccess"));
    assert!(!normal.iter().any(|id| id.starts_with("windows.remote-")));
    let (yes, text) = run(&"y\n".repeat(5));
    for id in [
        "windows.remote-logs.screenconnect",
        "windows.remote-profiles.screenconnect",
        "windows.remote-content.anydesk",
        "windows.remote-binaries.action1",
    ] {
        assert!(yes.iter().any(|s| s == id), "{id}");
    }
    assert!(
        text.contains("Estimated transfer: 31 B (5 files/streams)"),
        "{text}"
    );
}

#[test]
fn network_choices_explain_private_content_and_count_earlier_matches_once() {
    let root = tempfile::tempdir().unwrap();
    for (relative, bytes) in [
        ("Windows/System32/drivers/etc/hosts", 1),
        ("Users/Alice/OpenVPN/log/work.log", 2),
        ("Users/Alice/OpenVPN/config/work.ovpn", 4),
        ("Windows/System32/spool/PRINTERS/01.SHD", 8),
        ("Windows/System32/spool/PRINTERS/01.SPL", 16),
        ("Users/Alice/Apple/MobileSync/Backup/id/Info.plist", 32),
    ] {
        let path = root.path().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![0; bytes]).unwrap();
    }
    let run = preview_choices(root.path());
    let (normal, text) = run(&"?\n\n".repeat(5));
    for msg in [
        "Network and VPN logs, device records and traces (2 B; 1 files/streams)? (y/N/?)",
        "Network settings, VPN profiles and scanner files (may contain secrets) (5 B; 2 files/streams)? (y/N/?)",
        "Pending print jobs (may include document contents) (24 B; 2 files/streams)? (y/N/?)",
        "Apple MobileSync backups (large and private) (32 B; 1 files/streams)? (y/N/?)",
        "Includes connection logs",
        "embedded keys",
        "SPL files can contain the printed pages",
        "private messages, photos and application data",
        "Estimated transfer: 1 B (1 files/streams)",
    ] {
        assert!(text.contains(msg), "missing {msg} in {text}");
    }
    assert!(normal.iter().any(|id| id == "windows.network"));
    let (selected, text) = run(&"y\n".repeat(5));
    for id in [
        "windows.network-logs.openvpn",
        "windows.network-profiles.openvpn",
        "windows.print-jobs.spool",
        "windows.mobile-backups.apple",
    ] {
        assert!(selected.iter().any(|item| item == id));
    }
    assert!(
        text.contains("Estimated transfer: 63 B (6 files/streams)"),
        "{text}"
    );
}

#[test]
fn security_choices_show_estimates_and_count_default_matches_once() {
    let root = tempfile::tempdir().unwrap();
    for (relative, bytes) in [
        ("ProgramData/Avast Software/Avast/Log/scan.log", 1),
        (
            "ProgramData/Microsoft/Windows Defender/Quarantine/Entries/item",
            2,
        ),
        ("ProgramData/AVG/Antivirus/FileInfo2.db", 4),
        ("ProgramData/Cyvera/Temp/queued", 8),
    ] {
        let path = root.path().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![0; bytes]).unwrap();
    }
    let run = preview_choices(root.path());
    let (normal, text) = run(&"?\n\n".repeat(3));
    for msg in [
        "Additional security logs, scan records and application control policies (5 B; 2 files/streams)? (y/N/?)",
        "Additional quarantine, suspect files and security settings (may contain malware) (10 B; 2 files/streams)? (y/N/?)",
        "Includes endpoint protection logs",
        "The existing Defender selection also includes its quarantine",
        "Estimated transfer: 3 B (2 files/streams)",
    ] {
        assert!(text.contains(msg), "missing {msg} in {text}");
    }
    assert!(!normal.iter().any(|id| id.starts_with("windows.security-")));
    let (selected, text) = run("y\ny\ny\n");
    assert!(selected.iter().any(|id| id == "windows.security-logs.avg"));
    assert!(
        selected
            .iter()
            .any(|id| id == "windows.security-content.cortex")
    );
    assert!(
        text.contains("Estimated transfer: 15 B (4 files/streams)"),
        "{text}"
    );
}

#[test]
fn storage_choices_preview_sizes_and_count_a_shared_wsl_disk_only_once() {
    let root = tempfile::tempdir().unwrap();
    for (relative, bytes) in [
        ("Users/Alice/NTUSER.DAT", 1),
        ("Users/Alice/.wslconfig", 2),
        ("Windows/LiveKernelReports/kernel.dmp", 3),
        (
            "Users/Alice/AppData/Local/Packages/Demo/LocalState/ext4.vhdx",
            5,
        ),
        (
            "System Volume Information/{3808876b-c176-4e48-b7ae-04046e6cc752}",
            7,
        ),
    ] {
        let path = root.path().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![0; bytes]).unwrap();
    }
    let run = preview_choices(root.path());
    let (normal, text) = run(&"?\n\n".repeat(6));
    for msg in [
        "Storage metadata, package hives and sync records (2 B; 1 files/streams)? (y/N/?)",
        "Signature catalogs and kernel live dumps (3 B; 1 files/streams)? (y/N/?)",
        "WSL filesystems and disks (can be large and private) (5 B; 1 files/streams)? (y/N/?)",
        "AppX package trees (can be large and private) (5 B; 1 files/streams)? (y/N/?)",
        "VSS backing files (can be very large) (7 B; 1 files/streams)? (y/N/?)",
        "MFT mirror also applies to NTFS metadata-only volumes",
        "Copies existing LiveKernelReports",
        "Full AppX collection can independently include packaged distributions",
        "require the original volume for analysis",
        "Estimated transfer: 1 B (1 files/streams)",
    ] {
        assert!(text.contains(msg), "missing {msg} in {text}");
    }
    assert!(normal.iter().any(|id| id == "windows.registry.profiles"));
    let (enabled, text) = run(&"y\n".repeat(6));
    for id in [
        "windows.ntfs.mirror",
        "windows.storage.wsl-config",
        "windows.storage-content.live-kernel",
        "windows.wsl.disks",
        "windows.vss-store-files.stores",
        "windows.appx-packages.user",
    ] {
        assert!(!normal.iter().any(|i| i == id), "{id}");
        assert!(enabled.iter().any(|i| i == id), "{id}");
    }
    assert!(
        text.contains("Estimated transfer: 18 B (5 files/streams)"),
        "{text}"
    );
}

#[test]
fn software_estimates_count_the_same_file_once_across_independent_choices() {
    let root = tempfile::tempdir().unwrap();
    for (relative, bytes) in [
        (
            "Users/Alice/AppData/Local/Packages/Demo/Settings/settings.dat",
            2,
        ),
        ("Users/Alice/AppData/Local/npm-cache/_logs/install.log", 3),
        (
            "Users/Alice/AppData/Local/Packages/Demo/AC/INetCache/item",
            5,
        ),
        (
            "Users/Alice/AppData/Local/Packages/Demo/LocalState/document",
            7,
        ),
    ] {
        let path = root.path().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![0; bytes]).unwrap();
    }
    let run = preview_choices(root.path());
    let (normal, text) = run("\n?\n\n?\n\n?\n\n");
    for msg in [
        "Registry hives (2 B; 1 files/streams)? (Y/n/?)",
        "Software installation, updates and activity (3 B; 1 files/streams)? (y/N/?)",
        "Software caches, Cortana data and Android user disk (8 B; 2 files/streams)? (y/N/?)",
        "AppX package trees (can be large and private) (14 B; 3 files/streams)? (y/N/?)",
        "Existing registry and Group Policy choices are independent",
        "entire Windows Subsystem for Android user disk",
        "private messages, cookies and virtual disks",
        "Estimated transfer: 2 B (1 files/streams)",
    ] {
        assert!(text.contains(msg), "missing {msg} in {text}");
    }
    assert!(normal.iter().any(|id| id == "windows.registry.packages"));
    assert!(
        !normal.iter().any(
            |id| id.starts_with("windows.software") || id.starts_with("windows.appx-packages.")
        )
    );
    for (answers, bytes, count) in [
        ("y\ny\nn\nn\n", 5, 2),
        ("y\nn\ny\nn\n", 10, 3),
        ("y\nn\nn\ny\n", 14, 3),
        ("y\ny\ny\ny\n", 17, 4),
    ] {
        let (_, text) = run(answers);
        assert!(
            text.contains(&format!(
                "Estimated transfer: {bytes} B ({count} files/streams)"
            )),
            "{answers:?} {text}"
        );
    }
}

#[test]
fn server_estimates_keep_role_defaults_and_separate_logs_from_content() {
    let root = tempfile::tempdir().unwrap();
    for (relative, bytes) in [
        ("inetpub/wwwroot/SecretServer/log/shared.log", 2),
        ("MOVEitTransfer/Logs/DMZ_WEB.log", 3),
        ("MOVEitTransfer/wwwroot/human2.aspx", 7),
    ] {
        let path = root.path().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![0; bytes]).unwrap();
    }
    let run = preview_choices(root.path());
    let (normal, text) = run("\n?\n\n?\n\n");
    for msg in [
        "Server role artifacts (2 B; 1 files/streams)? (Y/n/?)",
        "Additional server logs, audit trails and traces (5 B; 2 files/streams)? (y/N/?)",
        "Server settings, web files and data stores (can be large) (7 B; 1 files/streams)? (y/N/?)",
        "Existing server role and Windows event log choices are independent",
        "Check authorization and free space",
        "Estimated transfer: 2 B (1 files/streams)",
    ] {
        assert!(text.contains(msg), "missing {msg} in {text}");
    }
    assert!(normal.iter().any(|id| id == "windows.iis"));
    assert!(!normal.iter().any(|id| id.starts_with("windows.server-")));
    for (answers, bytes, count) in [
        ("n\ny\nn\n", 5, 2),
        ("n\nn\ny\n", 7, 1),
        ("y\ny\ny\n", 12, 3),
    ] {
        let (_, text) = run(answers);
        assert!(
            text.contains(&format!(
                "Estimated transfer: {bytes} B ({count} files/streams)"
            )),
            "{answers:?}"
        );
    }
}

#[test]
fn communication_prompts_show_sizes_and_total_shared_files_once() {
    let root = tempfile::tempdir().unwrap();
    for (name, size) in [
        ("AppData/Roaming/Zoom/logs/one.log", 3),
        ("AppData/Roaming/Microsoft/Teams/desktop-config.json", 6),
        ("Documents/Zoom/meeting/recording.mp4", 4),
        ("AppData/Local/Microsoft/Outlook/inbox.ost", 5),
    ] {
        let p = root.path().join("Users/Alice").join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, vec![0; size]).unwrap();
    }
    let rules = Rules::load(kumade::catalog::DEFAULT_CATALOG).unwrap();
    let source = discovery::directory_source(root.path(), "C", "HOST").unwrap();
    let run = |answers: &str, explicit: &[String]| {
        let start = Choices {
            artifacts: wizard::default_artifacts(&rules, explicit),
            restrict_artifacts: !explicit.is_empty(),
            ..choices()
        };
        let preflight =
            |_: &Choices| discovery::build_plan(vec![source.clone()], &rules, explicit, false);
        let mut text = Vec::new();
        let mut prompt = Prompt::new(
            Cursor::new(format!("{answers}{}", "\n".repeat(16))),
            &mut text,
        );
        let picked = wizard::run(&mut prompt, preflight, &rules, start, false, false).unwrap();
        (picked.artifacts, String::from_utf8(text).unwrap())
    };
    // Activity, existing Mail and Collaboration, then large content.
    let (normal, text) = run("?\n\n\n\n?\n\n", &[]);
    assert!(text.contains("Additional communication activity (9 B; 2 files/streams)? (y/N/?)"));
    assert!(text.contains("chat caches (can be large) (9 B; 2 files/streams)? (y/N/?)"));
    assert!(text.contains("windows.comms.teams"));
    assert!(text.contains("Signal config.json can contain sensitive key material"));
    assert!(text.contains("windows.comms-content.zoom"));
    assert!(text.contains("Estimated transfer: 11 B (2 files/streams)"));
    assert!(!normal.iter().any(|id| id.starts_with("windows.comms")));
    assert!(
        run("y\n\n\n\n", &[])
            .1
            .contains("Estimated transfer: 14 B (3 files/streams)")
    );
    assert!(
        run("\n\n\ny\n", &[])
            .1
            .contains("Estimated transfer: 15 B (3 files/streams)")
    );
    assert!(
        run("y\n\n\ny\n", &[])
            .1
            .contains("Estimated transfer: 18 B (4 files/streams)")
    );
    let zoom = ["windows.comms.zoom".to_owned()];
    let (ids, narrow) = run("", &zoom);
    assert_eq!(ids, zoom);
    assert!(narrow.contains("Additional communication activity (3 B; 1 files/streams)? (Y/n/?)"));
    assert!(!narrow.contains("chat caches"));
}

#[test]
fn accepting_mail_does_not_enable_thunderbird_even_in_an_older_catalog() {
    let root = tempfile::tempdir().unwrap();
    for file in [
        "AppData/Local/Microsoft/Outlook/inbox.ost",
        "AppData/Roaming/Thunderbird/Profiles/one/logins.json",
        "AppData/Roaming/Thunderbird/Profiles/one/key4.db",
    ] {
        let path = root.path().join("Users/Alice").join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"x").unwrap();
    }
    let source = discovery::directory_source(root.path(), "C", "HOST").unwrap();
    let old_catalog = r#"
SchemaVersion: 1
Artifacts:
  - {Id: windows.outlook, Name: Outlook, Category: Mail, ProfilePatterns: ['AppData/Local/Microsoft/Outlook/**']}
  - {Id: windows.thunderbird, Name: Thunderbird, Category: Mail, ProfilePatterns: ['AppData/Roaming/Thunderbird/**']}
"#;
    for catalog in [kumade::catalog::DEFAULT_CATALOG, old_catalog] {
        let rules = Rules::load(catalog).unwrap();
        let preview = discovery::build_plan(vec![source.clone()], &rules, &[], false).unwrap();
        for (answer, include) in [("", false), ("y", true)] {
            let start = Choices {
                artifacts: wizard::default_artifacts(&rules, &[]),
                ..choices()
            };
            let input = format!("\n?\n{answer}\n{}", "\n".repeat(16));
            let mut text = Vec::new();
            let mut prompt = Prompt::new(Cursor::new(input), &mut text);
            let picked = wizard::run(
                &mut prompt,
                |_| Ok(preview.clone()),
                &rules,
                start,
                false,
                false,
            )
            .unwrap();
            let text = String::from_utf8(text).unwrap();
            assert!(text.contains("Full Thunderbird profiles including saved logins (2 B; 2 files/streams)? (y/N/?)"), "{text}");
            assert!(text.contains("including saved logins and key databases"));
            assert!(picked.artifacts.iter().any(|id| id == "windows.outlook"));
            assert_eq!(
                picked.artifacts.iter().any(|id| id == wizard::THUNDERBIRD),
                include
            );
            let plan =
                wizard::build_plan(vec![source.clone()], &rules, &picked.artifacts, false).unwrap();
            assert_eq!(plan.known_bytes, if include { 3 } else { 1 });
        }
    }
}

#[test]
fn dpapi_is_collected_only_on_request() {
    let r = Rules::load(kumade::catalog::DEFAULT_CATALOG).unwrap();
    assert!(r.has_family(wizard::DPAPI));
    let defaults = wizard::default_artifacts(&r, &[]);
    assert!(!defaults.iter().any(|id| id == wizard::DPAPI));
    assert!(defaults.iter().any(|id| id == "windows.registry.profiles"));
    assert_eq!(
        wizard::default_artifacts(&r, &[wizard::DPAPI.into()]),
        [wizard::DPAPI]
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
    let mut output = Vec::new();
    let selected = wizard::run(
        &mut Prompt::new(Cursor::new("\n".repeat(20)), &mut output),
        |_| Ok(preflight.clone()),
        &rules,
        choices(),
        false,
        false,
    )
    .unwrap();
    assert!(
        String::from_utf8(output)
            .unwrap()
            .contains("Core (0 B; 1 files/streams)? (Y/n/?)")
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

// macOS file systems reject filenames that are not valid UTF-8 (EILSEQ), so the fixture
// below can't be created there. The wizard and discovery code under test is the same on
// every Unix platform.
#[cfg(all(unix, not(target_os = "macos")))]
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
        &[
            "--artifact",
            "windows.prefetch",
            "--artifact",
            "windows.paging",
        ],
        &"\n".repeat(20),
    );
    assert_eq!(
        result.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("[discovery incomplete]? (Y/n/?)"));
    let run = fs::read_dir(temp.path().join("results"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let plan: Plan = serde_json::from_reader(
        fs::File::open(run.join(kumade::paths::record("Plan.json"))).unwrap(),
    )
    .unwrap();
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
            |_| Ok(plan.clone()),
            &rules,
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
    let mut io = Prompt::new(Cursor::new(b"\n\n\n\n\n\n\n\n\n\n"), Vec::new());
    let c = wizard::run(&mut io, |_| Ok(p.clone()), &r, choices(), false, false).unwrap();
    assert_eq!(c.artifacts, vec!["windows.prefetch"]);
    assert!(!c.vss && !c.entropy && !c.yara && !c.file_yara && !c.unsigned_pe && !c.live_info);
    assert!(!c.low_priority);
    assert_eq!(c.threads, 4);
    assert!(c.case.metadata.is_empty() && !c.case.case_in_name);
    // The persistence hunt and its files are on by default.
    assert!(c.persistence);
    assert_eq!(c.output, Output::Directory);
}

#[test]
fn wizard_can_select_only_yara_hits_and_a_forge_tier() {
    let (_t, p, r) = fixture();
    let mut input = Prompt::new(Cursor::new(b"n\nn\nn\ny\n2\nn\nn\n\n\n\n\n"), Vec::new());
    let chosen = wizard::run(&mut input, |_| Ok(p.clone()), &r, choices(), false, false).unwrap();
    assert!(chosen.artifacts.is_empty());
    assert!(chosen.file_yara && !chosen.entropy && !chosen.yara && !chosen.persistence);
    assert_eq!(chosen.file_ruleset, kumade::yara_scan::RuleSet::Extended);
}
#[test]
fn selecting_nothing_never_means_collect_everything() {
    let (_t, p, r) = fixture();
    let mut io = Prompt::new(Cursor::new(b"n\nn\nn\nn\n\n\n"), Vec::new());
    assert!(wizard::run(&mut io, |_| Ok(p.clone()), &r, choices(), false, false).is_err());
    let p = wizard::build_plan(p.sources, &r, &[], false).unwrap();
    assert!(p.files.is_empty());
    assert!(p.coverage.iter().all(|r| r.status == "Excluded"));
}
#[test]
fn explicit_artifact_scope_is_not_expanded_to_other_category_members() {
    let (_t, p, r) = fixture();
    let mut c = choices();
    c.restrict_artifacts = true;
    let mut io = Prompt::new(Cursor::new(b"\n\n\n\n\n\n\n\n\n"), Vec::new());
    let c = wizard::run(&mut io, |_| Ok(p.clone()), &r, c, false, false).unwrap();
    assert_eq!(c.artifacts, vec!["windows.prefetch"]);
}
#[test]
fn declining_credentials_keeps_system_profile_secrets_out_of_registry_collection() {
    let t = tempfile::tempdir().unwrap();
    let config = Path::new("Windows/System32/config");
    let registry = [
        "SYSTEM",
        "SOFTWARE.LOG1",
        "RegBack/SAM",
        "TxR/registry.regtrans-ms",
        "systemprofile/NTUSER.DAT",
        "systemprofile/AppData/Local/Microsoft/Windows/UsrClass.dat.LOG2",
    ];
    let credentials = [
        "systemprofile/AppData/Local/Microsoft/Credentials/sample",
        "systemprofile/AppData/Roaming/Microsoft/Protect/sample",
        "systemprofile/AppData/Roaming/Microsoft/Vault/sample",
    ];
    let reports = [
        "systemprofile/AppData/Local/Microsoft/Windows/WER/ReportQueue/App/mini.mdmp",
        "systemprofile/AppData/Local/Microsoft/Windows/WER/ReportQueue/App/heap.hdmp",
    ];
    for path in registry.iter().chain(&credentials).chain(&reports) {
        let file = t.path().join(config).join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        // Planning reads SYSTEM for the NTDS folders of windows.dc, so it must be a hive.
        let content: &[u8] = if *path == "SYSTEM" {
            include_bytes!("fixtures/persistence/synthetic/SYSTEM")
        } else {
            b"fixture"
        };
        fs::write(file, content).unwrap();
    }
    let source = discovery::directory_source(t.path(), "C", "HOST").unwrap();
    let rules = Rules::load(kumade::catalog::DEFAULT_CATALOG).unwrap();
    let preview = discovery::build_plan(vec![source], &rules, &[], false).unwrap();
    let initial = Choices {
        artifacts: wizard::default_artifacts(&rules, &[]),
        persistence: false,
        ..choices()
    };
    assert!(!initial.artifacts.iter().any(|id| id == wizard::DPAPI));
    // Accept Registry and decline Process Execution (WER). Credentials (DPAPI)
    // defaults to No like the remaining questions, so Enter declines it.
    let answers = format!("y\nn\n{}", "\n".repeat(11));
    let mut prompt = Prompt::new(Cursor::new(answers), Vec::new());
    let preflight = |_: &Choices| Ok(preview.clone());
    let selected = wizard::run(&mut prompt, preflight, &rules, initial, false, false).unwrap();
    let plan = wizard::build_plan(preview.sources, &rules, &selected.artifacts, false).unwrap();
    assert!(
        plan.coverage
            .iter()
            .any(|c| c.artifact_id == "windows.dpapi" && c.status == "Excluded")
    );
    let paths = |files: &[PlannedFile]| {
        files
            .iter()
            .map(|f| f.relative_path.clone())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let expected = registry.map(|p| config.join(p));
    assert_eq!(paths(&plan.files), expected.clone().into());
    // Discovery estimates optional inputs too. Only the WER content choice can
    // collect a heap dump, even under the system registry directory.
    let heap = preview
        .files
        .iter()
        .find(|file| file.relative_path == config.join(reports[1]))
        .unwrap();
    assert_eq!(heap.artifacts, ["windows.wer-content.attachments"]);
    assert!(!selected.artifacts.contains(&heap.artifacts[0]));
    let all = expected
        .into_iter()
        .chain(credentials.map(|p| config.join(p)))
        .chain(reports.map(|p| config.join(p)));
    assert_eq!(paths(&preview.files), all.collect());
}

fn cli(t: &Path, args: &[&str], answers: &str) -> std::process::Output {
    let source = t.join("source");
    let output = t.join("results");
    let catalog = t.join("catalog.yaml");
    fs::write(&catalog,"SchemaVersion: 1\nArtifacts:\n - {Id: windows.prefetch, Name: Prefetch, Category: Core, Patterns: ['Windows/Prefetch/*']}\n - {Id: windows.paging, Name: Paging, Category: Memory, Patterns: ['swapfile.sys']}\n").unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kumade"));
    cmd.arg("collect")
        .arg("--allow-same-volume-output")
        .arg("-d")
        .arg(source)
        .arg("-o")
        .arg(output)
        .arg("--catalog")
        .arg(catalog);
    if !args.contains(&"--reserve-mib") {
        cmd.args(["--reserve-mib", "0"]);
    }
    cmd.args(args);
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
    fs::read_to_string(root.join(kumade::paths::record("Manifest.jsonl")))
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
    assert!(!text.contains("Collection settings:"));
    assert!(
        text.replace("\r\n", "\n")
            .contains("Start collection? (Y/n/?): \n\n")
    );
    assert!(text.contains("Custom paging artifacts (6 B; 1 files/streams)? (y/N/?)"));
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
fn cli_space_preflight_reports_only_selected_bytes_and_leaves_no_output() {
    let (t, _, _) = fixture();
    let result = cli(
        t.path(),
        &["--reserve-mib", "4398046511104"],
        &"\n".repeat(20),
    );
    assert_eq!(result.status.code(), Some(2));
    let message = String::from_utf8_lossy(&result.stderr);
    assert!(
        message.contains("Insufficient destination space")
            && message.contains("8 B estimated")
            && message.contains("short by"),
        "{message}"
    );
    assert!(!t.path().join("results").exists());

    let result = cli(
        t.path(),
        &["-w", "-m", "--reserve-mib", "4398046511104"],
        "",
    );
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("Insufficient destination space"));
    assert!(
        !t.path().join("results").exists(),
        "early staging must not start"
    );
}

fn collected_root(t: &Path) -> PathBuf {
    let mut results = fs::read_dir(t.join("results")).unwrap();
    let root = results.next().unwrap().unwrap().path();
    assert!(results.next().is_none());
    root
}

fn verify_case(root: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_kumade"))
        .env("NO_COLOR", "1")
        .arg("verify")
        .arg(root)
        .output()
        .unwrap()
}

#[test]
fn wizard_records_case_details_and_verifies_the_sealed_values() {
    let (t, _, _) = fixture();
    let answers = format!(
        "{}?\ny\nIR-042\n山田 太郎\nDisk A\n保全済み\n\ny\ny\n",
        "\n".repeat(if cfg!(windows) { 11 } else { 8 }),
    );
    let out = cli(t.path(), &["--computer", "HOST"], &answers);
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("Add an optional case ID"));
    let root = collected_root(t.path());
    let name = root.file_name().unwrap().to_str().unwrap();
    assert!(
        name.starts_with("HOST_") && name.ends_with("_IR-042"),
        "{name}"
    );
    let read = |file| -> serde_json::Value {
        serde_json::from_slice(&fs::read(root.join(kumade::paths::record(file))).unwrap()).unwrap()
    };
    for file in ["Run.json", "Summary.json"] {
        let record = read(file);
        assert_eq!(record["CaseId"], "IR-042");
        assert_eq!(record["Examiner"], "山田 太郎");
        assert_eq!(record["Notes"], serde_json::json!(["Disk A", "保全済み"]));
    }
    let verified = verify_case(&root);
    assert!(verified.status.success(), "{verified:?}");
    let text = String::from_utf8(verified.stdout).unwrap();
    for line in [
        "Case ID: IR-042",
        "Examiner: 山田 太郎",
        "Note: Disk A",
        "Note: 保全済み",
    ] {
        assert!(text.contains(line), "{text}");
    }
    assert!(text.find("Disk A") < text.find("保全済み"));

    // A mismatch must not print either set of details, even if the edited
    // record's own checksum was also updated in the seal.
    let mut seal = read("Seal.json");
    for file in ["Run.json", "Summary.json"] {
        let path = kumade::paths::record(file);
        let original = fs::read(root.join(&path)).unwrap();
        let mut changed = read(file);
        changed["Notes"][0] = "Replaced".into();
        let bytes = serde_json::to_vec(&changed).unwrap();
        fs::write(root.join(&path), &bytes).unwrap();
        let invalid = verify_case(&root);
        assert!(!invalid.status.success());
        assert!(String::from_utf8_lossy(&invalid.stderr).contains("Sealed metadata differs"));
        assert!(!String::from_utf8_lossy(&invalid.stdout).contains("IR-042"));
        let original_hash = seal["MetadataSHA256"][&path].take();
        seal["MetadataSHA256"][&path] = sha256(&bytes).into();
        let write_seal = |seal: &serde_json::Value| {
            fs::write(
                root.join(kumade::paths::record("Seal.json")),
                serde_json::to_vec(seal).unwrap(),
            )
            .unwrap()
        };
        write_seal(&seal);
        let inconsistent = verify_case(&root);
        assert!(!inconsistent.status.success());
        assert!(String::from_utf8_lossy(&inconsistent.stderr).contains("Case information differs"));
        assert!(!String::from_utf8_lossy(&inconsistent.stdout).contains("IR-042"));
        fs::write(root.join(&path), original).unwrap();
        seal["MetadataSHA256"][&path] = original_hash;
        write_seal(&seal);
    }
}

#[test]
fn unattended_case_details_are_optional_and_the_name_is_opt_in() {
    for args in [
        &["-w"][..],
        &["-w", "--examiner", "First Responder"],
        &["-b", "--case", "Incident/123", "--note", "A", "--note", "B"],
    ] {
        let (t, _, _) = fixture();
        let run = cli(t.path(), args, "");
        assert!(run.status.success(), "{run:?}");
        if args.contains(&"-b") {
            assert!(run.stdout.is_empty());
        }
        let root = collected_root(t.path());
        assert!(
            !root
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .contains("Incident")
        );
        let (_, complete, case) = kumade::verify::verify_with_case(&root).unwrap();
        assert!(complete);
        if args.contains(&"--note") {
            assert_eq!(case.case_id.as_deref(), Some("Incident/123"));
            assert_eq!(case.notes, ["A", "B"]);
        } else if args.contains(&"--examiner") {
            assert_eq!(case.examiner.as_deref(), Some("First Responder"));
            assert!(case.case_id.is_none());
        } else {
            assert!(case.is_empty());
            for name in ["Run.json", "Summary.json"] {
                let json: serde_json::Value = serde_json::from_slice(
                    &fs::read(root.join(kumade::paths::record(name))).unwrap(),
                )
                .unwrap();
                for field in ["CaseId", "Examiner", "Notes"] {
                    assert!(json.get(field).is_none());
                }
            }
            let out = verify_case(&root);
            assert!(out.status.success());
            assert!(!String::from_utf8_lossy(&out.stdout).contains("Case ID"));
        }
    }
}

#[test]
fn wizard_keeps_command_line_case_details_and_appends_notes() {
    let (t, _, _) = fixture();
    let answers = format!(
        "{}y\nSecond\n\n\n\n",
        "\n".repeat(if cfg!(windows) { 11 } else { 8 })
    );
    let out = cli(
        t.path(),
        &[
            "--case",
            "IR-123",
            "--examiner",
            "Initials",
            "--note",
            "First",
        ],
        &answers,
    );
    assert!(out.status.success(), "{out:?}");
    let root = collected_root(t.path());
    let (_, _, case) = kumade::verify::verify_with_case(&root).unwrap();
    assert_eq!(case.case_id.as_deref(), Some("IR-123"));
    assert_eq!(case.examiner.as_deref(), Some("Initials"));
    assert_eq!(case.notes, ["First", "Second"]);
}

#[test]
fn remote_wizard_accepts_full_length_notes_without_a_naming_question() {
    let (_t, plan, rules) = fixture();
    let mut start = choices();
    start.output = Output::Sftp;
    start.output_explicit = true;
    let note = "x".repeat(4096);
    let input = format!("{}y\r\nIR-042\r\n\r\n{note}\r\n\r\ny\r\n", "\r\n".repeat(8));
    let mut output = Vec::new();
    let selected = wizard::run(
        &mut Prompt::new(Cursor::new(input), &mut output),
        |_| Ok(plan.clone()),
        &rules,
        start,
        false,
        false,
    )
    .unwrap();
    assert_eq!(selected.case.metadata.notes, [note]);
    assert!(!selected.case.case_in_name);
    assert!(
        !String::from_utf8(output)
            .unwrap()
            .contains("Include the case ID")
    );
}

#[test]
fn invalid_case_details_fail_before_creating_output() {
    for args in [
        &["-w", "--case-in-name"][..],
        &["-w", "--examiner", "   "],
        &["-w", "--note", "a\nb"],
        &["-w", "--case", "\u{1b}[2J"],
        &["-w", "--case", &"x".repeat(257)],
        &["-w", "--case", &"/".repeat(100), "--case-in-name"],
    ] {
        let (t, _, _) = fixture();
        let out = cli(t.path(), args, "");
        assert!(!out.status.success(), "{out:?}");
        assert!(!t.path().join("results").exists());
    }
}

#[test]
fn interactive_low_priority_keeps_progress_and_enforces_the_worker_limit() {
    let (t, _p, _r) = fixture();
    // Take the collection defaults, ask for help and opt in. Three workers
    // must be rejected even with -T 8. Accept the capped default and start.
    let answers = format!(
        "\n\n\n\n\n\n{}?\ny\n3\n\n\n\n",
        if cfg!(windows) { "\n\n\n" } else { "" }
    );
    let out = cli(t.path(), &["-T", "8"], &answers);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("Low priority (up to 2 acquisition workers)? (y/N/?)"));
    assert!(text.contains("Collection can take longer"));
    assert!(text.contains("Enter a number from 1 through 2"));
    assert!(text.contains("Acquisition workers [2, ?]"));
    assert!(text.contains("Threads: 2"));
    let case = fs::read_dir(t.path().join("results"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let run: serde_json::Value =
        serde_json::from_slice(&fs::read(case.join(kumade::paths::record("Run.json"))).unwrap())
            .unwrap();
    assert_eq!(run["LowPriorityRequested"], true);
    assert_eq!(run["AcquisitionWorkers"], 2);
}

#[test]
fn cli_wizard_can_include_paging() {
    let (t, _p, _r) = fixture();
    // Windows also asks about VHDX, E01 and ZIP output.
    let answers = format!(
        "\ny\n\n\n\n\n{}\n2\n\n\n",
        if cfg!(windows) { "\n\n\n" } else { "" }
    );
    let o = cli(t.path(), &[], &answers);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(manifest(t.path()).len(), 2);
}
#[test]
fn cli_eof_and_cancellation_create_no_collection() {
    for input in [
        "".to_string(),
        "q\n".to_string(),
        "QUIT\n".to_string(),
        format!(
            "\n\n\n\n\n\n{}\n\n\nn\n",
            if cfg!(windows) { "\n\n\n" } else { "" }
        ),
    ] {
        let (t, _p, _r) = fixture();
        let o = cli(t.path(), &[], &input);
        assert_eq!(o.status.code(), Some(2));
        let stderr = String::from_utf8(o.stderr).unwrap();
        let message = console::strip_ansi_codes(&stderr);
        if input.is_empty() {
            assert!(message.trim().starts_with("Error: Wizard input ended"));
        } else {
            assert_eq!(
                message.trim(),
                "Wizard cancelled; collection was not started"
            );
        }
        assert!(!t.path().join("results").exists());
    }
}
#[test]
fn unattended_mode_uses_safe_defaults_and_can_explicitly_include_paging() {
    for (args, paging) in [
        (&["-w"][..], false),
        (&["--no-wizard"][..], false),
        (
            &[
                "-w",
                "--artifact",
                "windows.prefetch",
                "--artifact",
                "windows.paging",
            ][..],
            true,
        ),
        (
            &[
                "--yes",
                "--artifact",
                "windows.prefetch",
                "--artifact",
                "windows.paging",
            ][..],
            true,
        ),
    ] {
        let (t, _p, _r) = fixture();
        let o = cli(t.path(), args, "");
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let text = String::from_utf8_lossy(&o.stdout);
        assert!(!text.contains("(Y/n/?):"));
        assert!(text.contains("Collection settings:"));
        assert!(text.contains("Core (8 B; 1 files/streams): Enabled"));
        assert!(text.contains("Directory output: Enabled"));
        assert!(text.contains(if paging {
            "Custom paging artifacts (6 B; 1 files/streams): Enabled"
        } else {
            "Custom paging artifacts: Disabled"
        }));
        let rows = manifest(t.path());
        assert_eq!(rows.len(), if paging { 2 } else { 1 });
        assert_eq!(
            rows.iter().any(|r| r.source_path.ends_with("swapfile.sys")),
            paging
        );
    }
}
#[test]
fn unattended_summary_distinguishes_empty_files_from_missing_files_and_respects_quiet() {
    for quiet in [false, true] {
        let (t, _p, _r) = fixture();
        let source = t.path().join("source");
        fs::write(source.join("Windows/Prefetch/ONE.pf"), b"").unwrap();
        fs::rename(source.join("swapfile.sys"), source.join("other.sys")).unwrap();
        let mut args = vec![
            "--no-wizard",
            "--artifact",
            "windows.prefetch",
            "--artifact",
            "windows.paging",
        ];
        if quiet {
            args.push("-q");
        }
        let o = cli(t.path(), &args, "");
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let text = String::from_utf8_lossy(&o.stdout);
        assert_eq!(text.contains("Collection settings:"), !quiet);
        if !quiet {
            assert!(text.contains("Core (0 B; 1 files/streams): Enabled"));
            assert!(text.contains("Custom paging artifacts (0 B; 0 files/streams): Skipped"));
            assert!(text.contains("RAM capture: Disabled"));
        }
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
        case: Default::default(),
        priority: None,
        live_info: None,
        early: None,
        file_scan: None,
        persistence: None,
        entropy: None,
        unsigned_pe: None,
        html_summary: None,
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
    fs::write(
        root.join(kumade::paths::scan_result("YaraScan/Failure.json")),
        b"tampered",
    )
    .unwrap();
    assert!(kumade::verify::verify(&root).is_err());
}

#[test]
fn overlong_input_is_rejected_before_collection() {
    let input = "y".repeat(10000);
    let mut p = Prompt::new(Cursor::new(input), Vec::new());
    assert!(p.yes("long", true, "help").is_err());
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
        case: Default::default(),
        priority: None,
        live_info: None,
        early: None,
        file_scan: None,
        persistence: None,
        entropy: None,
        unsigned_pe: None,
        html_summary: None,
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
    fs::write(
        root.join(kumade::paths::scan_result("YaraScan/Summary.json")),
        b"tampered",
    )
    .unwrap();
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
    let mut io = Prompt::new(Cursor::new(b"\n\n\n\n\n\n\n\n\n\n"), Vec::new());
    let c = wizard::run(&mut io, |_| Ok(p.clone()), &r, choices(), false, false).unwrap();
    assert_eq!(c.artifacts, vec!["windows.prefetch"]);
}

#[test]
fn cli_wizard_sizes_the_paging_family_added_to_an_explicit_scope() {
    let (t, _p, _r) = fixture();
    let o = cli(
        t.path(),
        &[
            "--artifact",
            "windows.prefetch",
            "--artifact",
            "windows.paging",
        ],
        &"\n".repeat(20),
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(
        text.contains("Custom paging artifacts (6 B; 1 files/streams)? (Y/n/?)"),
        "{text}"
    );
    assert!(
        text.contains("Estimated transfer: 14 B (2 files/streams)"),
        "{text}"
    );
    assert_eq!(manifest(t.path()).len(), 2);
}

#[test]
fn live_collection_starts_with_opt_in_ram_and_its_size() {
    let (_t, p, r) = fixture();
    let mut c = choices();
    c.memory_bytes = Some(4 * 1024 * 1024 * 1024);
    let mut output = Vec::new();
    let c = wizard::run(
        &mut Prompt::new(Cursor::new("\n".repeat(30)), &mut output),
        |_| Ok(p.clone()),
        &r,
        c,
        true,
        true,
    )
    .unwrap();
    assert!(!c.memory);
    assert!(
        String::from_utf8(output)
            .unwrap()
            .starts_with("\nCollection wizard:\nRAM capture (4.0 GiB)? (y/N/?): ")
    );
}

#[test]
fn ram_compression_is_asked_only_after_ram_capture_is_enabled() {
    const RAM: &str = "RAM capture (4.0 GiB)? ";
    const COMPRESS: &str = "Compress RAM dump? ";
    // (answers, --memory-compress default, expected RAM, expected compression)
    for (answers, flag, memory, compress) in [
        ("y\ny\n", false, true, true),
        ("y\nn\n", false, true, false),
        ("y\n\n", false, true, false),
        ("n\n", false, false, false),
        ("y\n\n", true, true, true),
        ("n\n", true, false, false),
    ] {
        let (_t, p, r) = fixture();
        let mut c = choices();
        c.memory_bytes = Some(4 << 30);
        c.memory_compress = flag;
        c.output_explicit = true;
        let mut output = Vec::new();
        let input = format!("{answers}{}", "\n".repeat(30));
        let c = wizard::run(
            &mut Prompt::new(Cursor::new(input), &mut output),
            |_| Ok(p.clone()),
            &r,
            c,
            true,
            true,
        )
        .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert_eq!((c.memory, c.memory_compress), (memory, compress), "{text}");
        assert_eq!(text.contains(COMPRESS), memory, "{text}");
        if memory {
            let default = if flag { "(Y/n/?)" } else { "(y/N/?)" };
            assert!(text.contains(&format!("{COMPRESS}{default}: ")), "{text}");
            assert!(position(&text, RAM) < position(&text, COMPRESS), "{text}");
            assert!(
                position(&text, COMPRESS) < position(&text, "Live system inventory? "),
                "{text}"
            );
            assert_eq!(
                text.contains("RAM: 4.0 GiB before compression)"),
                compress,
                "{text}"
            );
        }
    }
}

#[test]
fn new_and_historical_snapshots_are_independent_and_history_is_selected_before_sizing() {
    use kumade::vss_history::Selection;
    let (t, p, r) = fixture();
    let old_root = t.path().join("historical-volume");
    fs::create_dir_all(old_root.join("Windows/Prefetch")).unwrap();
    fs::write(old_root.join("Windows/Prefetch/ONE.pf"), b"older").unwrap();
    let old_source = discovery::directory_source(&old_root, "C-VSS-test", "HOST").unwrap();
    for (new, history, initial, expected) in [
        ("", "", None, None),
        ("y", "", None, None),
        ("n", "y", None, Some(Selection::All)),
        ("y", "y", None, Some(Selection::All)),
        (
            "y",
            "",
            Some(Selection::Newest(2)),
            Some(Selection::Newest(2)),
        ),
        ("n", "n", Some(Selection::Newest(2)), None),
    ] {
        let mut c = choices();
        c.vss_snapshots = initial;
        c.output_explicit = true;
        let answers = format!("n\nn\n{new}\n{history}\n{}", "\n".repeat(25));
        let mut output = Vec::new();
        let selected = wizard::run(
            &mut Prompt::new(Cursor::new(answers), &mut output),
            |choices| {
                assert_eq!(choices.vss_snapshots, expected);
                let mut sources = p.sources.clone();
                if choices.vss_snapshots.is_some() {
                    sources.push(old_source.clone());
                }
                discovery::build_plan(sources, &r, &[], false)
            },
            &r,
            c,
            true,
            true,
        )
        .unwrap();
        assert_eq!(selected.vss, new == "y");
        assert_eq!(selected.vss_snapshots, expected);
        let output = String::from_utf8(output).unwrap();
        let estimate = if expected.is_some() {
            "13 B (2 files/streams)"
        } else {
            "8 B (1 files/streams)"
        };
        assert!(
            output.contains(&format!("Estimated transfer: {estimate}")),
            "{output}"
        );
    }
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
fn separate_forge_bundles_in_the_wizard_and_explicit_file_scan_opt_out() {
    use kumade::yara_scan::RuleSet::{Extended, Full};
    let (_temp, plan, r) = ordered_fixture();
    let ask = |skip_files: bool, answers: &str| {
        let mut c = choices();
        c.output_explicit = true;
        c.memory_unavailable = Some("No memory tool".into());
        c.no_yara_file_scan = skip_files;
        let mut output = Vec::new();
        let c = wizard::run(
            &mut Prompt::new(Cursor::new(answers), &mut output),
            |_| Ok(plan.clone()),
            &r,
            c,
            true,
            true,
        )
        .unwrap();
        (c, String::from_utf8(output).unwrap())
    };
    // Live inventory, two VSS options, NTFS, events, process scan and bundle,
    // execution, paging, entropy, file scan and bundle, EXE, hunter, low priority, workers, case details, confirm.
    let (scans, text) = ask(false, "\n\n\n\n\ny\n2\n\n\n\ny\n3\n\n\n\n\n\n\n");
    assert!(scans.yara && scans.file_yara, "{text}");
    assert_eq!((scans.yara_ruleset, scans.file_ruleset), (Extended, Full));
    for skip in [false, true] {
        let (off, text) = ask(skip, &"\n".repeat(20));
        assert!(!off.yara && !off.file_yara);
        assert!(!text.contains("YARA Forge rules (1 Core"));
        assert_eq!(
            text.contains("Scan files with YARA and collect matches"),
            !skip
        );
    }
}

#[test]
fn questions_follow_acquisition_order_and_skip_unavailable_or_empty_items() {
    let (_t, p, r) = ordered_fixture();
    let mut c = choices();
    c.artifacts = r.catalog.artifacts.iter().map(|a| a.id.clone()).collect();
    c.output_explicit = true;
    c.memory = true;
    c.memory_bytes = Some(4 << 30);
    c.memory_unavailable = Some("DumpIt.exe was not found".into());
    let mut output = Vec::new();
    let c = wizard::run(
        &mut Prompt::new(Cursor::new("\n".repeat(30)), &mut output),
        |_| Ok(p.clone()),
        &r,
        c,
        true,
        true,
    )
    .unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(text.starts_with("\nCollection wizard:\n"), "{text}");
    assert!(!text.contains("Sizes are estimated"), "{text}");
    let order = [
        "RAM capture (4.0 GiB) cannot be enabled because DumpIt.exe was not found.",
        "Live system inventory? (Y/n/?): ",
        "Copy from new VSS snapshot? (y/N/?): ",
        "Historical VSS snapshots? (y/N/?): ",
        "NTFS and file system artifacts (3 B; 1 files/streams)? (Y/n/?): ",
        "Windows event logs (6 B; 1 files/streams)? (Y/n/?): ",
        "Process-memory YARA scan? (y/N/?): ",
        "Process execution artifacts (8 B; 1 files/streams)? (Y/n/?): ",
        "Accounts (0 B; 0 files/streams) skipped",
        "Custom paging artifacts (6 B; 1 files/streams)? (Y/n/?): ",
        "High-entropy PE scan? (y/N/?): ",
        "Collect unsigned EXE candidates? (y/N/?): ",
        "Low priority (up to 2 acquisition workers)? (y/N/?): ",
        "Acquisition workers [4, ?]: ",
        "Add case information? (y/N/?): ",
        "Estimated transfer: 23 B (4 files/streams)",
        "Start collection? (Y/n/?): ",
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
    let mut c = choices();
    c.output_explicit = true;
    c.vss_unavailable = Some("Kumade is not running as Administrator".into());
    c.yara_unavailable = Some("this Kumade build does not match the Windows architecture".into());
    let mut output = Vec::new();
    // RAM, inventory, Core, paging, entropy, file YARA, unsigned PE, persistence, low priority, workers, case details, start.
    let c = wizard::run(
        &mut Prompt::new(Cursor::new("n\nn\n\n\n\n\n\n\n\n\n\n\n"), &mut output),
        |_| Ok(p.clone()),
        &r,
        c,
        true,
        true,
    )
    .unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains(
        "VSS snapshot options are unavailable because Kumade is not running as Administrator."
    ));
    assert!(text.contains("Process-memory YARA scan cannot be enabled because this Kumade build does not match the Windows architecture."));
    assert!(!c.vss && !c.yara && !c.memory && !c.live_info);
    assert_eq!(c.artifacts, vec!["windows.prefetch"]);
}

#[test]
fn colored_prompts_use_kumade_colors() {
    let (_t, p, r) = ordered_fixture();
    let mut c = choices();
    c.output_explicit = true;
    c.memory_unavailable = Some("DumpIt.exe was not found".into());
    let mut output = Vec::new();
    wizard::run(
        &mut Prompt::new(Cursor::new("\n".repeat(30)), &mut output).colored(true),
        |_| Ok(p.clone()),
        &r,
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
        text.contains("\x1b[38;2;255;0;0mRAM capture cannot be enabled"),
        "{text:?}"
    );
    assert!(
        text.contains("\x1b[38;2;255;165;0mAccounts (0 B; 0 files/streams) skipped\x1b[0m"),
        "{text:?}"
    );
    for (question, choices) in [
        ("Live system inventory?", "(Y/n/?):"),
        ("Copy from new VSS snapshot?", "(y/N/?):"),
        ("Add case information?", "(y/N/?):"),
        ("Start collection?", "(Y/n/?):"),
    ] {
        assert!(
            text.contains(&format!(
                "\x1b[38;2;0;255;0m{question}\x1b[0m \x1b[38;2;255;255;255m{choices}\x1b[0m "
            )),
            "{text:?}"
        );
    }
    assert!(text.contains("\x1b[38;2;0;255;0mAcquisition workers [4, ?]: \x1b[0m"));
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

#[test]
fn wizard_can_select_only_unsigned_pe_collection() {
    let (_t, plan, rules) = fixture();
    let mut prompt = Prompt::new(Cursor::new(b"n\nn\nn\nn\ny\nn\n\n\n\n\n"), Vec::new());
    let choice = wizard::run(
        &mut prompt,
        |_| Ok(plan.clone()),
        &rules,
        choices(),
        false,
        false,
    )
    .unwrap();
    assert!(choice.unsigned_pe && choice.artifacts.is_empty());
    assert!(!choice.persistence && !choice.entropy && !choice.file_yara);
}

fn check_optional_preview(examples: &[(&str, &str, &str)]) {
    let root = tempfile::tempdir().unwrap();
    for file in std::iter::once("Users/Alice/NTUSER.DAT").chain(examples.iter().map(|e| e.0)) {
        let path = root.path().join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"x").unwrap();
    }
    let run = preview_choices(root.path());
    let (defaults, text) = run(&"?\n\n".repeat(examples.len() + 1));
    let (added, summary) = run(&"y\n".repeat(examples.len() + 1));
    assert!(
        text.contains("Estimated transfer: 1 B (1 files/streams)"),
        "{text}"
    );
    for &(_, id, label) in examples {
        let prompt = format!("{label} (1 B; 1 files/streams)? (y/N/?)");
        assert!(text.contains(&prompt), "missing {prompt} in {text}");
        assert!(!defaults.iter().any(|key| key == id), "{id}");
        assert!(added.iter().any(|key| key == id), "{id}");
    }
    let n = examples.len() + 1;
    assert!(
        summary.contains(&format!("Estimated transfer: {n} B ({n} files/streams)")),
        "{summary}"
    );
}

#[test]
fn logs_wizard_prices_traces_and_wer_attachments_separately() {
    check_optional_preview(&[
        (
            "Windows/PFRO.log",
            "windows.system-logs.operations",
            "Additional Windows, management and Office logs",
        ),
        (
            "Windows/System32/SleepStudy/SleepStudyTraceSession.etl",
            "windows.system-traces.power",
            "Windows diagnostic traces and performance logs",
        ),
        (
            "ProgramData/Microsoft/Windows/WER/ReportQueue/AppCrash/report.dmp",
            "windows.wer-content.attachments",
            "Windows Error Reporting attachments (large and private)",
        ),
    ]);
}

#[test]
fn account_preferences_logs_and_command_history_have_separate_estimates() {
    check_optional_preview(&[
        (
            "Users/Alice/.snowsql/log",
            "windows.account-logs.snowflake",
            "Account events and client diagnostic logs",
        ),
        (
            "Users/Alice/.azure/azureProfile.json",
            "windows.account-profiles.azure",
            "Account preferences and aliases (sensitive)",
        ),
        (
            "Users/Alice/.snowsql/history",
            "windows.account-history.snowflake",
            "Account command history and output (sensitive)",
        ),
    ]);
}

#[test]
fn startup_collection_choices_show_separate_costs() {
    check_optional_preview(&[
        (
            "Windows/System32/WDI/LogFiles/StartupInfo/Sample.xml",
            "windows.startup-files.startup-info",
            "Startup scripts, Office projects and configuration",
        ),
        (
            "Windows/System32/Magnify.exe",
            "windows.startup-binaries.accessibility",
            "Startup program and library locations",
        ),
        (
            "Windows/System32/drivers/driver.sys",
            "windows.driver-files.system",
            "Windows driver binaries (can be large)",
        ),
        (
            "Windows/System32/wbem/Repository.001/OBJECTS.DATA",
            "windows.wmi-backups.repository",
            "Numbered WMI repository backups (can be large)",
        ),
    ]);
}

#[test]
fn file_selection_previews_charge_only_the_chosen_groups() {
    check_optional_preview(&[
        (
            "Users/Alice/AppData/Local/pCloud/data.db",
            "windows.file-activity.pcloud",
            "File history and sync client metadata",
        ),
        (
            "Users/Alice/AppData/Roaming/NewsLeecher/downloaded.dat",
            "windows.transfer-history.newsleecher",
            "Transfer client history and queues",
        ),
        (
            "Users/Alice/Pictures/Screenshots/snippet.png",
            "windows.file-content.screen-clips",
            "Recovered documents, screenshots and selected transfer files (sensitive)",
        ),
        (
            "Users/Alice/Box Sync/Report.pdf",
            "windows.sync-content.box",
            "Local sync content (large, sensitive, live Windows skips placeholder folders)",
        ),
    ]);
}

#[test]
fn execution_previews_separate_commands_output_and_clipboard() {
    check_optional_preview(&[
        (
            "Users/Alice/AppData/Local/Microsoft/CLR_v4.0_32/UsageLogs/Client.exe.log",
            "windows.execution-traces.clr",
            "Additional execution and application traces",
        ),
        (
            "Users/Alice/.zsh_history",
            "windows.command-history.shells",
            "Shell histories and Git activity (sensitive)",
        ),
        (
            "Users/Alice/Documents/PowerShell_transcript.Sample.txt",
            "windows.command-output.transcripts",
            "Command output, transcripts and job results (sensitive)",
        ),
        (
            "Users/Alice/AppData/Local/Microsoft/Windows/Clipboard/Storage/example.dat",
            "windows.clipboard.windows",
            "Saved clipboard history and images (sensitive)",
        ),
    ]);
}

#[test]
fn a_shared_label_does_not_enable_browser_profiles_or_other_unselected_ids() {
    let (_t, plan, _) = fixture();
    let r=Rules::load(r#"
SchemaVersion: 1
Artifacts:
  - {Id: local, Name: Local, Category: Shared, Patterns: ['Windows/Prefetch/*']}
  - {Id: other, Name: Other, Category: Shared, Patterns: ['swapfile.sys']}
  - {Id: windows.browser-profiles.chrome, Name: Cookies, Category: Shared, Patterns: ['swapfile.sys']}
  - {Id: windows.dpapi, Name: Keys, Category: Shared, Patterns: ['swapfile.sys']}
  - {Id: windows.thunderbird, Name: Thunderbird, Category: Shared, Patterns: ['swapfile.sys']}
"#).unwrap();
    let p = discovery::build_plan(plan.sources, &r, &[], false).unwrap();
    let mut output = Vec::new();
    let mut c = choices();
    c.artifacts = vec!["local".into()];
    let mut prompt = Prompt::new(Cursor::new("\n".repeat(24)), &mut output);
    let accepted = wizard::run(&mut prompt, |_| Ok(p), &r, c, false, false).unwrap();
    assert_eq!(accepted.artifacts, ["local"]);
    let text = String::from_utf8(output).unwrap();
    for name in [
        "Shared (selected)",
        "Shared (remaining)",
        "Full browser profiles",
        "DPAPI keys",
        "Full Thunderbird profiles",
    ] {
        assert!(text.contains(name), "{text}");
    }
}

#[test]
fn shared_streams_have_one_cost_even_if_they_match_multiple_definitions() {
    let (_t, mut p, _) = fixture();
    let sizes = Sizes::discover(&p);
    for f in &mut p.files {
        f.artifacts.extend(["extra".into(), "also".into()]);
    }
    let ids = ["extra".into(), "also".into()].into_iter().collect();
    let (total, added) = sizes
        .with_overlap(&p, &ids, &["windows.prefetch".into()])
        .unwrap();
    assert_eq!((total.files, total.bytes), (2, 14));
    assert_eq!((added.files, added.bytes), (1, 6));
    assert!(
        total
            .category_label("Group", added)
            .contains("adds 6 B / 1 files/streams")
    );
    let (total, added) = sizes.with_overlap(&p, &ids, &["also".into()]).unwrap();
    assert_eq!(added, wizard::Estimate::default());
    assert_eq!(total.files, 2);
    assert!(total.category_label("Group", added).contains("adds 0 B"));
}
