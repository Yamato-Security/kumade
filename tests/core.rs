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

use kumade::{
    catalog::{DEFAULT_CATALOG, Pattern, Rules},
    collect::{self, Options},
    discovery,
    model::*,
    paths,
    raw::{DeviceReader, RawVolume},
    verify,
};
#[cfg(unix)]
use std::collections::HashMap;
use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use tempfile::TempDir;

fn rules() -> Rules {
    Rules::load(DEFAULT_CATALOG).unwrap()
}
fn fixture() -> (TempDir, Source) {
    let temp = TempDir::new().unwrap();
    let root = temp.path().join("source");
    fs::create_dir_all(root.join("Windows/Prefetch")).unwrap();
    fs::create_dir_all(root.join("Users/test/AppData/Roaming/Microsoft/Windows/Recent")).unwrap();
    fs::write(
        root.join("Windows/Prefetch/PROGRAM.EXE.pf"),
        b"synthetic prefetch input",
    )
    .unwrap();
    fs::write(
        root.join("Users/test/AppData/Roaming/Microsoft/Windows/Recent/report.lnk"),
        b"synthetic shortcut input",
    )
    .unwrap();
    let source = discovery::directory_source(&root, "C", "HOST01").unwrap();
    (temp, source)
}
fn plan(source: Source) -> Plan {
    discovery::build_plan(vec![source], &rules(), &[], false).unwrap()
}
fn options() -> Options {
    Options {
        remote: None,
        threads: 4,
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
    }
}
fn read_records(root: &Path) -> Vec<Record> {
    fs::read_to_string(root.join(paths::record("Manifest.jsonl")))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}
fn ntfs_image() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ntfs-testfs1.img")
}

#[test]
fn embedded_catalog_is_valid_and_has_broad_families() {
    let r = rules();
    assert!(r.catalog.artifacts.len() >= 40);
    for id in [
        "windows.srum",
        "windows.eventlogs",
        "windows.swapfile",
        "windows.defender",
        "windows.outlook",
        "windows.ntfs.usn",
    ] {
        assert!(r.catalog.artifacts.iter().any(|d| d.id == id));
    }
}
/// ASP.NET exploitation such as CVE-2026-142748 is investigated from IIS and HTTP.sys
/// logs, ASP.NET configuration and compilation output, and the System.Web version.
#[test]
fn iis_logs_follow_applicationhost_config_and_aspnet_files_are_planned() {
    let temp = TempDir::new().unwrap();
    let c = temp.path().join("C");
    let d = temp.path().join("D");
    let write = |path: PathBuf| {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"evidence").unwrap();
    };
    let config = c.join(kumade::iis::CONFIG);
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(
        &config,
        r#"<configuration><system.applicationHost><sites>
            <site name="Shop" id="2"><logFile directory="D:\Logs\IIS" /></site>
            <siteDefaults><traceFailedRequestsLogging directory="\\logserver\freb" /></siteDefaults>
        </sites></system.applicationHost></configuration>"#,
    )
    .unwrap();
    let iis = [
        (&d, "Logs/IIS/W3SVC2/u_ex261209.log"),
        (&c, "inetpub/logs/LogFiles/W3SVC1/u_ex261209.log"),
        (&c, "Windows/System32/LogFiles/HTTPERR/httperr1.log"),
    ];
    let aspnet = [
        "Windows/Microsoft.NET/Framework64/v4.0.30319/Config/web.config",
        "Windows/Microsoft.NET/Framework64/v4.0.30319/Temporary ASP.NET Files/root/1a2b3c4d/5e6f7a8b/App_Web_x1y2z3.dll",
        "Windows/Microsoft.NET/Framework64/v4.0.30319/System.Web.dll",
        "Windows/Microsoft.NET/assembly/GAC_64/System.Web/v4.0_4.0.0.0__b03f5f7f11d50a3a/System.Web.dll",
    ];
    for (root, path) in iis {
        write(root.join(path));
    }
    for path in aspnet {
        write(c.join(path));
    }
    write(d.join("Logs/Other/app.log"));
    write(c.join("Logs/IIS/W3SVC2/wrong-drive.log"));
    write(d.join("Logs/IIS/accounting/quarterly.csv"));
    write(c.join("Windows/Microsoft.NET/Framework64/v4.0.30319/unrelated.dll"));
    let sources = || {
        vec![
            discovery::directory_source(&c, "C", "WEB").unwrap(),
            discovery::directory_source(&d, "D", "WEB").unwrap(),
        ]
    };
    let rules = rules();
    let planned = |plan: &Plan, source: &str, path: &str| {
        plan.files
            .iter()
            .find(|f| {
                f.source_id == source && paths::relative_text(&f.relative_path).unwrap() == path
            })
            .map(|f| f.artifacts.clone())
    };

    let plan = discovery::build_plan(sources(), &rules, &[], false).unwrap();
    for (root, path) in iis {
        let source = if root == &d { "D" } else { "C" };
        let artifacts = planned(&plan, source, path).unwrap_or_else(|| panic!("{path}"));
        assert!(artifacts.contains(&"windows.iis".to_owned()), "{path}");
    }
    for path in aspnet {
        let artifacts = planned(&plan, "C", path).unwrap_or_else(|| panic!("{path}"));
        assert_eq!(artifacts, ["windows.aspnet"], "{path}");
    }
    assert!(planned(&plan, "D", "Logs/Other/app.log").is_none());
    assert!(planned(&plan, "C", "Logs/IIS/W3SVC2/wrong-drive.log").is_none());
    assert!(planned(&plan, "D", "Logs/IIS/accounting/quarterly.csv").is_none());
    assert!(
        planned(
            &plan,
            "C",
            "Windows/Microsoft.NET/Framework64/v4.0.30319/unrelated.dll"
        )
        .is_none()
    );
    // A log share cannot be collected locally; it is reported, not treated as a failure.
    let share = plan
        .issues
        .iter()
        .find(|i| i.reason.contains(r"\\logserver\freb"))
        .unwrap();
    assert_eq!(
        (
            share.source_id.as_str(),
            share.status.as_str(),
            share.path.as_str()
        ),
        ("C", "Excluded", kumade::iis::CONFIG)
    );
    let coverage = |source: &str| {
        plan.coverage
            .iter()
            .find(|c| c.source_id == source && c.artifact_id == "windows.iis")
            .unwrap()
            .status
            .clone()
    };
    assert_eq!(
        (coverage("C"), coverage("D")),
        ("Planned".into(), "Planned".into())
    );

    // The configuration only extends the IIS family when that family is selected.
    let plan =
        discovery::build_plan(sources(), &rules, &["windows.aspnet".to_owned()], false).unwrap();
    assert!(planned(&plan, "D", "Logs/IIS/W3SVC2/u_ex261209.log").is_none());
    assert!(plan.issues.iter().all(|i| i.path != kumade::iis::CONFIG));
    assert!(
        !rules
            .catalog
            .artifacts
            .iter()
            .any(|a| a.patterns.iter().any(|p| p == "Logs/IIS/**"))
    );
}

#[test]
fn optional_product_definitions_match_their_examples_and_stay_opt_in() {
    use std::collections::BTreeSet;
    let catalog = rules();
    let groups = [
        "windows.apps",
        "windows.app-content",
        "windows.comms",
        "windows.comms-content",
        "windows.browser-activity",
        "windows.browser-content",
        "windows.browser-profiles",
        "windows.server-logs",
        "windows.server-content",
        "windows.software",
        "windows.software-content",
        "windows.appx-packages",
        "windows.storage",
        "windows.storage-content",
        "windows.wsl",
        "windows.vss-store-files",
        "windows.security-logs",
        "windows.security-content",
        "windows.network-logs",
        "windows.network-profiles",
        "windows.print-jobs",
        "windows.mobile-backups",
        "windows.remote-logs",
        "windows.remote-profiles",
        "windows.remote-content",
        "windows.remote-binaries",
        "windows.system-logs",
        "windows.system-traces",
        "windows.wer-content",
        "windows.account-logs",
        "windows.account-profiles",
        "windows.account-history",
        "windows.startup-files",
        "windows.startup-binaries",
        "windows.driver-files",
        "windows.wmi-backups",
        "windows.file-activity",
        "windows.transfer-history",
        "windows.file-content",
        "windows.sync-content",
        "windows.execution-traces",
        "windows.command-history",
        "windows.command-output",
        "windows.clipboard",
    ];
    let in_scope = |id: &str| {
        id == "windows.ntfs.mirror"
            || id
                .rsplit_once('.')
                .is_some_and(|(group, _)| groups.contains(&group))
    };
    let selected = catalog.expand_selection(&groups.map(str::to_owned));
    let defaults = kumade::wizard::default_artifacts(&catalog, &[]);
    let mut checked = BTreeSet::new();
    for line in include_str!("fixtures/windows-apps.tsv")
        .lines()
        .chain(include_str!("fixtures/windows-comms.tsv").lines())
        .chain(include_str!("fixtures/windows-browsers.tsv").lines())
        .chain(include_str!("fixtures/windows-servers.tsv").lines())
        .chain(include_str!("fixtures/windows-software.tsv").lines())
        .chain(include_str!("fixtures/windows-storage.tsv").lines())
        .chain(include_str!("fixtures/windows-security.tsv").lines())
        .chain(include_str!("fixtures/windows-network.tsv").lines())
        .chain(include_str!("fixtures/windows-remote.tsv").lines())
        .chain(include_str!("fixtures/windows-logs.tsv").lines())
        .chain(include_str!("fixtures/windows-accounts.tsv").lines())
        .chain(include_str!("fixtures/windows-persistence.tsv").lines())
        .chain(include_str!("fixtures/windows-files.tsv").lines())
        .chain(include_str!("fixtures/windows-execution.tsv").lines())
    {
        let (ids, path) = line.split_once('\t').unwrap();
        // Include the service and system profiles used by both directory
        // discovery and the disk-image reader.
        let profile = path
            .strip_prefix("Users/")
            .or_else(|| path.strip_prefix("Windows/ServiceProfiles/"))
            .and_then(|relative| relative.split_once('/'))
            .map(|(_, tail)| tail)
            .or_else(|| path.strip_prefix("Windows/System32/config/systemprofile/"))
            .or_else(|| path.strip_prefix("Windows/SysWOW64/config/systemprofile/"));
        let actual = catalog
            .matching(path, profile)
            .into_iter()
            .map(|idx| catalog.catalog.artifacts[idx].id.as_str())
            .filter(|id| in_scope(id))
            .collect::<Vec<_>>();
        let expected = ids.split_whitespace().collect::<Vec<_>>();
        assert_eq!(actual, expected, "{path}");
        checked.extend(expected);
    }
    assert_eq!(checked, selected.iter().map(String::as_str).collect());
    for definition in &catalog.catalog.artifacts {
        let id = definition.id.as_str();
        if in_scope(id) {
            assert!(checked.contains(id), "Missing example for {id}");
            assert!(!defaults.contains(&definition.id), "{id} should be opt-in");
            let group = definition.optional_bundle().unwrap();
            let expected_group = if id == "windows.ntfs.mirror" {
                "windows.storage"
            } else {
                id.rsplit_once('.').unwrap().0
            };
            assert_eq!(expected_group, group.id);
        }
    }
}

#[test]
fn portable_remote_profiles_do_not_require_a_whole_volume_walk() {
    let rules = rules();
    let selected = rules.expand_selection(&["windows.remote-profiles".into()]);
    assert!(rules.can_descend_selected("Tools/Admin", None, &selected));
    assert!(!rules.can_descend_selected("Other", None, &selected));
    assert!(!rules.can_descend_selected("Tools/Admin/Other", None, &selected));
    for folder in [
        "Documents/My Music",
        "Documents/My Pictures",
        "Documents/My Videos",
    ] {
        assert!(!rules.can_descend_selected(
            &format!("Users/Alice/{folder}"),
            Some(folder),
            &selected
        ));
    }
}

#[test]
fn network_preview_prunes_unrelated_trees_and_respects_backup_scope() {
    let rules = rules();
    let profiles = rules.expand_selection(&["windows.network-profiles".into()]);
    assert!(rules.can_descend_selected("Tools/Scanner", None, &profiles));
    assert!(!rules.can_descend_selected("Unrelated", None, &profiles));
    assert!(!rules.can_descend_selected("Tools/Scanner/unrelated", None, &profiles));

    for name in ["My Music", "My Pictures", "My Videos"] {
        let folder = format!("Documents/{name}");
        assert!(!rules.can_descend_selected(
            &format!("Users/Alice/{folder}"),
            Some(&folder),
            &profiles
        ));
    }

    let backup = "Users/Alice/Apple/MobileSync/Backup";
    let suffix = backup.strip_prefix("Users/Alice/");
    let defaults = kumade::wizard::default_artifacts(&rules, &[]);
    let logs = rules.expand_selection(&["windows.network-logs".into()]);
    let mobile = rules.expand_selection(&["windows.mobile-backups".into()]);
    assert!(!rules.can_descend_selected(backup, suffix, &defaults));
    assert!(!rules.can_descend_selected(backup, suffix, &logs));
    assert!(rules.can_descend_selected(backup, suffix, &mobile));
}

#[test]
fn volume_exclusions_are_local_to_one_definition_including_raw_streams() {
    let catalog = r#"
SchemaVersion: 1
Artifacts:
 - Id: one
   Name: One
   Category: Test
   Patterns: ['Windows/*']
   ProfilePatterns: ['*.evt']
   ExcludePatterns: ['Windows/*.evt', 'Users/*/Old.evt']
   RawPaths: ['Windows/Old.evt:Data']
 - Id: two
   Name: Two
   Category: Test
   Patterns: ['Windows/*']
   RawPaths: ['Windows/Old.evt:Data']
"#;
    let rules = Rules::load(catalog).unwrap();
    assert_eq!(rules.matching("Windows/Old.EVT", None), [1]);
    assert_eq!(rules.matching("Windows/New.evtx", None), [0, 1]);
    assert!(
        rules
            .matching("Users/Alice/Old.evt", Some("Old.evt"))
            .is_empty()
    );
    assert_eq!(
        rules.matching("Users/Alice/Keep.evt", Some("Keep.evt")),
        [0]
    );
    assert!(Rules::load(&catalog.replace("Windows/*.evt", "../*.evt")).is_err());
    let root = tempfile::tempdir().unwrap();
    let mut source = discovery::directory_source(root.path(), "C", "HOST").unwrap();
    source.raw_device = Some(ntfs_image());
    let p = discovery::build_plan(vec![source], &rules, &[], false).unwrap();
    assert_eq!(p.files.len(), 1);
    assert_eq!(p.files[0].artifacts, ["two"]);
}

#[test]
fn storage_on_a_metadata_only_volume_requests_only_the_raw_mirror() {
    let temp = tempfile::tempdir().unwrap();
    fs::write(temp.path().join("ext4.vhdx"), b"private").unwrap();
    let mut source = discovery::scoped_directory_source(temp.path(), "D", "HOST", true).unwrap();
    source.raw_device = Some(ntfs_image());
    source.live = true;
    let rules = rules();
    let ids = rules.expand_selection(&["windows.storage".into(), "windows.wsl".into()]);
    let p = discovery::build_plan(vec![source], &rules, &ids, false).unwrap();
    assert_eq!(p.files.len(), 1);
    assert_eq!(p.files[0].relative_path, Path::new("$MFTMirr"));
    assert_eq!(p.files[0].artifacts, ["windows.ntfs.mirror"]);
}

#[test]
fn profile_roots_bound_suffixes_and_leave_volume_patterns_independent() {
    let catalog = r#"
SchemaVersion: 1
Artifacts:
  - Id: test
    Name: test
    Category: Local
    Patterns: ['system/note']
    ProfileRoots: ['AppData/Local/{One,Two}/User Data/*', 'portable']
    ProfilePatterns: ['history', 'sessions/**']
"#;
    let rules = Rules::load(catalog).unwrap();
    assert_eq!(rules.matching("system/note", None), [0]);
    for path in [
        "appdata/LOCAL/Two/user data/日本語/History",
        "AppData/Local/One/User Data/Default/Sessions/id/tab",
        "portable/HISTORY",
    ] {
        assert_eq!(rules.matching("other", Some(path)), [0]);
        for (pos, _) in path.match_indices('/') {
            assert!(rules.can_descend("other", Some(&path[..pos])), "{path}");
        }
    }
    for path in [
        "History",
        "portable",
        "portable2/history",
        "portable/sub/history",
        "AppData/Local/One/User Data/History",
        "AppData/Local/Other/User Data/A/History",
    ] {
        assert!(rules.matching("other", Some(path)).is_empty(), "{path}");
    }
    assert!(!rules.can_descend("other", Some("portable/cache")));
    for invalid in [
        "**",
        "a/**/b",
        "a/../c",
        "/absolute",
        "d:/test",
        "a//b",
        "./here",
        "a/",
        "a\\b",
    ] {
        assert!(
            Rules::load(&catalog.replace("'portable'", &format!("'{invalid}'"))).is_err(),
            "{invalid}"
        );
    }
    assert!(Rules::load(&catalog.replace("['history', 'sessions/**']", "[]")).is_err());
}

#[test]
fn app_aliases_respect_custom_catalogs_and_preserve_unknown_ids() {
    let rules = Rules::load(r#"
SchemaVersion: 1
Artifacts:
  - {Id: windows.apps, Name: Custom, Category: Local, Patterns: ['old/*']}
  - {Id: windows.apps.notes, Name: Notes, Category: Applications, Patterns: ['notes/*']}
  - {Id: windows.apps.local, Name: Existing, Category: Local, Patterns: ['files/*']}
  - {Id: unrelated, Name: Other, Category: Applications, Patterns: ['other/*']}
  - {Id: windows.app-content.photos, Name: Photos, Category: Application content, Patterns: ['photos/*']}
"#).unwrap();
    assert_eq!(
        rules.expand_selection(&["windows.apps".into()]),
        ["windows.apps"]
    );
    assert_eq!(
        rules.expand_selection(&["windows.app-content".into(), "unknown".into()]),
        ["windows.app-content.photos", "unknown"]
    );
    assert_eq!(
        kumade::wizard::default_artifacts(&rules, &[]),
        ["windows.apps", "windows.apps.local", "unrelated"]
    );
}

#[test]
fn directory_prefix_matching_stops_at_the_first_recursive_component() {
    let fixed = Pattern::new("AppData/{Roaming,Local}/vendor*/logs/*.txt").unwrap();
    assert!(fixed.can_descend(""));
    assert!(fixed.can_descend("appdata/LOCAL/vendor 2/logs"));
    assert!(!fixed.can_descend("AppData/LocalLow/vendor 2"));
    assert!(!fixed.can_descend("AppData/Local/vendor 2/logs/file.txt/nested"));
    let recursive = Pattern::new("var/*/pods/**/instance/**/out.log").unwrap();
    assert!(recursive.can_descend("var/log/pods/a/b"));
    assert!(!recursive.can_descend("var/log/unrelated/a"));
    assert!(recursive.matches("var/log/pods/a/b/instance/out.log"));
    assert!(!recursive.matches("var/log/pods/a/b/out.log"));
    assert!(Pattern::new("**/logs/**").unwrap().can_descend("deep/path"));
    assert!(
        Pattern::new("AppData/logs/[bad").is_err(),
        "invalid patterns must fail at load time"
    );
}

#[test]
fn ai_catalog_covers_each_product_and_only_its_selected_stores() {
    use kumade::catalog::AI_FAMILIES;
    let r = rules();
    let ids = r.expand_selection(&["windows.ai".into(), "windows.ai.codex".into()]);
    assert_eq!(ids, AI_FAMILIES);
    assert_eq!(
        r.catalog
            .artifacts
            .iter()
            .filter(|d| d.category == "AI assistants")
            .map(|d| d.id.as_str())
            .collect::<Vec<_>>(),
        AI_FAMILIES
    );
    let check = |volume_path: &str, profile: Option<&str>, expected: &str| {
        let matches: Vec<_> = r
            .matching(volume_path, profile)
            .into_iter()
            .map(|i| r.catalog.artifacts[i].id.as_str())
            .filter(|id| AI_FAMILIES.contains(id))
            .collect();
        if expected.is_empty() {
            assert!(
                matches.is_empty(),
                "{volume_path} unexpectedly matched {matches:?}"
            );
        } else {
            assert_eq!(matches, [format!("windows.ai.{expected}")], "{volume_path}");
        }
    };
    for edition in ["Code", "Code - Insiders"] {
        let home = format!("AppData/Roaming/{edition}/User");
        for dir in [
            "workspaceStorage/group",
            "globalStorage",
            "profiles/named/globalStorage",
            "profiles/builtin/agents/globalStorage",
        ] {
            for suffix in ["", ".backup", "-wal", "-shm", "-journal"] {
                let path = format!("{home}/{dir}/state.vscdb{suffix}");
                check(&path, Some(&path), "vscode");
            }
        }
        for (relative, app) in [
            ("workspaceStorage/group/workspace.json", "vscode"),
            ("workspaceStorage/group/chatSessions/chat.jsonl", "vscode"),
            (
                "workspaceStorage/group/GitHub.copilot-chat/transcripts/one.jsonl",
                "copilot",
            ),
            (
                "workspaceStorage/group/GitHub.copilot-chat/transcripts/unrelated.txt",
                "",
            ),
            ("workspaceStorage/group/other/state.vscdb", ""),
            ("workspaceStorage/group/state.vscdb.notes", ""),
            ("globalStorage/other/state.vscdb", ""),
            ("globalStorage/storage.json", ""),
            ("profiles/name/globalStorage/other.db", ""),
        ] {
            let path = format!("{home}/{relative}");
            check(&path, Some(&path), app);
        }
    }
    check("ProgramData/Cursor/hooks.json", None, "cursor");
    check(
        "ProgramData/gemini-cli/policies/managed.toml",
        None,
        "gemini",
    );
    check("Other/ProgramData/Cursor/hooks.json", None, "");
    for (application, path) in [
        (
            "chatgpt",
            "AppData/Local/Packages/OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0/SystemAppData/Helium/User.dat.LOG1",
        ),
        (
            "chatgpt",
            "AppData/Local/Packages/OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0/LocalCache/Roaming/ChatGPT/Local Storage/leveldb/000012.ldb",
        ),
        ("claude", ".claude.json.backup.1"),
        ("claude", ".claude/projects/project/subagents/agent.jsonl"),
        (
            "claude",
            "AppData/Local/Packages/Claude_pzs8sxrjxfjjc/LocalCache/Roaming/Claude/local-agent-mode-sessions/root/turn.json",
        ),
        ("cline", "Documents/Cline/Rules/team/instructions.md"),
        (
            "cline",
            "AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/4/ui_messages.json",
        ),
        ("codex", ".codex/archived_sessions/rollout.jsonl"),
        ("codex", ".codex/state_5.sqlite-wal"),
        ("copilot", ".copilot/command-history-state.json"),
        ("copilot", ".copilot/command-history-state/history.json"),
        (
            "cursor",
            ".cursor/projects/work/agent-transcripts/session/turn.jsonl",
        ),
        (
            "cursor",
            "AppData/Roaming/Cursor/User/workspaceStorage/id/state.vscdb-shm",
        ),
        (
            "gemini",
            ".gemini/extensions/project/.gemini-extension-install.json",
        ),
        ("gemini", ".gemini/tmp/a/chats/session.jsonl"),
        ("msty", "AppData/Roaming/Msty/chat.db-journal"),
        ("opencode", ".local/share/opencode/opencode.db-wal"),
        (
            "opencode",
            ".local/share/opencode/snapshot/project/objects/aa/01",
        ),
        (
            "recall",
            "AppData/Local/CoreAIPlatform.00/UKP/id/ImageStore/today/picture",
        ),
        (
            "recall",
            "AppData/Local/CoreAIPlatform.00/UKP/id/ukg.db-shm",
        ),
        (
            "roo-code",
            "AppData/Roaming/Code/User/globalStorage/rooveterinaryinc.roo-cline/checkpoints/project/a",
        ),
        (
            "vscode",
            "AppData/Roaming/Code/User/workspaceStorage/1/chatEditingSessions/session/edits.json",
        ),
        (
            "vscode",
            "AppData/Roaming/Code/User/globalStorage/emptyWindowChatSessions/a.json",
        ),
        ("", ".codex/auth.json"),
        ("", ".claude/sessions/other.key"),
        ("", ".claude/plugins/cache/src/manifest.json"),
        ("", ".gemini/extensions/project/index.js"),
        ("", ".local/share/opencode/auth.json"),
        (
            "",
            "AppData/Roaming/Code/User/workspaceStorage/id/other/file.txt",
        ),
        ("", "AppData/Local/Packages/Other/Settings/settings.dat"),
        ("", "Documents/UKP/id/ukg.db"),
    ] {
        check(&format!("Users/Example/{path}"), Some(path), application);
    }
}

#[test]
fn default_catalog_collects_incident_files_with_bounded_scope() {
    let root = TempDir::new().unwrap();
    let included = [
        ("windows.staging", "Windows/Temp/tool.Cs"),
        ("windows.staging", "Windows/Temp/diagnostic.DMP"),
        ("windows.staging", "Windows/Temp/request.csr"),
        ("windows.staging", "Windows/deploy.cmd"),
        ("windows.staging", "Users/Public/output.txt"),
        (
            "windows.staging",
            "Users/test/AppData/Local/Temp/runtime.log",
        ),
        ("windows.ransomware", "Users/test/Documents/RANSOM_NOTE.txt"),
        (
            "windows.ransomware",
            "Users/Public/Documents/report.xlsx.encrypted",
        ),
        (
            "windows.ransomware",
            "Users/Default/Documents/HOW_TO_DECRYPT.html",
        ),
        ("windows.adcs", "Windows/System32/CertLog/issuer.edb"),
        ("windows.adcs", "Windows/System32/CertLog/edb.chk"),
        (
            "windows.adcs",
            "Windows/System32/certsrv/CertEnroll/issuer.crl",
        ),
        ("windows.adcs", "Windows/System32/certsrv/en-US/certnew.cer"),
        (
            "windows.sql",
            "Program Files/Microsoft SQL Server/MSSQL16.EXPRESS/MSSQL/DATA/master.mdf",
        ),
        (
            "windows.sql",
            "Program Files (x86)/Microsoft SQL Server/MSSQL12.LOCAL/MSSQL/Data/MSDBLog.ldf",
        ),
    ];
    let excluded = [
        "Windows/Temp/nested/output.txt",
        "Windows/Temp/unrelated.iso",
        "Users/Public/Documents/report.xlsx",
        "Users/test/Documents/ordinary.txt",
        "Users/test/Documents/personal/report.locked",
        "Program Files/Microsoft SQL Server/MSSQL16.EXPRESS/MSSQL/DATA/customer.mdf",
        "Program Files/Microsoft SQL Server/MSSQL16.EXPRESS/MSSQL/DATA/tempdb.mdf",
    ];
    for path in included.iter().map(|(_, path)| path).chain(&excluded) {
        let file = root.path().join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, b"fixture").unwrap();
    }
    let plan = plan(discovery::directory_source(root.path(), "C", "HOST01").unwrap());
    for (family, path) in included {
        let file = plan
            .files
            .iter()
            .find(|f| f.relative_path == Path::new(path))
            .unwrap_or_else(|| panic!("Missing {path}"));
        assert!(file.artifacts.iter().any(|id| id == family), "{path}");
    }
    for path in excluded {
        assert!(
            plan.files
                .iter()
                .all(|f| f.relative_path != Path::new(path)),
            "{path}"
        );
    }
}

#[test]
fn remote_support_collects_logs_and_selected_settings_only() {
    let root = TempDir::new().unwrap();
    let included = [
        "ProgramData/AnyDesk/ad_svc.trace",
        "ProgramData/AnyDesk/file_transfer_trace.txt",
        "ProgramData/AnyDesk/ad_brand_msi/ad_brand_msi_svc.trace",
        "Users/test/AppData/Roaming/AnyDesk/ad.trace",
        "Users/test/AppData/Roaming/AnyDesk/ad.trace.old",
        "Users/test/AppData/Roaming/AnyDesk/ad_brand/connection_trace.txt",
        "Users/test/AppData/Roaming/AnyDesk/user.conf",
        "Program Files/TeamViewer/Connections_incoming.txt",
        "Program Files (x86)/TeamViewer/TeamViewer15_Logfile_OLD.log",
        "Users/test/AppData/Roaming/TeamViewer/Connections.txt",
        "Program Files (x86)/Splashtop/Splashtop Remote/Server/log/SPLog.txt",
        "Users/test/AppData/Roaming/RustDesk/log/RustDesk_rCURRENT.log",
        "Windows/ServiceProfiles/LocalService/AppData/Roaming/RustDesk/log/server/RustDesk_rCURRENT.LOG",
        "Users/test/AppData/Roaming/RustDesk/config/RustDesk_local.toml",
    ];
    let excluded = [
        "ProgramData/AnyDesk/service.conf",
        "ProgramData/AnyDesk/backup/arbitrary.zip",
        "Users/test/AppData/Roaming/AnyDesk/unrelated.bin",
        "Users/test/AppData/Roaming/TeamViewer/other.exe",
        "Program Files/TeamViewer/TeamViewer.exe",
        "Users/test/AppData/Roaming/TeamViewer/unrelated.txt",
        "Program Files (x86)/Splashtop/Splashtop Remote/Server/log/SPLog.txt.exe",
        "Users/test/AppData/Roaming/RustDesk/config/RustDesk.toml",
        "Users/test/AppData/Roaming/RustDesk/config/peers/123.toml",
        "Users/test/AppData/Roaming/RustDesk/log/server/archive.zip",
    ];
    for path in included.iter().chain(&excluded) {
        let file = root.path().join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, b"fixture").unwrap();
    }
    // Check the normal selection here. An unfiltered catalog preview also
    // includes the optional remote logs and profiles.
    let rules = rules();
    let defaults = kumade::wizard::default_artifacts(&rules, &[]);
    let source = discovery::directory_source(root.path(), "C", "HOST01").unwrap();
    let p = discovery::build_plan(vec![source], &rules, &defaults, false).unwrap();
    for path in included {
        assert!(
            p.files
                .iter()
                .any(|f| f.relative_path == Path::new(path)
                    && f.artifacts == ["windows.remoteaccess"]),
            "Missing {path}"
        );
    }
    for path in excluded {
        assert!(
            p.files.iter().all(|f| f.relative_path != Path::new(path)),
            "Unexpected {path}"
        );
    }
}

#[test]
fn system_profile_downloads_certificates_and_temp_files_stay_collected() {
    let root = TempDir::new().unwrap();
    let system = "Windows/System32/config/systemprofile";
    let included = [
        (
            "windows.cryptnet",
            format!("{system}/AppData/LocalLow/Microsoft/CryptnetUrlCache/Content/0AB73D4E"),
        ),
        (
            "windows.cryptnet",
            format!("{system}/AppData/LocalLow/Microsoft/CryptnetUrlCache/MetaData/0AB73D4E"),
        ),
        (
            "windows.cryptnet",
            format!(
                "{system}/AppData/Roaming/Microsoft/SystemCertificates/My/Certificates/4F91F9A4"
            ),
        ),
        (
            "windows.cryptnet",
            "Users/test/AppData/LocalLow/Microsoft/CryptnetUrlCache/Content/77EC63BD".into(),
        ),
        (
            "windows.staging",
            format!("{system}/AppData/Local/Temp/tool.exe"),
        ),
        (
            "windows.staging",
            format!("{system}/AppData/Local/Temp/nested/payload.bin"),
        ),
        (
            "windows.staging",
            "Windows/SysWOW64/config/systemprofile/AppData/Local/Temp/run.ps1".into(),
        ),
    ];
    let excluded = [
        // Other profiles keep the narrower Temp selection.
        "Users/test/AppData/Local/Temp/tool.exe".to_string(),
        format!("{system}/AppData/Local/D3DSCache/0/shader.dxcache"),
    ];
    for path in included.iter().map(|(_, path)| path).chain(&excluded) {
        let file = root.path().join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, b"fixture").unwrap();
    }
    // A preview of every definition also includes optional Cryptnet metadata.
    // Check the exact IDs selected in a default collection.
    let rules = rules();
    let defaults = kumade::wizard::default_artifacts(&rules, &[]);
    let source = discovery::directory_source(root.path(), "C", "HOST01").unwrap();
    let p = discovery::build_plan(vec![source], &rules, &defaults, false).unwrap();
    for (family, path) in &included {
        assert!(
            p.files
                .iter()
                .any(|f| f.relative_path == Path::new(path) && f.artifacts == [*family]),
            "Missing {path} as {family}"
        );
    }
    for path in &excluded {
        assert!(
            p.files.iter().all(|f| f.relative_path != Path::new(path)),
            "Unexpected {path}"
        );
    }
}

#[test]
fn malformed_catalog_is_rejected() {
    for text in [
        "SchemaVersion: 99\nArtifacts: []",
        "SchemaVersion: 1\nArtifacts: []",
        "Unknown: true",
    ] {
        assert!(Rules::load(text).is_err());
    }
}
#[test]
fn duplicate_artifact_ids_are_rejected() {
    assert!(Rules::load("SchemaVersion: 1\nArtifacts:\n - {Id: x, Name: X, Category: X, Patterns: ['x']}\n - {Id: x, Name: Y, Category: Y, Patterns: ['y']}").is_err());
}
#[test]
fn catalog_cannot_execute_commands() {
    assert!(Rules::load("SchemaVersion: 1\nArtifacts:\n - {Id: x, Name: X, Category: X, Patterns: ['x'], Command: 'evil'}").is_err());
}
#[test]
fn traversal_selectors_are_rejected() {
    for p in [
        "../x",
        "/absolute",
        "C:/Windows",
        "Windows/../x",
        "Windows\\x",
    ] {
        assert!(Pattern::new(p).is_err());
    }
}
#[test]
fn raw_selectors_cannot_escape_volume() {
    for p in ["C:/x", "../x", "x:y/z", "x:", "x:y:z"] {
        let text = format!(
            "SchemaVersion: 1\nArtifacts:\n - {{Id: x, Name: X, Category: X, RawPaths: ['{p}']}}"
        );
        assert!(Rules::load(&text).is_err(), "{p}");
    }
}
#[test]
fn windows_masks_are_case_insensitive() {
    let p = Pattern::new("Windows/System32/winevt/Logs/*.evtx").unwrap();
    assert!(p.matches("windows/SYSTEM32/winevt/Logs/Security.EVTX"));
    assert!(!p.matches("Windows/Elsewhere/Security.evtx"));
}
#[test]
fn percent4_event_names_remain_literal() {
    let p = Pattern::new("Windows/*%4Operational.evtx").unwrap();
    assert!(p.matches("Windows/Microsoft-Windows-Sysmon%4Operational.evtx"));
    assert!(!p.matches("Windows/Microsoft-Windows-SysmonOperational.evtx"));
}
#[test]
fn recursive_pattern_pruning_keeps_only_possible_paths() {
    let p = Pattern::new("Windows/**/Logs/*.evtx").unwrap();
    assert!(p.can_descend("Windows/System32/winevt/Logs"));
    assert!(p.can_descend("Windows"));
    assert!(!p.can_descend("Users/test"));
}
#[test]
fn repeated_recursive_segments_do_not_lose_matches() {
    let p = Pattern::new("Windows/**/**/Logs/**").unwrap();
    assert!(p.can_descend("Windows/Logs/deep/nested"));
    assert!(p.matches("Windows/a/b/Logs/file.bin"));
}
#[test]
fn destination_encoding_is_reversible_without_common_collisions() {
    let values = [
        "CON.txt",
        "%43ON.txt",
        "file:stream",
        "file%3Astream",
        "日本語.txt",
        "a.",
        "a%2E",
        "a ",
        "x\ny",
    ];
    let out: std::collections::HashSet<_> =
        values.iter().map(|v| paths::encode_component(v)).collect();
    assert_eq!(values.len(), out.len());
    assert_eq!(paths::encode_component("日本語.txt"), "日本語.txt");
}
#[test]
fn output_relative_paths_reject_parent_components() {
    assert!(paths::output_relative("C", Path::new("../escape"), None).is_err());
}

#[test]
fn paths_put_every_acquisition_method_under_its_drive() {
    let path = Path::new("Windows/System32/config/SYSTEM");
    assert_eq!(
        paths::output_relative("C", path, None).unwrap(),
        Path::new("C/Windows/System32/config/SYSTEM")
    );
    assert_eq!(
        kumade::metadata::output_relative("D", Path::new("$MFT"), None).unwrap(),
        Path::new("D/$MFT")
    );
    assert_eq!(
        paths::output_relative("E", Path::new("$Extend/$UsnJrnl"), Some("$J")).unwrap(),
        Path::new("E/$Extend/$UsnJrnl/$J")
    );
    let long = PathBuf::from(format!("Windows/{}/file", "a/".repeat(140)));
    let path = paths::output_relative("C", &long, None).unwrap();
    assert!(path.starts_with("C/_KumadeLongPaths"));
    let literal = paths::output_relative("C", Path::new("_KumadeLongPaths/file"), None).unwrap();
    assert_eq!(literal, Path::new("C/%5FKumadeLongPaths/file"));
}

#[test]
fn collection_names_share_a_utc_start_time_without_random_suffixes() {
    assert_eq!(
        paths::run_name("HOST01", "2026-11-20T15:23:12.1234567Z").unwrap(),
        "HOST01_2026-11-20_15-23-12"
    );
    assert_eq!(
        paths::run_name("HOST01", "2026-11-21T00:23:12+09:00").unwrap(),
        "HOST01_2026-11-20_15-23-12"
    );
    assert!(paths::run_name("HOST01", "invalid").is_err());
    let (temp, source) = fixture();
    let mut plan = plan(source);
    plan.created_utc = "2026-11-20T15:23:12Z".into();
    let parent = temp.path().join("results");
    let (root, _) = collect::collect(&plan, &parent, &options()).unwrap();
    assert_eq!(root.file_name().unwrap(), "HOST01_2026-11-20_15-23-12");
    assert!(root.join("C/Windows/Prefetch/PROGRAM.EXE.pf").is_file());
    let host: serde_json::Value =
        serde_json::from_reader(File::open(root.join("client_info.json")).unwrap()).unwrap();
    assert_eq!(host["hostname"], "HOST01");
    let seal: serde_json::Value =
        serde_json::from_reader(File::open(root.join(paths::record("Seal.json"))).unwrap())
            .unwrap();
    assert!(seal["MetadataSHA256"]["client_info.json"].is_string());
    assert!(!root.join("Evidence").exists());
    // The drive folder and host marker sit beside one folder of Kumade's own records.
    let mut top: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    top.sort();
    assert_eq!(top, ["C", "Kumade", "client_info.json"]);
    let mut records: Vec<_> = fs::read_dir(root.join(paths::RECORDS_DIR))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    records.sort();
    assert_eq!(
        records,
        [
            "Coverage.csv",
            "DiscoveryIssues.csv",
            "Errors.csv",
            "Manifest.csv",
            "Manifest.jsonl",
            "Plan.json",
            "Run.json",
            "Seal.json",
            "Summary.json",
        ]
    );
    assert_eq!(verify::verify(&root).unwrap(), (2, true));
    // An identical host/start time must never replace earlier evidence.
    assert!(collect::collect(&plan, &parent, &options()).is_err());
    fs::write(root.join("client_info.json"), b"{\"hostname\":\"OTHER\"}").unwrap();
    assert!(verify::verify(&root).is_err());
}

#[test]
fn container_directories_generate_names_and_explicit_filenames_are_preserved() {
    let name = "HOST01_2026-11-20_15-23-12";
    assert_eq!(
        paths::image_destination(Path::new("new-output"), name, "vhdx").unwrap(),
        Path::new("new-output/HOST01_2026-11-20_15-23-12.vhdx")
    );
    assert_eq!(
        paths::image_destination(Path::new("new-output"), name, "E01").unwrap(),
        Path::new("new-output/HOST01_2026-11-20_15-23-12.E01")
    );
    assert_eq!(
        paths::image_destination(Path::new("custom.VHDX"), name, "vhdx").unwrap(),
        Path::new("custom.VHDX")
    );
    assert!(paths::image_destination(Path::new("wrong.zip"), name, "vhdx").is_err());
}

#[test]
fn metadata_only_sources_collect_metadata_without_payloads_or_profile_enumeration() {
    let (temp, c) = fixture();
    let mut sources = vec![c];
    for drive in ["D", "E"] {
        let root = temp.path().join(drive);
        fs::create_dir_all(root.join("Windows/Prefetch")).unwrap();
        fs::create_dir_all(root.join("Users/user")).unwrap();
        fs::write(root.join("Windows/Prefetch/DO-NOT-COPY.pf"), b"payload").unwrap();
        fs::write(root.join("$MFT"), b"metadata fixture").unwrap();
        let source = discovery::scoped_directory_source(&root, drive, "HOST01", true).unwrap();
        assert!(source.profile_roots.is_empty());
        sources.push(source);
    }
    let p = discovery::build_plan(sources, &rules(), &[], false).unwrap();
    assert_eq!(p.files.iter().filter(|f| f.source_id == "C").count(), 2);
    for drive in ["D", "E"] {
        let files: Vec<_> = p.files.iter().filter(|f| f.source_id == drive).collect();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].relative_path, Path::new("$MFT"));
        let coverage = p
            .coverage
            .iter()
            .find(|c| c.source_id == drive && c.artifact_id == "windows.prefetch")
            .unwrap();
        assert_eq!(coverage.status, "Excluded");
        assert!(coverage.reason.contains("metadata-only"));
    }
    let (out, summary) = collect::collect(&p, &temp.path().join("results"), &options()).unwrap();
    assert_eq!(summary.collected, 4);
    assert_eq!(verify::verify(&out).unwrap(), (4, true));
    assert!(out.join("D/$MFT").is_file());
    assert!(!out.join("E/Windows").exists());
    // Explicit artifact selection still narrows secondary-volume acquisition.
    let p =
        discovery::build_plan(p.sources, &rules(), &["windows.prefetch".into()], false).unwrap();
    assert_eq!(p.files.len(), 1);
    assert_eq!(p.files[0].source_id, "C");
}

#[test]
fn metadata_only_live_sources_plan_raw_candidates_without_walking_payloads() {
    let (temp, _) = fixture();
    let root = temp.path().join("D");
    fs::create_dir_all(root.join("Windows/Prefetch")).unwrap();
    fs::write(root.join("Windows/Prefetch/DO-NOT-COPY.pf"), b"payload").unwrap();
    let mut source = discovery::scoped_directory_source(&root, "D", "HOST01", true).unwrap();
    source.raw_device = Some(ntfs_image());
    source.live = true;
    let p = plan(source);
    assert!(p.issues.is_empty());
    assert!(p.files.iter().all(
        |f| f.before.is_none() && f.artifacts.iter().all(|id| id.starts_with("windows.ntfs."))
    ));
    assert!(p.files.iter().any(|f| f.relative_path == Path::new("$MFT")));
    assert!(
        p.files
            .iter()
            .any(|f| f.relative_path == Path::new("$Extend/$UsnJrnl")
                && f.stream.as_deref() == Some("$J"))
    );
}
#[test]
fn reserved_collection_names_cannot_become_source_directories() {
    for name in kumade::metadata::FILES {
        assert!(paths::is_run_root_name(name));
    }
    assert!(paths::is_run_root_name("kumade"));
    assert!(paths::is_run_root_name("ScanResults"));
    assert!(paths::is_run_root_name("liveinfo"));
    assert!(paths::is_run_root_name("PLAN.JSON"));
    assert!(!paths::is_run_root_name("C"));
    assert!(!paths::is_run_root_name("LiveInfo-1"));
    let (temp, source) = fixture();
    let mut p = plan(source);
    p.sources[0].id = "LiveInfo".into();
    for file in &mut p.files {
        file.source_id = "LiveInfo".into();
    }
    let error = collect::collect(&p, &temp.path().join("results"), &options()).unwrap_err();
    assert!(error.to_string().contains("collides"), "{error:#}");
    assert!(!temp.path().join("results").exists());
}

#[test]
fn fresh_relative_output_has_an_existing_ancestor() {
    let p = paths::resolve_future(Path::new("kumade-test-nonexistent/child")).unwrap();
    assert!(p.is_absolute());
    assert!(p.ends_with("kumade-test-nonexistent/child"));
}

#[cfg(windows)]
#[test]
fn bare_output_drive_resolves_to_root() {
    use std::path::{Component, Prefix};
    let cwd = std::env::current_dir().unwrap();
    let Some(Component::Prefix(prefix)) = cwd.components().next() else {
        panic!("Expected an absolute Windows working directory");
    };
    let (Prefix::Disk(letter) | Prefix::VerbatimDisk(letter)) = prefix.kind() else {
        return; // A working directory on a UNC share has no associated drive letter.
    };
    let drive = format!("{}:", char::from(letter));
    assert_eq!(
        paths::resolve_future(Path::new(&drive)).unwrap(),
        kumade::platform::canonicalize(Path::new(&format!(r"{drive}\"))).unwrap()
    );
}
#[test]
fn profile_artifacts_are_found_without_collecting_all_user_documents() {
    let (_temp, s) = fixture();
    let p = plan(s);
    assert_eq!(p.files.len(), 2);
    assert!(
        p.files
            .iter()
            .any(|f| f.artifacts.contains(&"windows.recent".to_owned()))
    );
}
#[test]
fn group_policy_covers_cached_domain_and_user_preferences_without_collecting_siblings() {
    let (_temp, s) = fixture();
    let expected = [
        "Windows/System32/GroupPolicy/DataStore/0/sysvol/example.test/Policies/{GUID}/gpt.ini",
        "ProgramData/Microsoft/Group Policy/History/{GUID}/Machine/Preferences/Groups/Groups.xml",
        "Users/test/AppData/Local/Microsoft/Group Policy/History/{GUID}/User/Preferences/Drives/Drives.xml",
        "Users/Other/AppData/Local/Microsoft/Group Policy/History/{GUID}/User/Registry.pol",
        "Users/test/AppData/Local/GroupPolicy/legacy.ini",
    ];
    let unrelated = "Users/test/AppData/Local/Microsoft/Group Policy/Other/private.xml";
    for path in expected.into_iter().chain([unrelated]) {
        let file = s.root.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, b"policy fixture").unwrap();
    }
    // Directory sources enumerate the available profiles at discovery time.
    let s = discovery::directory_source(&s.root, "C", "HOST01").unwrap();
    let p = plan(s);
    for path in expected {
        assert!(
            p.files
                .iter()
                .any(|f| f.relative_path == Path::new(path) && f.artifacts == ["windows.gpo"]),
            "{path}"
        );
    }
    assert!(
        !p.files
            .iter()
            .any(|f| f.relative_path == Path::new(unrelated))
    );
}

#[test]
fn complete_database_directory_includes_recovery_companions() {
    let (_temp, s) = fixture();
    fs::create_dir_all(s.root.join("Windows/System32/sru")).unwrap();
    for name in ["SRUDB.dat", "SRU.log", "SRU.chk", "SRU00001.log"] {
        fs::write(
            s.root.join("Windows/System32/sru").join(name),
            b"recovery input",
        )
        .unwrap();
    }
    let p = plan(s);
    assert_eq!(
        p.files
            .iter()
            .filter(|f| f.artifacts.contains(&"windows.srum".to_owned()))
            .count(),
        4
    );
}
#[test]
fn artifact_selection_is_explicit_in_coverage() {
    let (_temp, s) = fixture();
    let p = discovery::build_plan(vec![s], &rules(), &["windows.prefetch".into()], false).unwrap();
    assert_eq!(p.files.len(), 1);
    assert!(
        p.coverage
            .iter()
            .any(|c| c.artifact_id == "windows.recent" && c.status == "Excluded")
    );
}
#[test]
fn unknown_artifact_does_not_silently_collect_nothing() {
    let (_temp, s) = fixture();
    assert!(discovery::build_plan(vec![s], &rules(), &["does-not-exist".into()], false).is_err());
}
#[test]
fn overlapping_definitions_copy_once_with_both_origins() {
    let (_temp, s) = fixture();
    let r=Rules::load("SchemaVersion: 1\nArtifacts:\n - {Id: a, Name: A, Category: X, Patterns: ['Windows/Prefetch/**']}\n - {Id: b, Name: B, Category: X, Patterns: ['Windows/Prefetch/*.pf']}").unwrap();
    let p = discovery::build_plan(vec![s], &r, &[], false).unwrap();
    assert_eq!(p.files.len(), 1);
    assert_eq!(p.files[0].artifacts, vec!["a", "b"]);
}
#[test]
fn collect_and_verify_round_trip_preserves_source_bytes() {
    let (temp, s) = fixture();
    let p = plan(s.clone());
    let original = fs::read(&p.files[0].source_path).unwrap();
    let (root, summary) = collect::collect(&p, &temp.path().join("results"), &options()).unwrap();
    assert_eq!(summary.failed, 0);
    assert_eq!(summary.collected, 2);
    assert_eq!(verify::verify(&root).unwrap(), (2, true));
    assert_eq!(fs::read(&p.files[0].source_path).unwrap(), original);
    for r in read_records(&root) {
        assert!(r.verified);
        assert_eq!(r.status, "Acquired");
        assert_eq!(r.sha256.as_ref().unwrap().len(), 64);
    }
}
#[test]
fn offline_dpapi_fixture_is_acquired_and_verified_even_when_hidden_on_windows() {
    // A synthetic profile on a temporary volume tree. No real key material.
    let (temp, source) = fixture();
    let relative = Path::new(
        "Users/test/AppData/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-1001/00000000-0000-0000-0000-000000000001",
    );
    let path = source.root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let data = b"synthetic offline fixture";
    let mut file = File::options();
    file.write(true).create_new(true);
    #[cfg(windows)]
    let flags = {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_SYSTEM,
        };
        let flags = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;
        file.attributes(flags);
        flags
    };
    file.open(&path).unwrap().write_all(data).unwrap();
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        assert_eq!(
            fs::metadata(&path).unwrap().file_attributes() & flags,
            flags
        );
    }

    let plan =
        discovery::build_plan(vec![source], &rules(), &["windows.dpapi".into()], false).unwrap();
    assert_eq!(plan.files.len(), 1);
    assert!(plan.files[0].relative_path.ends_with(relative));
    let (root, summary) =
        collect::collect(&plan, &temp.path().join("results"), &options()).unwrap();
    assert_eq!(summary.collected, 1);
    let records = read_records(&root);
    assert_eq!(records.len(), 1);
    let row = &records[0];
    assert_eq!(row.artifact_ids, "windows.dpapi");
    assert_eq!(row.status, "Acquired");
    assert!(row.verified);
    let stored = root.join(row.relative_output_path.as_ref().unwrap());
    assert_eq!(fs::read(stored).unwrap(), data);
    assert_eq!(verify::verify(&root).unwrap(), (1, true));
}

#[test]
fn payload_tampering_is_detected() {
    let (temp, s) = fixture();
    let (root, _) = collect::collect(&plan(s), &temp.path().join("results"), &options()).unwrap();
    let record = read_records(&root).remove(0);
    fs::write(root.join(record.relative_output_path.unwrap()), b"tampered").unwrap();
    assert!(verify::verify(&root).is_err());
}
#[test]
fn coverage_tampering_is_detected() {
    let (temp, s) = fixture();
    let (root, _) = collect::collect(&plan(s), &temp.path().join("results"), &options()).unwrap();
    fs::write(root.join(paths::record("Coverage.csv")), b"tampered").unwrap();
    assert!(verify::verify(&root).is_err());
}
#[test]
fn absent_planned_file_does_not_become_success() {
    let (temp, s) = fixture();
    let p = plan(s);
    fs::remove_file(&p.files[0].source_path).unwrap();
    let (root, summary) = collect::collect(&p, &temp.path().join("results"), &options()).unwrap();
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.completeness, "Partial");
    assert!(!verify::verify(&root).unwrap().1);
    assert!(
        read_records(&root)
            .iter()
            .any(|r| r.status == "Failed" && r.relative_output_path.is_some())
    );
}
#[test]
fn changed_source_is_flagged_instead_of_silently_accepting_old_plan() {
    let (temp, s) = fixture();
    let p = plan(s);
    fs::write(&p.files[0].source_path, b"a different length and new bytes").unwrap();
    let (_, summary) = collect::collect(&p, &temp.path().join("results"), &options()).unwrap();
    assert_eq!(summary.partial, 1);
}
#[test]
fn live_size_and_timestamp_changes_are_observations_in_directory_and_zip() {
    let (temp, source) = fixture();
    let mut plan = plan(source);
    plan.sources[0].live = true;
    fs::write(&plan.files[0].source_path, b"new size after planning").unwrap();
    // Change only the planned timestamp on the second file.
    plan.files[1].before.as_mut().unwrap().modified_ns = Some("2000-01-01T00:00:00Z".into());
    let (dir, summary) = collect::collect(&plan, &temp.path().join("results"), &options()).unwrap();
    assert_eq!(
        (summary.collected, summary.partial, summary.failed),
        (2, 0, 0)
    );
    let zip = temp.path().join("case.zip");
    // The CLI enables these privileges before capturing the ZIP's NTFS metadata.
    #[cfg(windows)]
    kumade::metadata::enable_inventory_privileges().unwrap();
    let summary = kumade::zip_output::collect(&plan, &zip, &options()).unwrap();
    assert_eq!(summary.metadata_errors, 0, "{summary:?}");
    assert_eq!(
        (summary.collected, summary.partial, summary.failed),
        (2, 0, 0)
    );
    let restored = temp.path().join("restored");
    zip::ZipArchive::new(File::open(zip).unwrap())
        .unwrap()
        .extract(&restored)
        .unwrap();
    for root in [
        dir,
        restored.join(paths::run_name("HOST01", &plan.created_utc).unwrap()),
    ] {
        assert_eq!(verify::verify(&root).unwrap(), (2, true));
        for row in read_records(&root) {
            assert!(row.changed_during_read && row.verified && row.status == "Acquired");
        }
    }
}

#[test]
fn verified_live_copy_of_a_different_file_identity_is_partial() {
    let (temp, source) = fixture();
    let mut p = plan(source);
    p.sources[0].live = true;
    // The native directory provider records a comparable file ID on Unix.
    #[cfg(unix)]
    {
        p.files[0].before.as_mut().unwrap().identity = Some("posix:wrong:identity".into());
    }
    // ZIP requests the comparable handle-based ID on Windows as well.
    #[cfg(windows)]
    {
        p.files[0].before.as_mut().unwrap().identity = Some("win:0:0".into());
    }
    let zip = temp.path().join("case.zip");
    let summary = kumade::zip_output::collect(&p, &zip, &options()).unwrap();
    assert_eq!(summary.partial, 1);
}

#[test]
fn unavailable_memory_never_creates_a_fake_successful_dump() {
    let (temp, s) = fixture();
    let mut p = plan(s);
    p.memory_requested = true;
    let (root, summary) = collect::collect(&p, &temp.path().join("results"), &options()).unwrap();
    assert_eq!(summary.failed, 1);
    assert!(!root.join("Memory.raw").exists());
    assert!(!verify::verify(&root).unwrap().1);
}
#[test]
fn output_inside_evidence_is_rejected() {
    let (_temp, s) = fixture();
    let output = s.root.join("results");
    assert!(collect::collect(&plan(s), &output, &options()).is_err());
    assert!(!output.exists());
}
#[test]
fn impossible_space_reservation_is_rejected() {
    let (temp, s) = fixture();
    let mut o = options();
    o.reserve_bytes = u64::MAX;
    assert!(collect::collect(&plan(s), &temp.path().join("results"), &o).is_err());
}
#[test]
fn zero_length_payload_is_legitimate() {
    let (temp, s) = fixture();
    fs::write(s.root.join("Windows/Prefetch/EMPTY.pf"), []).unwrap();
    let (root, summary) =
        collect::collect(&plan(s), &temp.path().join("results"), &options()).unwrap();
    assert_eq!(summary.collected, 3);
    assert_eq!(verify::verify(&root).unwrap().0, 3);
}
#[test]
fn hashes_match_known_sha256() {
    assert_eq!(
        sha256(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
#[test]
fn compatible_timestamp_precision_does_not_create_false_change() {
    let a = Fingerprint {
        size: 1,
        modified_ns: Some("2026-10-20T08:00:00.1234567Z".into()),
        identity: None,
        ..Default::default()
    };
    let b = Fingerprint {
        modified_ns: Some("2026-10-20T08:00:00.123456700Z".into()),
        identity: Some("ntfs:45:1".into()),
        ..a.clone()
    };
    assert!(discovery::same_version(&a, &b));
}
#[test]
fn changed_file_identity_is_not_ignored() {
    let a = Fingerprint {
        identity: Some("ntfs:45:1".into()),
        ..Default::default()
    };
    let b = Fingerprint {
        identity: Some("ntfs:45:2".into()),
        ..Default::default()
    };
    assert!(!discovery::same_version(&a, &b));
}
#[test]
fn safe_join_rejects_traversal_and_windows_prefixes() {
    let t = TempDir::new().unwrap();
    for path in ["../outside", "/etc/passwd", "C:secret", "a\\b", ""] {
        assert!(paths::safe_join(t.path(), path).is_err());
    }
}
#[test]
fn raw_reader_handles_cross_block_reads_and_exact_eof() {
    let t = TempDir::new().unwrap();
    let p = t.path().join("device");
    let data: Vec<_> = (0..65536 + 512).map(|i| (i % 251) as u8).collect();
    fs::write(&p, &data).unwrap();
    let mut r = DeviceReader::new(File::open(p).unwrap(), data.len() as u64, 512).unwrap();
    r.seek(SeekFrom::Start(65530)).unwrap();
    let mut got = Vec::new();
    r.read_to_end(&mut got).unwrap();
    assert_eq!(got, data[65530..]);
    let mut end = [0; 1];
    assert_eq!(r.read(&mut end).unwrap(), 0);
}
#[test]
fn raw_reader_keeps_valid_clusters_in_a_short_final_read_ahead() {
    const BLOCK: usize = 65536;
    let temp = TempDir::new().unwrap();
    let path = temp.path().join("device");
    let bytes: Vec<_> = (0..2 * BLOCK - 4096).map(|i| (i % 251) as u8).collect();
    fs::write(&path, &bytes).unwrap();
    let mut reader = DeviceReader::new(File::open(path).unwrap(), (2 * BLOCK) as u64, 512).unwrap();
    let start = bytes.len() - 4096;
    reader.seek(SeekFrom::Start(start as u64)).unwrap();
    let mut last_cluster = vec![0; 4096];
    reader.read_exact(&mut last_cluster).unwrap();
    assert_eq!(last_cluster, &bytes[start..]);
    assert_eq!(
        reader.read(&mut [0; 1]).unwrap_err().kind(),
        std::io::ErrorKind::UnexpectedEof
    );
    reader
        .seek(SeekFrom::Start((bytes.len() - 1) as u64))
        .unwrap();
    assert_eq!(reader.read(&mut last_cluster).unwrap(), 1);
    assert_eq!(last_cluster[0], *bytes.last().unwrap());
}

#[test]
fn raw_seek_cannot_overflow_or_wrap() {
    let t = TempDir::new().unwrap();
    let p = t.path().join("device");
    fs::write(&p, vec![0; 512]).unwrap();
    let mut r = DeviceReader::new(File::open(p).unwrap(), 512, 512).unwrap();
    r.seek(SeekFrom::Start(u64::MAX)).unwrap();
    assert!(r.seek(SeekFrom::Current(1)).is_err());
    r.seek(SeekFrom::Start(0)).unwrap();
    assert!(r.seek(SeekFrom::Current(i64::MIN)).is_err());
}
#[test]
fn raw_ntfs_resident_nonresident_and_sparse_payloads() {
    let mut raw = RawVolume::open(&ntfs_image()).unwrap();
    for (name, expected) in [
        ("file-with-12345", b"12345".to_vec()),
        ("1000-bytes-file", b"12345".repeat(200)),
    ] {
        let mut out = Vec::new();
        let r = raw.copy_file(Path::new(name), None, &mut out).unwrap();
        assert_eq!(out, expected);
        assert_eq!(r.bytes, out.len() as u64);
    }
    let mut out = Vec::new();
    let r = raw
        .copy_file(Path::new("sparse-file"), None, &mut out)
        .unwrap();
    assert_eq!(r.bytes, 500005);
    assert_eq!(&out[..5], b"12345");
    assert!(out[5..500000].iter().all(|&b| b == 0));
    assert_eq!(&out[500000..], b"11111");
}
#[test]
fn raw_ntfs_hidden_metadata_and_missing_stream() {
    let mut raw = RawVolume::open(&ntfs_image()).unwrap();
    let mut data = Vec::new();
    raw.copy_file(Path::new("$MFT"), None, &mut data).unwrap();
    assert_eq!(&data[..4], b"FILE");
    let error = raw
        .copy_file(Path::new("no-such-object"), None, &mut Vec::new())
        .err()
        .unwrap();
    assert!(kumade::raw::is_missing(&error));
}

#[test]
fn skipped_sync_directory_is_reported_without_following_its_target() {
    let (temp, source) = fixture();
    let parent = temp.path().join("source/Users/test");
    let outside = temp.path().join("outside");
    let link = parent.join("OneDrive - Example");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("outside.txt"), b"outside").unwrap();
    fs::create_dir(parent.join("OneDrive")).unwrap();
    fs::write(parent.join("OneDrive/local.txt"), b"local").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    #[cfg(windows)]
    assert!(
        std::process::Command::new("cmd")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&link)
            .arg(&outside)
            .output()
            .unwrap()
            .status
            .success()
    );

    let rules = rules();
    let plan = discovery::build_plan(
        vec![source.clone()],
        &rules,
        &["windows.sync-content.onedrive".into()],
        false,
    )
    .unwrap();
    assert_eq!(plan.files.len(), 1);
    assert!(plan.files[0].relative_path.ends_with("OneDrive/local.txt"));
    assert_eq!(plan.issues.len(), 1);
    let issue = &plan.issues[0];
    assert_eq!(issue.source_id, "C");
    assert_eq!(issue.status, "Excluded");
    assert!(Path::new(&issue.path).ends_with("Users/test/OneDrive - Example"));
    #[cfg(windows)]
    {
        assert!(issue.reason.contains("reparse directory"));
        let other = discovery::build_plan(
            vec![source],
            &rules,
            &["windows.sync-content.box".into()],
            false,
        )
        .unwrap();
        assert!(other.issues.is_empty());
        fs::remove_dir(link).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn source_symlinks_are_not_followed() {
    use std::os::unix::fs::symlink;
    let (temp, s) = fixture();
    let secret = temp.path().join("outside");
    fs::write(&secret, b"outside").unwrap();
    symlink(&secret, s.root.join("Windows/Prefetch/SECRET.pf")).unwrap();
    let p = plan(s);
    assert_eq!(p.files.len(), 2);
    assert!(p.issues.iter().any(|i| i.status == "Excluded"));
}
#[cfg(unix)]
#[test]
fn opened_source_cannot_follow_a_swapped_parent_outside_scope() {
    use std::os::unix::fs::symlink;
    let (temp, s) = fixture();
    let p = plan(s.clone());
    let target = p
        .files
        .iter()
        .find(|f| {
            f.relative_path
                .to_string_lossy()
                .ends_with("PROGRAM.EXE.pf")
        })
        .unwrap();
    let original = s.root.join("Windows/Prefetch");
    fs::rename(&original, s.root.join("Windows/OldPrefetch")).unwrap();
    let outside = temp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("PROGRAM.EXE.pf"), b"secret").unwrap();
    symlink(outside, &original).unwrap();
    let record = collect::acquire_one(temp.path(), &s, target, 0, &mut HashMap::new());
    assert_eq!(record.status, "Failed");
    assert!(record.reason.contains("escaped"));
}
#[cfg(unix)]
#[test]
fn verifier_rejects_symlinked_payloads_outside_collection() {
    use std::os::unix::fs::symlink;
    let (temp, s) = fixture();
    let (root, _) = collect::collect(&plan(s), &temp.path().join("results"), &options()).unwrap();
    let record = read_records(&root).remove(0);
    let payload = root.join(record.relative_output_path.unwrap());
    let outside = temp.path().join("outside");
    fs::rename(&payload, &outside).unwrap();
    symlink(outside, &payload).unwrap();
    assert!(verify::verify(&root).is_err());
}

#[test]
fn buffered_copy_does_not_drop_large_payload_tails() {
    let (temp, s) = fixture();
    let input = s.root.join("Windows/Prefetch/LARGE.pf");
    let mut f = File::create(&input).unwrap();
    for _ in 0..9 {
        f.write_all(&vec![0x5a; 1024 * 1024]).unwrap();
    }
    f.write_all(b"tail").unwrap();
    drop(f);
    let expected = collect::hash_file(&input).unwrap();
    let (root, summary) =
        collect::collect(&plan(s), &temp.path().join("results"), &options()).unwrap();
    assert_eq!(summary.collected, 3);
    let record = read_records(&root)
        .into_iter()
        .find(|r| r.source_path.ends_with("LARGE.pf"))
        .unwrap();
    assert_eq!(record.bytes_read, expected.0);
    assert_eq!(record.sha256.as_ref(), Some(&expected.1));
}

#[test]
fn selected_scope_does_not_crawl_unselected_browser_directories() {
    let (_t, s) = fixture();
    let r = rules();
    assert!(!r.can_descend_selected(
        "Users/test/AppData/Local/Google/Chrome",
        Some("AppData/Local/Google/Chrome"),
        &["windows.prefetch".into()]
    ));
    assert!(r.can_descend_selected("Windows/Prefetch", None, &["windows.prefetch".into()]));
    let _ = s;
}

#[test]
fn raw_acquisition_is_used_for_hidden_metadata_candidates() {
    let (temp, mut s) = fixture();
    s.raw_device = Some(ntfs_image());
    let p = discovery::build_plan(vec![s], &rules(), &["windows.ntfs.mft".into()], false).unwrap();
    let (root, summary) = collect::collect(&p, &temp.path().join("results"), &options()).unwrap();
    let records = read_records(&root);
    assert_eq!(summary.collected, 1, "{records:#?}");
    assert_eq!(records[0].method, "RawNTFS");
    assert_eq!(verify::verify(&root).unwrap(), (1, true));
}

#[test]
fn raw_named_stream_is_acquired_without_losing_its_identity() {
    let mut raw = RawVolume::open(&ntfs_image()).unwrap();
    let mut bytes = Vec::new();
    let r = raw
        .copy_file(Path::new("$Secure"), Some("$SDS"), &mut bytes)
        .unwrap();
    assert!(r.bytes > 0);
    assert_eq!(r.bytes, bytes.len() as u64);
}

#[test]
fn live_output_can_be_on_an_acquired_volume_without_discovering_itself() {
    let (_temp, mut s) = fixture();
    s.live = true;
    let root = s.root.clone();
    let p = plan(s);
    let (out, summary) = collect::collect(&p, &root.join("Kumade-Results"), &options()).unwrap();
    assert_eq!(summary.collected, 2);
    assert_eq!(verify::verify(&out).unwrap(), (2, true));
}

#[test]
fn duplicate_source_ids_are_rejected_before_copying() {
    let (_temp, s) = fixture();
    assert!(discovery::build_plan(vec![s.clone(), s], &rules(), &[], false).is_err());
}

#[test]
fn invalid_plan_cannot_panic_on_an_unknown_source() {
    let (temp, s) = fixture();
    let mut p = plan(s);
    p.files[0].source_id = "absent".into();
    assert!(collect::collect(&p, &temp.path().join("results"), &options()).is_err());
}

#[test]
fn progress_labels_respect_cjk_width_and_remove_terminal_control_chars() {
    use unicode_width::UnicodeWidthStr;
    for width in 0..12 {
        let s = collect::clip_label("日本語の長いファイル名\n\u{1b}[31m", width);
        assert!(s.width() <= width);
        assert!(!s.chars().any(char::is_control));
    }
}

#[test]
fn acquired_coverage_is_not_left_in_planned_state() {
    let (temp, s) = fixture();
    let (root, _) = collect::collect(&plan(s), &temp.path().join("results"), &options()).unwrap();
    let data = fs::read_to_string(root.join(paths::record("Coverage.csv"))).unwrap();
    assert!(data.contains("Acquired"));
    let mut csv = csv::Reader::from_reader(data.as_bytes());
    let status = csv
        .headers()
        .unwrap()
        .iter()
        .position(|v| v == "Status")
        .unwrap();
    for row in csv.records() {
        assert_ne!(&row.unwrap()[status], "Planned");
    }
}

#[test]
fn sparse_output_preserves_a_zero_tail_and_logical_hash() {
    let (temp, s) = fixture();
    let p = s.root.join("Windows/Prefetch/ZERO.pf");
    File::create(&p)
        .unwrap()
        .set_len(4 * 1024 * 1024 + 31)
        .unwrap();
    let expected = collect::hash_file(&p).unwrap();
    let (root, _) = collect::collect(&plan(s), &temp.path().join("results"), &options()).unwrap();
    let r = read_records(&root)
        .into_iter()
        .find(|r| r.source_path.ends_with("ZERO.pf"))
        .unwrap();
    assert_eq!(r.bytes_read, expected.0);
    assert_eq!(r.sha256, Some(expected.1));
    assert!(verify::verify(&root).unwrap().1);
}

#[test]
fn remote_profile_paths_are_identified_before_filesystem_access() {
    for path in [
        r"\\server\share\user",
        r"\\?\UNC\server\share",
        r"\??\UNC\server\share",
    ] {
        assert!(kumade::platform::is_remote_windows_path(path), "{path}");
    }
    for path in [
        r"C:\Users\example",
        r"\\?\C:\Users\example",
        r"\\?\Volume{123}\Users\example",
    ] {
        assert!(!kumade::platform::is_remote_windows_path(path));
    }
}

#[test]
fn unavailable_volume_is_a_partial_collection_with_a_durable_issue() {
    let (temp, source) = fixture();
    let mut planned = plan(source);
    planned.issues.push(Issue {
        source_id: "UnavailableVolume".into(),
        path: "unavailable-volume".into(),
        status: "Failed".into(),
        reason: "Volume could not be opened".into(),
    });
    let (root, summary) =
        collect::collect(&planned, &temp.path().join("results"), &options()).unwrap();
    assert_eq!(summary.collected, 2);
    assert_eq!(summary.discovery_errors, 1);
    assert_eq!(summary.completeness, "Partial");
    assert!(
        fs::read_to_string(root.join(paths::record("DiscoveryIssues.csv")))
            .unwrap()
            .contains("UnavailableVolume")
    );
    assert_eq!(verify::verify(&root).unwrap(), (2, false));
}

#[test]
fn physical_host_reserve_failures_are_retained_and_sealed() {
    let (temp, source) = fixture();
    let plan = plan(source);
    let mut opts = options();
    opts.host_reserve = Some(collect::HostReserve {
        path: temp.path().to_owned(),
        bytes: u64::MAX,
    });
    let (root, summary) = collect::collect(&plan, &temp.path().join("output"), &opts).unwrap();
    assert_eq!(summary.completeness, "Partial");
    assert!(summary.failed > 0);
    assert!(
        read_records(&root)
            .iter()
            .any(|r| r.reason.contains("Physical host free-space reserve"))
    );
    assert!(!verify::verify(&root).unwrap().1);
}

#[test]
fn verifier_checks_additional_sealed_metadata_inventories() {
    let (temp, source) = fixture();
    let (root, _) =
        collect::collect(&plan(source), &temp.path().join("output"), &options()).unwrap();
    let inventory = root.join(paths::record("NTFS-Metadata.jsonl"));
    fs::write(&inventory, "{}\n").unwrap();
    let seal_path = root.join(paths::record("Seal.json"));
    let mut seal: serde_json::Value =
        serde_json::from_reader(File::open(&seal_path).unwrap()).unwrap();
    seal["MetadataSHA256"]["Kumade/NTFS-Metadata.jsonl"] =
        serde_json::Value::String(collect::hash_file(&inventory).unwrap().1);
    fs::write(&seal_path, serde_json::to_vec(&seal).unwrap()).unwrap();
    assert!(verify::verify(&root).is_ok());
    fs::write(&inventory, "{\"tampered\":true}\n").unwrap();
    assert!(
        verify::verify(&root)
            .unwrap_err()
            .to_string()
            .contains("Sealed metadata differs")
    );
}

#[test]
fn raw_storage_attributes_are_available_before_payload_writes() {
    let mut volume = RawVolume::open(&ntfs_image()).unwrap();
    let mut output = Vec::new();
    let mut sparse = false;
    volume
        .copy_file_with_attributes(
            Path::new("sparse-file"),
            None,
            &mut output,
            |attributes, writer| {
                assert!(writer.is_empty());
                sparse = attributes & 0x200 != 0;
                Ok(())
            },
        )
        .unwrap();
    assert!(sparse);
    assert!(!output.is_empty());
    let mut rejected = Vec::new();
    assert!(
        volume
            .copy_file_with_attributes(
                Path::new("sparse-file"),
                None,
                &mut rejected,
                |_, _| anyhow::bail!("blocked destination")
            )
            .is_err()
    );
    assert!(rejected.is_empty());
}

#[test]
fn container_host_writes_remain_part_of_live_source_provenance() {
    let (temp, mut source) = fixture();
    source.live = true;
    let host = source.root.clone();
    let mut opts = options();
    opts.host_reserve = Some(collect::HostReserve {
        path: host.clone(),
        bytes: 0,
    });
    let (root, _) =
        collect::collect(&plan(source), &temp.path().join("container-volume"), &opts).unwrap();
    let run: serde_json::Value =
        serde_json::from_reader(File::open(root.join(paths::record("Run.json"))).unwrap()).unwrap();
    assert_eq!(run["DestinationOnLiveSource"], true);
    assert_eq!(
        run["PhysicalHostDestination"],
        host.to_string_lossy().as_ref()
    );
}

#[test]
fn raw_stat_reports_basic_information_and_sizes_without_reading_data() {
    let mut volume = RawVolume::open(&ntfs_image()).unwrap();
    let mft = volume.stat(Path::new("$MFT"), None).unwrap();
    assert_eq!(mft.identity, "ntfs:0:1");
    assert_eq!(mft.attributes & 0x16, 0x06, "{:#x}", mft.attributes);
    // The synthetic fixture stores zero (unset) times on $MFT itself.
    assert!(!mft.directory, "{mft:?}");
    assert!(mft.size > 0 && mft.allocated >= mft.size);
    let sparse = volume.stat(Path::new("sparse-file"), None).unwrap();
    assert_ne!(sparse.attributes & 0x200, 0, "{:#x}", sparse.attributes);
    assert!(
        sparse.created != 0 && sparse.modified != 0 && sparse.changed != 0 && sparse.accessed != 0,
        "{sparse:?}"
    );
    assert!(
        sparse.allocated < sparse.size,
        "{} {}",
        sparse.allocated,
        sparse.size
    );
    let root = volume.stat(Path::new(""), None).unwrap();
    assert!(root.directory && root.attributes & 0x10 != 0 && root.size == 0);
    let sds = volume.stat(Path::new("$Secure"), Some("$SDS")).unwrap();
    assert!(sds.size > 0 && sds.identity.starts_with("ntfs:9:"));
    assert!(kumade::raw::is_missing(
        &volume.stat(Path::new("absent"), None).unwrap_err()
    ));
    assert!(kumade::raw::is_missing(
        &volume
            .stat(Path::new("$Secure"), Some("$Absent"))
            .unwrap_err()
    ));
}

#[test]
fn raw_candidate_sizes_come_from_the_raw_provider_before_the_container_exists() {
    let (_temp, mut s) = fixture();
    s.raw_device = Some(ntfs_image());
    let p = discovery::build_plan(
        vec![s],
        &rules(),
        &["windows.ntfs.mft".into(), "windows.ntfs.usn".into()],
        false,
    )
    .unwrap();
    assert!(p.unknown_sizes >= 3, "{}", p.unknown_sizes);
    let kumade::metadata::RawSizes {
        known,
        unknown,
        largest_stream,
    } = kumade::metadata::raw_candidate_sizes(&p);
    let mft = RawVolume::open(&ntfs_image())
        .unwrap()
        .stat(Path::new("$MFT"), None)
        .unwrap();
    assert!(known >= mft.size, "{known} {}", mft.size);
    // The container must hold the largest stream at its logical size.
    assert!(largest_stream >= mft.size, "{largest_stream} {}", mft.size);
    assert!(largest_stream <= known, "{largest_stream} {known}");
    // Legitimately absent objects count as zero bytes, not as unknown sizes.
    assert_eq!(unknown, 0);
    let mut without = p.clone();
    without.sources[0].raw_device = None;
    assert_eq!(
        kumade::metadata::raw_candidate_sizes(&without).unknown,
        p.unknown_sizes
    );
}

// Small enough that headers, members and the central directory all cross
// volume boundaries.
const TEST_VOLUME: u64 = 4096;

/// Join `base.001`, `base.002`, … and check that only the last is short.
fn join_volumes(base: &Path) -> Vec<u8> {
    assert!(!base.exists(), "a split archive has no unsuffixed file");
    let mut joined = Vec::new();
    let mut sizes = Vec::new();
    for i in 1.. {
        let mut name = base.as_os_str().to_owned();
        name.push(format!(".{i:03}"));
        let Ok(bytes) = fs::read(PathBuf::from(name)) else {
            break;
        };
        sizes.push(bytes.len() as u64);
        joined.extend(bytes);
    }
    assert!(sizes.len() > 1, "expected several volumes");
    let (last, full) = sizes.split_last().unwrap();
    assert!(full.iter().all(|&n| n == TEST_VOLUME) && *last <= TEST_VOLUME);
    joined
}

// Simulate the analyst on a separate computer. Only the public recipient
// is passed to Kumade. Exercise the regular ZIP readers on the decrypted file.
fn collect_test_zip_split(
    plan: &Plan,
    path: &Path,
    encrypted: bool,
    split: Option<u64>,
) -> Summary {
    let identity = age::pq::Identity::generate();
    let key = encrypted.then(|| {
        kumade::zip_output::Recipient::resolve(&identity.to_public().to_string()).unwrap()
    });
    let target = if encrypted {
        path.with_extension("zip.age")
    } else {
        path.to_owned()
    };
    let summary = kumade::zip_output::collect_split(plan, &target, &options(), key, split).unwrap();
    if split.is_some() {
        let joined = join_volumes(&target);
        fs::write(&target, joined).unwrap();
    }
    if encrypted {
        assert!(!path.exists());
        let bytes = fs::read(&target).unwrap();
        let zip = age::decrypt(&identity, &bytes).unwrap();
        fs::write(path, zip).unwrap();
    }
    summary
}

#[test]
fn zip_round_trip_preserves_paths_hashes_and_seal_without_overwriting() {
    let (temp, s) = fixture();
    let path = s.root.join("Windows/Prefetch/日本語.pf");
    fs::write(&path, []).unwrap();
    let p = plan(s);
    let parent = temp.path().join("archives");
    let name = paths::run_name("HOST01", &p.created_utc).unwrap();
    let output = paths::image_destination(&parent, &name, "zip").unwrap();
    let summary = kumade::zip_output::collect(&p, &output, &options()).unwrap();
    assert_eq!(summary.collected, 3);
    assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(output.metadata().unwrap().permissions().mode() & 0o077, 0);
    }
    let original = collect::hash_file(&output).unwrap();
    assert!(kumade::zip_output::collect(&p, &output, &options()).is_err());
    assert_eq!(original, collect::hash_file(&output).unwrap());
    let restored = temp.path().join("restored");
    #[cfg(windows)]
    {
        // Started from PowerShell 7 (as in CI), Windows PowerShell inherits a
        // PSModulePath that finds PowerShell 7's Archive module first. Its
        // Expand-Archive calls a .NET Core-only overload, so load the built-in one.
        let result = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command",
                "$ErrorActionPreference='Stop'; Import-Module \"$PSHOME\\Modules\\Microsoft.PowerShell.Archive\"; Expand-Archive -LiteralPath $env:KUMADE_ZIP_FIXTURE -DestinationPath $env:KUMADE_ZIP_RESTORED"])
            .env_remove("PSModulePath")
            .env("KUMADE_ZIP_FIXTURE", &output)
            .env("KUMADE_ZIP_RESTORED", &restored)
            .output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    #[cfg(not(windows))]
    zip::ZipArchive::new(File::open(&output).unwrap())
        .unwrap()
        .extract(&restored)
        .unwrap();
    let root = restored.join(&name);
    assert_eq!(verify::verify(&root).unwrap().0, 3);
    let rows = read_records(&root);
    assert!(rows.iter().all(|r| r.verified && r.modified_utc.is_some()));
    assert_eq!(
        fs::read(root.join("C/Windows/Prefetch/日本語.pf")).unwrap(),
        b""
    );
    let pf = root.join("C/Windows/Prefetch/PROGRAM.EXE.pf");
    assert_eq!(fs::read(&pf).unwrap(), b"synthetic prefetch input");
    fs::write(pf, b"altered").unwrap();
    assert!(verify::verify(&root).is_err());
}

#[test]
fn zip_recovers_raw_mft_and_named_stream_and_reports_missing_source() {
    check_zip_streams(false);
}

#[test]
fn encrypted_zip_recovers_raw_mft_and_named_stream_and_reports_missing_source() {
    check_zip_streams(true);
}

#[test]
fn split_zip_volumes_join_into_the_same_verified_archive() {
    check_zip_streams_split(false, Some(TEST_VOLUME));
    check_zip_streams_split(true, Some(TEST_VOLUME));
}

fn check_zip_streams(encrypted: bool) {
    check_zip_streams_split(encrypted, None);
}

fn check_zip_streams_split(encrypted: bool, split: Option<u64>) {
    let (temp, mut s) = fixture();
    s.raw_device = Some(ntfs_image());
    let mut p = discovery::build_plan(
        vec![s.clone()],
        &rules(),
        &["windows.ntfs.mft".into()],
        false,
    )
    .unwrap();
    let mut stream = p.files[0].clone();
    stream.relative_path = "$Secure".into();
    stream.source_path = s.root.join("$Secure");
    stream.stream = Some("$SDS".into());
    stream.id = "tested-stream".into();
    stream.before = None;
    let mut missing = stream.clone();
    missing.id = "missing-file".into();
    missing.before = Some(Fingerprint::default());
    missing.relative_path = "vanished".into();
    missing.source_path = s.root.join("vanished");
    p.files.extend([stream, missing]);
    let output = temp.path().join("raw.zip");
    let summary = collect_test_zip_split(&p, &output, encrypted, split);
    assert_eq!((summary.collected, summary.failed), (2, 1));
    assert_eq!(summary.completeness, "Partial");
    let restored = temp.path().join("restored");
    zip::ZipArchive::new(File::open(&output).unwrap())
        .unwrap()
        .extract(&restored)
        .unwrap();
    let root = restored.join(paths::run_name("HOST01", &p.created_utc).unwrap());
    assert_eq!(verify::verify(&root).unwrap(), (2, false));
    let mut expected = Vec::new();
    RawVolume::open(&ntfs_image())
        .unwrap()
        .copy_file(Path::new("$Secure"), Some("$SDS"), &mut expected)
        .unwrap();
    assert_eq!(
        expected,
        fs::read(root.join("_KumadeStreams/C/$Secure/$SDS")).unwrap()
    );
    assert_eq!(&fs::read(root.join("C/$MFT")).unwrap()[..4], b"FILE");
}

#[cfg(windows)]
fn lock_range(file: &File, offset: u64, len: u64) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{
        Storage::FileSystem::{LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx},
        System::IO::OVERLAPPED,
    };
    // SAFETY: OVERLAPPED is plain data; zero is a valid initial state.
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    overlapped.Anonymous.Anonymous.Offset = offset as u32;
    overlapped.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
    // SAFETY: the handle is open for this call and overlapped outlives it.
    let ok = unsafe {
        LockFileEx(
            file.as_raw_handle(),
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            len as u32,
            (len >> 32) as u32,
            &mut overlapped,
        )
    };
    assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
}

#[test]
#[cfg(any(windows, target_os = "linux"))]
fn zip_keeps_the_bytes_of_a_failed_read_under_a_partial_name() {
    check_zip_partial_read(false);
}

#[test]
#[cfg(any(windows, target_os = "linux"))]
fn encrypted_zip_keeps_the_bytes_of_a_failed_read_under_a_partial_name() {
    check_zip_partial_read(true);
}

// Replacing a partial member truncates the archive, which can remove volumes.
#[test]
#[cfg(any(windows, target_os = "linux"))]
fn split_zip_keeps_the_bytes_of_a_failed_read_under_a_partial_name() {
    check_zip_partial_read_split(false, Some(TEST_VOLUME));
    check_zip_partial_read_split(true, Some(TEST_VOLUME));
}

#[cfg(any(windows, target_os = "linux"))]
fn check_zip_partial_read(encrypted: bool) {
    check_zip_partial_read_split(encrypted, None);
}

#[cfg(any(windows, target_os = "linux"))]
fn check_zip_partial_read_split(encrypted: bool, split: Option<u64>) {
    let (temp, s) = fixture();
    // Each source read fails after some bytes. On Windows another handle locks
    // the second half of the file; /proc on Linux reports size 0 but returns data.
    #[cfg(windows)]
    let (p, id, data, _locker) = {
        let path = s.root.join("Windows/Prefetch/LOCKED.EXE-0000DEAD.pf");
        let data: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
        fs::write(&path, &data).unwrap();
        let locker = File::options().read(true).write(true).open(&path).unwrap();
        lock_range(&locker, 64 * 1024, 64 * 1024);
        let p = plan(s);
        let id = p
            .files
            .iter()
            .find(|f| f.relative_path.ends_with("LOCKED.EXE-0000DEAD.pf"))
            .unwrap()
            .id
            .clone();
        (p, id, data, locker)
    };
    #[cfg(target_os = "linux")]
    let (p, id, mut opens) = {
        use std::os::fd::{AsRawFd, FromRawFd};
        let mut p = plan(s.clone());
        let mut proc_source = s;
        proc_source.id = "D".into();
        proc_source.root = "/proc".into();
        let mut item = p.files[0].clone();
        item.id = "short-read".into();
        item.source_id = "D".into();
        item.relative_path = fs::read_link("/proc/thread-self").unwrap().join("status");
        item.source_path = proc_source.root.join(&item.relative_path);
        let name = std::ffi::CString::new(item.source_path.to_str().unwrap()).unwrap();
        // Observe opens of this test thread's proc file; the intervening close
        // prevents Linux from coalescing a second open into the first event.
        // SAFETY: inotify_init1 takes only valid flags and returns an owned fd.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(fd >= 0);
        // SAFETY: this is the only owner of the successfully opened fd.
        let opens = unsafe { File::from_raw_fd(fd) };
        // SAFETY: both the inotify fd and the NUL-terminated path remain valid.
        let watch = unsafe {
            libc::inotify_add_watch(
                opens.as_raw_fd(),
                name.as_ptr(),
                libc::IN_OPEN | libc::IN_CLOSE_NOWRITE,
            )
        };
        assert!(watch >= 0);
        item.before = None;
        p.sources.push(proc_source);
        p.files.push(item);
        (p, "short-read".to_string(), opens)
    };
    let output = temp.path().join("case.zip");
    let summary = collect_test_zip_split(&p, &output, encrypted, split);
    assert_eq!(
        (summary.failed, summary.completeness.as_str()),
        (1, "Partial")
    );
    #[cfg(target_os = "linux")]
    {
        let mut events = [0u8; 128];
        let n = opens.read(&mut events).unwrap();
        assert_eq!(
            n,
            2 * std::mem::size_of::<libc::inotify_event>(),
            "expected a single open/close pair on the failed source"
        );
    }
    let restored = temp.path().join("restored");
    zip::ZipArchive::new(File::open(&output).unwrap())
        .unwrap()
        .extract(&restored)
        .unwrap();
    let root = restored.join(paths::run_name("HOST01", &p.created_utc).unwrap());
    verify::verify(&root).unwrap();
    let row = read_records(&root)
        .into_iter()
        .find(|r| r.observation_id == id)
        .unwrap();
    assert_eq!(row.status, "Failed");
    assert!(!row.verified);
    assert!(row.reason.contains("retained the first"), "{}", row.reason);
    let stored = row.relative_output_path.unwrap();
    let artifact = stored
        .strip_suffix(&format!(".{id}.partial"))
        .expect("a failed read is stored under a .partial name");
    assert!(!root.join(artifact).exists());
    let bytes = fs::read(root.join(&stored)).unwrap();
    assert!(!bytes.is_empty());
    assert_eq!(bytes.len() as u64, row.bytes_read);
    // Sequential extractors trust local headers. Check they also see only the
    // partial name and the captured bytes, alongside the central-directory test.
    let mut stream = std::io::BufReader::new(File::open(&output).unwrap());
    let mut partial_members = 0;
    let run = paths::run_name("HOST01", &p.created_utc).unwrap();
    while let Some(mut member) = zip::read::read_zipfile_from_stream(&mut stream).unwrap() {
        let name = member.name().unwrap();
        assert_ne!(name, format!("{run}/{artifact}"));
        if name == format!("{run}/{stored}") {
            let mut prefix = Vec::new();
            member.read_to_end(&mut prefix).unwrap();
            assert_eq!(prefix, bytes);
            partial_members += 1;
        } else {
            std::io::copy(&mut member, &mut std::io::sink()).unwrap();
        }
    }
    assert_eq!(partial_members, 1);
    #[cfg(windows)]
    {
        assert!(bytes.len() <= 64 * 1024);
        assert_eq!(bytes, data[..bytes.len()]);
    }
}

#[test]
fn zip_rejects_an_impossible_reserve_before_creating_a_workspace() {
    let (temp, s) = fixture();
    let parent = temp.path().join("archives");
    let cfg = Options {
        reserve_bytes: 1 << 62,
        ..options()
    };
    let err = kumade::zip_output::collect(&plan(s), &parent.join("case.zip"), &cfg).unwrap_err();
    let message = format!("{err:#}");
    assert!(
        message.contains("Insufficient destination space") && message.contains("short by"),
        "{message}"
    );
    assert!(!parent.exists());
}

#[test]
fn zip_never_publishes_an_archive_after_fatal_failure() {
    let (temp, s) = fixture();
    let output = temp.path().join("archives").join("case.zip");
    let mut invalid = plan(s);
    invalid.files.push(invalid.files[0].clone());
    let err = kumade::zip_output::collect(&invalid, &output, &options()).unwrap_err();
    let message = format!("{err:#}");
    assert!(
        message.contains("workspace retained") && message.contains("Duplicate planned observation")
    );
    assert!(!output.exists());
}

#[test]
fn directory_space_check_counts_raw_only_ntfs_candidates() {
    let (temp, mut source) = fixture();
    source.raw_device = Some(ntfs_image());
    let p =
        discovery::build_plan(vec![source], &rules(), &["windows.ntfs.mft".into()], false).unwrap();
    assert_eq!(p.known_bytes, 0);
    let raw = kumade::metadata::raw_candidate_sizes(&p).known;
    assert!(raw > 0);
    let options = Options {
        reserve_bytes: 1 << 62,
        ..options()
    };
    let parent = temp.path().join("uncreated");
    let message = format!("{:#}", collect::collect(&p, &parent, &options).unwrap_err());
    assert!(
        message.contains(&format!("{} estimated", collect::human_bytes(raw))),
        "{message}"
    );
    assert!(!parent.exists());
}

#[test]
fn zip_keeps_verifiable_partial_evidence_when_entropy_observed_another_version() {
    let (temp, source) = fixture();
    let mut p = plan(source);
    p.files[0].expected_sha256 = Some(sha256(b"different source generation"));
    let output = temp.path().join("case.zip");
    let summary = kumade::zip_output::collect(&p, &output, &options()).unwrap();
    assert_eq!(summary.partial, 1);
    let restored = temp.path().join("restored");
    zip::ZipArchive::new(File::open(&output).unwrap())
        .unwrap()
        .extract(&restored)
        .unwrap();
    let root = restored.join(paths::run_name("HOST01", &p.created_utc).unwrap());
    assert_eq!(verify::verify(&root).unwrap(), (2, false));
    let row = read_records(&root)
        .into_iter()
        .find(|r| r.status == "Partial")
        .unwrap();
    assert!(row.verified && row.reason.contains("entropy"));
}

#[cfg(unix)]
#[test]
fn zip_rejects_an_aliased_source_destination_before_creating_directories() {
    let (temp, source) = fixture();
    let alias = temp.path().join("alias");
    std::os::unix::fs::symlink(&source.root, &alias).unwrap();
    let out = alias.join("new-output");
    let error =
        kumade::zip_output::collect(&plan(source), &out.join("case.zip"), &options()).unwrap_err();
    assert!(error.to_string().contains("overlap"));
    assert!(!out.exists());
}
