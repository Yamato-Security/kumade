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

//! Collection-policy acceptance tests use synthetic inputs only.
use kumade::{
    catalog::{DEFAULT_CATALOG, Rules},
    discovery,
    model::Plan,
    selection::{self, Options, Policy},
    wizard,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    process::Command,
};

fn put(root: &Path, rel: &str, data: &[u8]) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
}

fn run(root: &Path, args: &[&str]) -> Plan {
    let output = Command::new(env!("CARGO_BIN_EXE_kumade"))
        .current_dir(root)
        .args(["collect-test", "-X", "-P", "-d", "C", "-o", "Plan"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{:?}: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&fs::read(root.join("Plan/Plan.json")).unwrap()).unwrap()
}
fn ids(plan: &Plan) -> BTreeSet<&str> {
    plan.coverage
        .iter()
        .filter(|c| c.status != "Excluded")
        .map(|r| r.artifact_id.as_str())
        .collect()
}

#[test]
fn all_is_only_catalogue_and_scope_overrides_are_explicit() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    put(dir, "C/inetpub/wwwroot/site.aspx", b"test");
    put(dir, "C/Windows/NTDS/ntds.dit", b"test");
    put(dir, "C/Windows/Prefetch/KUMADE.pf", b"test");
    let defaults = run(dir, &[]);
    let normal = ids(&defaults);
    assert!(normal.contains("windows.iis") && !normal.contains("windows.dpapi"));
    let all = run(dir, &["-A"]);
    let r = Rules::load(DEFAULT_CATALOG).unwrap();
    assert_eq!(ids(&all).len(), r.catalog.artifacts.len());
    assert!(all.file_scan.is_none() && all.entropy_scan.is_none() && all.unsigned_pe.is_none());
    assert!(!all.live_acquisition.as_ref().unwrap().process_yara && !all.memory_requested);
    let plus = run(
        dir,
        &[
            "--include-category",
            "accounts.dpapi",
            "--exclude-category",
            "ServerRoles",
        ],
    );
    let plus_ids = ids(&plus);
    assert!(plus_ids.contains("windows.dpapi") && plus_ids.contains("windows.prefetch"));
    assert!(!plus_ids.contains("windows.iis") && !plus_ids.contains("windows.sql"));
    let except = run(
        dir,
        &[
            "--all-artifacts",
            "--exclude-category",
            "ServerRoles,Accounts.DPAPI",
            "--include-category",
            "ServerRoles.IIS",
            "--exclude-category",
            "Execution.Prefetch",
        ],
    );
    assert_eq!(except.files.len(), 1);
    assert!(except.files[0].relative_path.ends_with("site.aspx"));
    assert!(!ids(&except).contains("windows.dpapi"));
    let client = run(dir, &["-A", "--target-os", "Win11"]);
    assert!(
        !ids(&client).contains("windows.dc") && !ids(&client).contains("windows.registry.syscache")
    );
    assert!(ids(&client).contains("windows.iis") && ids(&client).contains("windows.sql"));
    let minimal = run(
        dir,
        &["-a", "windows.prefetch", "--exclude-category", "Execution"],
    );
    assert!(minimal.files.is_empty() && ids(&minimal).is_empty());
}

#[test]
fn explicitly_included_child_survives_its_parents_overlapping_definitions() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let profile = "C/Users/Alice/AppData/Local/Google/Chrome/User Data/Default";
    put(dir, &format!("{profile}/History"), b"history");
    put(dir, &format!("{profile}/Cookies"), b"cookies");
    let except = [
        "--exclude-category",
        "Browsers",
        "--include-category",
        "Browsers.Chromium",
    ];
    for prefix in [&[][..], &["-A"][..]] {
        let choice = run(dir, &[prefix, &except].concat());
        assert_eq!(choice.files.len(), 1);
        assert!(choice.files[0].relative_path.ends_with("History"));
        assert_eq!(choice.files[0].artifacts, ["windows.browsers.chromium"]);
    }
    // Explicit subcategory exclusions and sensitivity vetoes still protect
    // shared files even when a different definition requested them.
    for veto in [
        ["--exclude-sensitivity", "Sensitive"],
        ["--exclude-category", "Browsers.Profiles"],
        ["--exclude-sensitivity", "Large"],
    ] {
        let choice = run(dir, &[&except[..], &veto].concat());
        assert!(choice.files.is_empty(), "{veto:?}");
    }
}

#[test]
fn invalid_or_contradictory_policies_never_start_collection() {
    let r = Rules::load(DEFAULT_CATALOG).unwrap();
    let policy = |o: Options| Policy::new(&r, &o);
    for expr in [
        "Unknown=1GiB",
        "NTFS",
        "NTFS=0",
        "NTFS=1.5",
        "NTFS=-4",
        "Accounts=17Foo",
        "Accounts=18446744073709551615TiB",
    ] {
        assert!(
            policy(Options {
                max_size: vec![expr.into()],
                ..Default::default()
            })
            .is_err(),
            "{expr}"
        );
    }
    for o in [
        Options {
            include_category: vec!["Browsers.Unlisted".into()],
            ..Default::default()
        },
        Options {
            include_sensitivity: vec!["Foo".into()],
            ..Default::default()
        },
        Options {
            exclude_category: vec!["NTFS".into()],
            include_category: vec!["ntfs".into()],
            ..Default::default()
        },
        Options {
            include_sensitivity: vec!["PotentiallyMalicious".into()],
            exclude_sensitivity: vec!["Malicious".into()],
            ..Default::default()
        },
        Options {
            max_size: vec!["NTFS=5MiB".into(), "ntfs=1GiB".into()],
            ..Default::default()
        },
    ] {
        assert!(policy(o).is_err())
    }
    let p = policy(Options {
        max_size: vec!["NTFS=1GiB".into(), "NTFS.MFT=1MB".into()],
        ..Default::default()
    })
    .unwrap();
    assert_eq!(p.limits["NTFS"].max_bytes, 1 << 30);
    assert_eq!(p.limits["NTFS.MFT"].max_bytes, 1_000_000);
}

#[test]
fn all_artifacts_covers_every_tag_independently_of_the_default_policy() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::create_dir(dir.join("C")).unwrap();
    let all = run(dir, &["-A"]);
    let tagged = run(
        dir,
        &[
            "--include-sensitivity",
            "Default,Sensitive,PotentiallyMalicious,Large",
        ],
    );
    assert_eq!(ids(&all), ids(&tagged));
    let normal = run(dir, &[]);
    let default_tag = run(dir, &["--include-sensitivity", "default"]);
    let other_tags = run(dir, &["-A", "--exclude-sensitivity", "Default"]);
    // Opt-in software settings with the Default tag, a default event log
    // with that same tag, and a default registry hive tagged Sensitive.
    for id in ["windows.software.winget", "windows.eventlogs"] {
        assert!(ids(&all).contains(id) && ids(&default_tag).contains(id));
        assert!(!ids(&other_tags).contains(id));
    }
    assert!(!ids(&normal).contains("windows.software.winget"));
    assert!(ids(&normal).contains("windows.registry.system"));
    assert!(ids(&other_tags).contains("windows.registry.system"));
    for plan in [all, tagged, default_tag, other_tags] {
        assert!(plan.file_scan.is_none());
        assert!(!plan.live_acquisition.unwrap().process_yara);
    }
}

#[test]
fn tags_use_union_for_inclusion_and_a_veto_for_exclusions() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir(tmp.path().join("C")).unwrap();
    let p = run(
        tmp.path(),
        &[
            "--include-sensitivity",
            "Sensitive,Large",
            "--exclude-sensitivity",
            "PotentiallyMalicious",
        ],
    );
    let selected = ids(&p);
    assert!(selected.contains("windows.dpapi") && selected.contains("windows.eventlogs"));
    assert!(!selected.contains("windows.iis"));
    let p = run(
        tmp.path(),
        &["-A", "--exclude-sensitivity", "sensitive", "-k"],
    );
    let selected = ids(&p);
    assert!(!selected.contains("windows.dpapi") && !selected.contains("windows.registry.system"));
    assert!(selected.contains("windows.eventlogs"));
    let p = run(
        tmp.path(),
        &[
            "--include-sensitivity",
            "Default",
            "--exclude-sensitivity",
            "large",
        ],
    );
    assert!(!ids(&p).contains("windows.hibernation"));
}

#[test]
fn explicit_veto_prevents_leaks_through_another_profile_pattern() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let catalog = r#"
SchemaVersion: 1
Artifacts:
  - Id: windows.dpapi
    Name: Vault
    Category: Custom
    ProfilePatterns: ['Private/**']
  - Id: app.export
    Name: Bulk
    Category: Other
    Patterns: ['Users/**']
"#;
    put(root, "C/Users/A/Private/secret", b"private");
    put(root, "C/Users/A/notes", b"ordinary");
    put(root, "scope.yaml", catalog.as_bytes());
    for option in [
        ["--exclude-sensitivity", "Sensitive"],
        ["--exclude-category", "Accounts.DPAPI"],
    ] {
        let plan = run(root, &["-C", "scope.yaml", option[0], option[1]]);
        assert_eq!(plan.files.len(), 1);
        assert_eq!(plan.known_bytes, 8);
        assert!(plan.files[0].relative_path.ends_with("notes"));
        assert!(
            plan.issues
                .iter()
                .any(|i| i.status == "Excluded" && i.reason.contains("Accounts.DPAPI"))
        );
    }
}

#[test]
fn budgets_follow_acquisition_order_and_count_overlaps_once_across_volumes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let rules = Rules::load(
        r#"
SchemaVersion: 1
Artifacts:
  - {Id: windows.ntfs.mft, Name: Master, Category: Custom, Patterns: ['a-mft','c-other','d-small']}
  - {Id: windows.ntfs.usn, Name: Journal, Category: Custom, Patterns: ['z-usn','z-huge']}
  - {Id: windows.ntfs.volume, Name: Volume, Category: Custom, Patterns: ['a-mft']}
"#,
    )
    .unwrap();
    // MFT sorts before USN by path but after it in the volatility schedule.
    put(root, "C/a-mft", b"1234");
    put(root, "C/z-usn", b"abc");
    put(root, "C/z-huge", b"abcdef");
    put(root, "C/c-other", b"12");
    put(root, "D/d-small", b"1");
    let limits = Options {
        max_size: vec!["NTFS=8".into(), "NTFS.USN=3".into(), "NTFS.MFT=5".into()],
        ..Default::default()
    };
    let policy = Policy::new(&rules, &limits).unwrap();
    let sources =
        ["D", "C"].map(|id| discovery::directory_source(&root.join(id), id, "TEST").unwrap());
    let ids = wizard::default_artifacts(&rules, &[]);
    let mut p =
        discovery::build_plan_scoped(sources.into(), &rules, &ids, false, Some(policy)).unwrap();
    selection::apply(&mut p, 0).unwrap();
    let retained: BTreeSet<_> = p
        .files
        .iter()
        .map(|f| f.relative_path.to_str().unwrap())
        .collect();
    assert_eq!(retained, BTreeSet::from(["a-mft", "d-small", "z-usn"]));
    assert_eq!(p.known_bytes, 8);
    assert!(
        p.files
            .iter()
            .all(|f| f.max_bytes == Some(f.before.as_ref().unwrap().size))
    );
    let policy = p.policy.unwrap();
    assert_eq!(policy.limits["NTFS"].reserved_bytes, 8);
    assert_eq!(policy.limits["NTFS.USN"].reserved_bytes, 3);
    assert_eq!(policy.limits["NTFS.MFT"].reserved_bytes, 5);
    assert_eq!(policy.omitted, 2);
}

#[test]
fn website_policy_groups_and_stages_follow_the_builtin_catalog() {
    let rules = Rules::load(DEFAULT_CATALOG).unwrap();
    let mut stages: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
    let mut groups = BTreeMap::new();
    let mut topics = BTreeMap::new();
    for d in &rules.catalog.artifacts {
        let selector = d
            .selector()
            .unwrap_or_else(|| panic!("missing selector for {}", d.id));
        let (category, sub) = selector.split_once('.').unwrap();
        for part in [category, sub] {
            assert!(
                part.len() <= 20
                    && part.starts_with(|c: char| c.is_ascii_uppercase())
                    && part.chars().all(|c| c.is_ascii_alphanumeric()),
                "{selector}"
            );
        }
        assert_eq!(
            *groups.entry(selector).or_insert(&d.category),
            &d.category,
            "ambiguous policy for {selector}"
        );
        assert_eq!(
            *topics.entry(category).or_insert(d.topic()),
            d.topic(),
            "ambiguous wizard topic for {category}"
        );
        stages
            .entry(selector)
            .or_default()
            .insert(1 + kumade::ordering::artifact_priority(&d.id));
    }
    for (_, selector) in selection::EXTRA {
        assert!(!stages.contains_key(selector));
    }
    let published: BTreeMap<&str, BTreeSet<usize>> =
        serde_json::from_str(include_str!("../website/collection-stages.json")).unwrap();
    assert_eq!(
        stages, published,
        "regenerate the reference using website/scripts/generate_commands.py"
    );
}

#[test]
fn configured_log_directories_obey_policy_even_through_a_second_match() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let catalog = r#"
SchemaVersion: 1
Artifacts:
  - {Id: windows.iis, Name: IIS, Category: ServerRoles, Patterns: ['inetpub/logs/**']}
  - {Id: other, Name: Folder, Category: Other, Patterns: ['Audit/**']}
"#;
    put(root,"C/Windows/System32/inetsrv/config/applicationHost.config",
        br#"<configuration><system.applicationHost><sites><siteDefaults><logFile directory="%SystemDrive%\Audit"/></siteDefaults></sites></system.applicationHost></configuration>"#);
    put(root, "C/Audit/W3SVC1/access.log", b"private");
    put(root, "C/Audit/info.txt", b"ordinary");
    put(root, "scope.yaml", catalog.as_bytes());
    let normal = run(root, &["-C", "scope.yaml"]);
    assert!(normal.files.iter().any(|f| f.artifacts.len() == 2));
    for opt in [
        ["--exclude-category", "ServerRoles.IIS"],
        ["--max-size", "ServerRoles=2"],
    ] {
        let p = run(root, &["-C", "scope.yaml", "-a", "other", opt[0], opt[1]]);
        assert_eq!(p.files.len(), 1, "{opt:?}");
        assert!(p.files[0].relative_path.ends_with("info.txt"));
        assert_eq!(p.policy.unwrap().omitted, 1);
    }
}

#[test]
fn raw_streams_obey_exclusions_even_when_a_custom_definition_also_collects_them() {
    let root = tempfile::tempdir().unwrap();
    let r=Rules::load(r#"
SchemaVersion: 1
Artifacts:
  - {Id: windows.ntfs.usn, Name: USN, Category: FileSystem, RawPaths: ['$Extend/$UsnJrnl:$J']}
  - {Id: other, Name: More, Category: Custom, RawPaths: ['$Extend/$UsnJrnl:$J','$Extend/$UsnJrnl:$Max']}
"#).unwrap();
    let mut source = discovery::directory_source(root.path(), "C", "TEST").unwrap();
    source.raw_device =
        Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ntfs-testfs1.img"));
    let policy = Policy::new(
        &r,
        &Options {
            exclude_category: vec!["NTFS.USN".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let mut plan =
        discovery::build_plan_scoped(vec![source], &r, &["other".into()], false, Some(policy))
            .unwrap();
    selection::apply(&mut plan, 0).unwrap();
    assert_eq!(plan.files.len(), 1);
    assert_eq!(plan.files[0].stream.as_deref(), Some("$Max"));
    assert_eq!(plan.unknown_sizes, 1);
}

#[test]
fn previewing_a_disk_image_respects_source_os_and_reports_omissions_in_csv() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ntfs-testfs1.img"),
        root.join("test.dd"),
    )
    .unwrap();
    let preview = Command::new(env!("CARGO_BIN_EXE_kumade"))
        .current_dir(root)
        .args([
            "collect-test",
            "-X",
            "-P",
            "--image",
            "test.dd",
            "-o",
            "out",
            "--plan-format",
            "csv",
            "-A",
            "--max-size",
            "NTFS.MFT=1KiB",
            "--target-os",
            "Win7",
            "--exclude-category",
            "Accounts.DPAPI",
        ])
        .output()
        .unwrap();
    assert!(
        preview.status.success(),
        "{}",
        String::from_utf8_lossy(&preview.stderr)
    );
    let mut reader = csv::Reader::from_path(root.join("out/Plan-Summary.csv")).unwrap();
    let summary: BTreeMap<String, String> = reader.deserialize().next().unwrap().unwrap();
    assert_eq!(summary["OmittedByPolicy"], "1");
    assert_eq!(summary["AllArtifacts"], "true");
    assert_eq!(summary["TargetOS"], "Win7");
    assert_eq!(summary["MaxSize"], "NTFS.MFT=1KiB");
    assert_eq!(summary["ExcludedCategories"], "Accounts.DPAPI");
    assert_eq!(summary["FileYaraScanRequested"], "false");
    assert_eq!(summary["ProcessYara"], "false");
    assert!(summary["FileYaraRules"].is_empty() && summary["ProcessYaraRules"].is_empty());
    let mut coverage = csv::Reader::from_path(root.join("out/Coverage.csv")).unwrap();
    let reasons: BTreeMap<_, _> = coverage
        .deserialize::<BTreeMap<String, String>>()
        .map(|row| {
            let row = row.unwrap();
            (row["ArtifactId"].clone(), row["Reason"].clone())
        })
        .collect();
    assert!(reasons["windows.ntfs.mft"].starts_with("Collection policy omitted"));
    assert!(reasons["windows.sum"].starts_with("Requires Server"));
    assert!(reasons["windows.notepad"].starts_with("Requires Windows 11"));
    assert!(!reasons["windows.registry.syscache"].starts_with("Requires"));
}
