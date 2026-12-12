// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs,
    path::Path,
    process::{Command, Output},
};
use tempfile::tempdir;

const SHORT_NAME_RULE: &str = "460d1c7a-c03f-453d-a63d-14299ab913ae";
const NOACCESS_RULE: &str = "400eee67-cd0f-490c-bcc3-7fd1aadd0cad";
const IIS2BLEED_CORRELATION: &str = "fdac4a89-1a1d-4875-ac74-fdb3b7a126ed";

/// IIS2Bleed (CVE-2026-145705) as documented by iis2bleed.com and Elastic, from Juntei's tests:
/// client A requests `web.config` by its 8.3 short name (404, Win32 status 0) and then gets a
/// 206 range reply with Win32 status 998. B only makes ordinary range requests, C guesses a
/// short name that doesn't exist (Win32 status 2), D's address is not logged, and A's last
/// reply arrives more than five minutes after staging.
const IIS2BLEED_LOG: &str = concat!(
    "#Software: Microsoft Internet Information Services 10.0\n",
    "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip cs-version sc-status sc-substatus sc-win32-status\n",
    "2026-12-10 16:21:38 192.0.2.10 GET /assets/logo.png - 443 198.51.100.10 HTTP/2 200 0 0\n",
    "2026-12-10 16:21:39 192.0.2.10 GET /WEB~1.CON - 443 198.51.100.10 HTTP/2 404 0 0\n",
    "2026-12-10 16:21:39 192.0.2.10 GET /WEB~1.CON - 443 198.51.100.10 HTTP/2 404 0 0\n",
    "2026-12-10 16:21:44 192.0.2.10 GET /assets/logo.png - 443 198.51.100.10 HTTP/2 206 0 998\n",
    "2026-12-10 16:21:50 192.0.2.10 GET /media/intro.mp4 - 443 198.51.100.20 HTTP/2 206 0 0\n",
    "2026-12-10 16:22:00 192.0.2.10 GET /WEB~2.CON - 443 198.51.100.30 HTTP/2 404 0 2\n",
    "2026-12-10 16:22:05 192.0.2.10 GET /media/intro.mp4 - 443 198.51.100.30 HTTP/2 206 0 0\n",
    "2026-12-10 16:22:10 192.0.2.10 GET /web~1.con - 443 - HTTP/2 404 0 0\n",
    "2026-12-10 16:22:11 192.0.2.10 GET /media/intro.mp4 - 443 - HTTP/2 206 0 0\n",
    "2026-12-10 16:31:00 192.0.2.10 GET /assets/logo.png - 443 198.51.100.10 HTTP/2 206 0 0\n",
);

/// Line 2 requests a source-code folder (a SigmaHQ keyword rule). Line 3 is clean.
const KEYWORD_LOG: &str = concat!(
    "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query cs(User-Agent) sc-status\n",
    "2026-01-01 01:02:03 192.0.2.1 GET /docs/.git/ - reader 200\n",
    "2026-01-01 01:02:04 192.0.2.1 GET /index.aspx - reader 200\n",
);

fn kumade(args: &[&str], cwd: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kumade"))
        .args(args)
        .current_dir(cwd)
        .env("NO_COLOR", "1")
        .output()
        .unwrap()
}

fn assert_exit(result: &Output, code: i32) {
    assert_eq!(
        result.status.code(),
        Some(code),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

fn put(root: &Path, path: &str, content: impl AsRef<[u8]>) {
    let file = root.join(path);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, content).unwrap();
}

fn jsonl(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn alert_lines(rows: &[Value], file_suffix: &str) -> BTreeSet<(String, u64)> {
    rows.iter()
        .filter(|r| r["SourceFile"].as_str().unwrap().ends_with(file_suffix))
        .map(|r| {
            (
                r["RuleID"].as_str().unwrap().to_owned(),
                r["SourceLine"].as_u64().unwrap(),
            )
        })
        .collect()
}

fn expected(alerts: &[(&str, &[u64])]) -> BTreeSet<(String, u64)> {
    alerts
        .iter()
        .flat_map(|(id, lines)| lines.iter().map(|l| (id.to_string(), *l)))
        .collect()
}

/// Statuses by file name, for the logs the result table lists.
fn statuses(rows: &[Value]) -> Vec<(String, String, u64)> {
    let mut found: Vec<_> = rows
        .iter()
        .map(|r| {
            let file = r["SourceFile"].as_str().unwrap().replace('\\', "/");
            (
                file.rsplit('/').next().unwrap().to_owned(),
                r["Status"].as_str().unwrap().to_owned(),
                r["Requests"].as_u64().unwrap_or(0),
            )
        })
        .collect();
    found.sort();
    found
}

#[test]
fn offline_volume_scans_site_and_relocated_logs_and_reports_iis2bleed() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let volume = root.join("C");
    put(
        &volume,
        "inetpub/logs/LogFiles/W3SVC1/u_ex261210.log",
        IIS2BLEED_LOG,
    );
    // applicationHost.config moves the second site's logs out of inetpub.
    put(
        &volume,
        "Windows/System32/inetsrv/config/applicationHost.config",
        r#"<configuration><system.applicationHost><sites>
            <site name="Default" id="1"/>
            <site name="Shop" id="2"><logFile directory="C:\WebLogs"/></site>
        </sites></system.applicationHost></configuration>"#,
    );
    put(&volume, "WebLogs/W3SVC2/u_ex260101.log", KEYWORD_LOG);
    // FTP and HTTP.sys error logs share the format but are not web requests.
    put(
        &volume,
        "inetpub/logs/LogFiles/FTPSVC2/u_ex261210.log",
        "#Fields: date time c-ip cs-method cs-uri-stem sc-status\n2026-12-10 01:00:00 192.0.2.9 RETR /docs/.git/ 226\n",
    );
    put(
        &volume,
        "Windows/System32/LogFiles/HTTPERR/httperr1.log",
        "#Fields: date time c-ip cs-uri s-reason\n2026-12-10 01:00:00 192.0.2.9 /docs/.git/ BadRequest\n",
    );
    // Web content that happens to end in .log is neither scanned nor listed.
    put(&volume, "inetpub/wwwroot/app/debug.log", "starting\n");

    let result = kumade(
        &[
            "sigma-scan",
            "-d",
            "C",
            "--computer",
            "WEB01",
            "-o",
            "out",
            "--format",
            "jsonl",
        ],
        root,
    );
    assert_exit(&result, 0);
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(stdout.contains("IIS web logs: 2"), "{stdout}");
    assert!(stdout.contains("FTP/SMTP/NNTP logs skipped: 1"), "{stdout}");

    let alerts = jsonl(&root.join("out/SigmaAlerts.jsonl"));
    assert_eq!(
        alert_lines(&alerts, "u_ex261210.log"),
        expected(&[
            (SHORT_NAME_RULE, &[4, 5, 8, 10]),
            (NOACCESS_RULE, &[6]),
            (IIS2BLEED_CORRELATION, &[4, 5, 6]),
        ])
    );
    let relocated = alert_lines(&alerts, "u_ex260101.log");
    assert_eq!(relocated.len(), 1);
    assert_eq!(relocated.iter().next().unwrap().1, 2);
    let correlation = alerts
        .iter()
        .find(|r| r["RuleID"] == IIS2BLEED_CORRELATION)
        .unwrap();
    assert_eq!(correlation["Level"], "high");
    assert_eq!(correlation["Comp"], "WEB01");
    assert_eq!(correlation["Site"], "W3SVC1");
    assert_eq!(correlation["Win32Status"], "0");
    assert!(
        correlation["RuleSource"]
            .as_str()
            .unwrap()
            .ends_with("rules/yamato/iis2bleed_staging_then_partial_content.yml")
    );
    // The correlation's base rules are not alerts on their own.
    assert!(
        alerts
            .iter()
            .all(|r| r["Level"] != "informational" && r["RuleAuthor"].is_string())
    );

    let logs = jsonl(&root.join("out/ScannedLogs.jsonl"));
    assert_eq!(
        statuses(&logs),
        [
            ("u_ex260101.log".into(), "Scanned".into(), 2),
            ("u_ex261210.log".into(), "NotWeb".into(), 0),
            ("u_ex261210.log".into(), "Scanned".into(), 10),
        ]
    );

    // Results are never overwritten.
    let again = kumade(&["sigma-scan", "-q", "-d", "C", "-o", "out"], root);
    assert_exit(&again, 2);
}

#[test]
fn logs_folder_finds_any_layout_and_writes_csv() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    put(root, "copied/server1/u_ex260101.log", KEYWORD_LOG);
    // A custom name is read when it declares W3C fields near the start.
    put(root, "copied/server1/frontend-access.log", KEYWORD_LOG);
    // Other files are skipped after the first 4 KiB, even if a later line would match.
    let mut application = "x".repeat(5000);
    application.push('\n');
    application.push_str(KEYWORD_LOG);
    put(root, "copied/server1/application.log", &application);

    let result = kumade(
        &[
            "sigma-scan",
            "-q",
            "--logs",
            "copied",
            "--computer",
            "SRV1",
            "-o",
            "out",
        ],
        root,
    );
    assert_exit(&result, 0);
    assert!(result.stdout.is_empty());
    let mut alerts = csv::Reader::from_path(root.join("out/SigmaAlerts.csv")).unwrap();
    assert_eq!(
        alerts.headers().unwrap().iter().collect::<Vec<_>>(),
        [
            "Comp",
            "Timestamp",
            "SourceFile",
            "SourceLine",
            "Site",
            "ClientIP",
            "ServerIP",
            "Method",
            "URIStem",
            "URIQuery",
            "Status",
            "Substatus",
            "Win32Status",
            "UserAgent",
            "RuleTitle",
            "RuleID",
            "Level",
            "RuleAuthor",
            "RuleSource",
        ]
    );
    let rows: Vec<csv::StringRecord> = alerts.records().map(Result::unwrap).collect();
    let files: BTreeSet<_> = rows
        .iter()
        .map(|r| {
            r[2].replace('\\', "/")
                .rsplit('/')
                .next()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(
        files,
        BTreeSet::from(["frontend-access.log".into(), "u_ex260101.log".into()])
    );
    assert!(
        rows.iter()
            .all(|r| &r[0] == "SRV1" && &r[3] == "2" && &r[13] == "reader")
    );
    let logs: Vec<csv::StringRecord> = csv::Reader::from_path(root.join("out/ScannedLogs.csv"))
        .unwrap()
        .records()
        .map(Result::unwrap)
        .collect();
    let mut listed: Vec<_> = logs
        .iter()
        .map(|r| {
            (
                r[0].replace('\\', "/")
                    .rsplit('/')
                    .next()
                    .unwrap()
                    .to_owned(),
                r[1].to_owned(),
            )
        })
        .collect();
    listed.sort();
    assert_eq!(
        listed,
        [
            ("application.log".to_owned(), "NotW3C".to_owned()),
            ("frontend-access.log".into(), "Scanned".into()),
            ("u_ex260101.log".into(), "Scanned".into()),
        ]
    );
}

#[test]
fn local_rules_are_added_and_checked_before_any_output() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    put(root, "u_ex260101.log", KEYWORD_LOG);
    put(
        root,
        "rules/index.yml",
        "title: Index page\nid: 5f9c1f57-2f43-4a5e-9d55-1b7d1d4b0b5e\nlogsource:\n  category: webserver\ndetection:\n  selection:\n    cs-uri-stem: /index.aspx\n  condition: selection\nlevel: low\n",
    );
    // Rules for other log sources are skipped.
    put(
        root,
        "rules/process.yml",
        "title: Process\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    Image|endswith: '\\cmd.exe'\n  condition: selection\nlevel: low\n",
    );
    let result = kumade(
        &[
            "sigma-scan",
            "-q",
            "--logs",
            "u_ex260101.log",
            "--rules",
            "rules",
            "-o",
            "out",
            "--format",
            "jsonl",
        ],
        root,
    );
    assert_exit(&result, 0);
    let alerts = jsonl(&root.join("out/SigmaAlerts.jsonl"));
    let local: Vec<_> = alerts
        .iter()
        .filter(|r| r["RuleTitle"] == "Index page")
        .collect();
    assert_eq!(local.len(), 1);
    assert_eq!(local[0]["SourceLine"], 3);
    assert_eq!(local[0]["RuleSource"], "index.yml");

    put(
        root,
        "bad/broken.yml",
        "title: Broken\nlogsource:\n  category: webserver\ndetection:\n  condition: missing\n",
    );
    let result = kumade(
        &[
            "sigma-scan",
            "-q",
            "--logs",
            "u_ex260101.log",
            "--rules",
            "bad",
            "-o",
            "out2",
        ],
        root,
    );
    assert_exit(&result, 2);
    assert!(!root.join("out2").exists());
}

#[test]
fn reports_no_logs_unreadable_logs_and_rule_notices() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    fs::create_dir_all(root.join("empty/Windows")).unwrap();
    let result = kumade(&["sigma-scan", "-q", "-d", "empty", "-o", "out"], root);
    assert_exit(&result, 2);
    assert!(String::from_utf8_lossy(&result.stderr).contains("No IIS web logs were found"));

    let notices = kumade(&["sigma-scan", "--rule-notices"], root);
    assert_exit(&notices, 0);
    let text = String::from_utf8_lossy(&notices.stdout);
    for expected in ["Detection Rule License", "Apache License", "MIT License"] {
        assert!(text.contains(expected), "{expected}");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        put(root, "logs/u_ex260101.log", KEYWORD_LOG);
        put(root, "logs/u_ex260102.log", KEYWORD_LOG);
        let locked = root.join("logs/u_ex260102.log");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        // Root can still read the file, so only check the partial result where it is denied.
        if fs::File::open(&locked).is_err() {
            let result = kumade(
                &["sigma-scan", "-q", "--logs", "logs", "-o", "partial"],
                root,
            );
            assert_exit(&result, 3);
            let logs = fs::read_to_string(root.join("partial/ScannedLogs.csv")).unwrap();
            assert!(logs.contains("u_ex260102.log,ReadError,0,0,"), "{logs}");
            assert!(logs.contains("u_ex260101.log,Scanned,2,0,"), "{logs}");
        }
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o644)).unwrap();
    }
}

#[cfg(target_pointer_width = "64")]
#[test]
fn image_scan_reads_logs_inside_ntfs() {
    use fstool::{
        block::{BlockDevice, FileBackend},
        fs::{FileMeta, ntfs::Ntfs},
        part::{Gpt, Partition, PartitionKind, PartitionTable, slice_partition},
    };
    let temp = tempdir().unwrap();
    let root = temp.path();
    {
        let mut disk = FileBackend::create(root.join("web.dd"), 66 << 20).unwrap();
        let table = Gpt::build(vec![Partition::new(
            2048,
            131072,
            PartitionKind::MicrosoftBasicData,
        )])
        .unwrap();
        table.write(&mut disk).unwrap();
        {
            let mut volume = slice_partition(&table, &mut disk, 0).unwrap();
            let mut ntfs = Ntfs::format(&mut volume, &Default::default()).unwrap();
            let meta = FileMeta::default();
            for path in [
                "/inetpub",
                "/inetpub/logs",
                "/inetpub/logs/LogFiles",
                "/inetpub/logs/LogFiles/W3SVC1",
            ] {
                ntfs.create_dir(&mut volume, path, meta).unwrap();
            }
            ntfs.create_file_from_reader(
                &mut volume,
                "/inetpub/logs/LogFiles/W3SVC1/u_ex261210.log",
                &mut IIS2BLEED_LOG.as_bytes(),
                IIS2BLEED_LOG.len() as u64,
                meta,
            )
            .unwrap();
            ntfs.flush(&mut volume).unwrap();
        }
        disk.sync().unwrap();
    }
    let result = kumade(
        &[
            "sigma-scan",
            "-q",
            "--image",
            "web.dd",
            "--computer",
            "WEB",
            "-o",
            "out",
            "--format",
            "jsonl",
        ],
        root,
    );
    assert_exit(&result, 0);
    let alerts = jsonl(&root.join("out/SigmaAlerts.jsonl"));
    assert_eq!(
        alert_lines(&alerts, "u_ex261210.log"),
        expected(&[
            (SHORT_NAME_RULE, &[4, 5, 8, 10]),
            (NOACCESS_RULE, &[6]),
            (IIS2BLEED_CORRELATION, &[4, 5, 6]),
        ])
    );
    assert!(alerts.iter().all(|r| r["Comp"] == "WEB"));
}

#[test]
#[ignore = "requires the public W3C logs; see THIRD_PARTY_NOTICES/sigma/README.md"]
fn independently_labelled_public_logs() {
    use sha2::{Digest, Sha256};
    let temp = tempdir().unwrap();
    let src = std::path::PathBuf::from(
        std::env::var_os("KUMADE_IIS_FIXTURES").expect("set KUMADE_IIS_FIXTURES"),
    );
    for (name, sha, n) in [
        (
            "w3c_lab.log",
            "a4e1c162bc299716f98f829b1b890adab133812f27581569a96294d7c8424f0f",
            31,
        ),
        (
            "benign.log",
            "18cca6032c0479034bb549a1cc3a35de5022f6c49bd5f373e5beb125c7850407",
            16,
        ),
        (
            "ansi_cp1252.log",
            "c6143674393f2c0c78d3758c2cd1967b316b42b4f289a0286716c25662595a70",
            2,
        ),
        (
            "w3svc.log",
            "4459170de49e248b62c439f60ae2c2aef78bf6de4af87a90c0416815aebb2866",
            55,
        ),
        (
            "splunk_iis2bleed.log",
            "e3a340dd631d1e3deec826bddb7e1f783a474f62120e1cc647924e4e2d42dbe0",
            18,
        ),
    ] {
        let file = src.join(name);
        assert_eq!(
            Sha256::digest(fs::read(&file).unwrap())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            sha,
            "{name}"
        );
        let out = temp.path().join(name);
        let result = kumade(
            &[
                "sigma-scan",
                "-q",
                "--logs",
                file.to_str().unwrap(),
                "-o",
                out.to_str().unwrap(),
                "--format",
                "jsonl",
            ],
            temp.path(),
        );
        assert_exit(&result, 0);
        let logs = jsonl(&out.join("ScannedLogs.jsonl"));
        assert_eq!(logs[0]["Requests"], n, "{name}");
        let alerts = jsonl(&out.join("SigmaAlerts.jsonl"));
        match name {
            "benign.log" => assert!(alerts.is_empty()),
            "ansi_cp1252.log" => {
                assert_eq!(alerts.len(), 1);
                assert_eq!(alerts[0]["SourceLine"], 2);
            }
            // Two runs of the exploit, each requesting WEB~1.CON twice. IIS logged the range
            // reads as 200, not 206, so the correlation has nothing to pair them with.
            "splunk_iis2bleed.log" => assert_eq!(
                alert_lines(&alerts, name),
                expected(&[(SHORT_NAME_RULE, &[9, 10, 17, 18])])
            ),
            "w3c_lab.log" => {
                let high: BTreeSet<_> = alerts
                    .iter()
                    .filter(|r| matches!(r["Level"].as_str(), Some("high" | "critical")))
                    .map(|r| r["SourceLine"].as_u64().unwrap())
                    .collect();
                assert_eq!(high, BTreeSet::from([21, 22, 23, 29, 30, 31, 32, 33]));
                assert!(alerts.iter().any(|r| r["SourceLine"] == 29
                    && r["RuleID"] == "909e6939-c402-44fe-a22d-9aa41143ddda"));
            }
            _ => assert_eq!(
                alerts
                    .iter()
                    .map(|r| r["RuleID"].as_str().unwrap())
                    .collect::<BTreeSet<_>>()
                    .len(),
                5
            ),
        }
    }
}
