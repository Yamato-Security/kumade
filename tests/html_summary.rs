// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::read::GzDecoder;
use kumade::{paths, verify};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command};
use tempfile::TempDir;

fn block(html: &str, name: &str) -> Value {
    let key = format!(r#"<script type="application/octet-stream" id="{name}">"#);
    let data = html.split_once(&key).unwrap().1.split_once('<').unwrap().0;
    let decoded = STANDARD.decode(data).unwrap();
    serde_json::from_reader(GzDecoder::new(&decoded[..])).unwrap()
}

fn fixture() -> TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("source/Windows/Prefetch");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("東京.EXE.pf"), b"synthetic file contents").unwrap();
    tmp
}

fn collect(case: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kumade"));
    cmd.current_dir(case).args([
        "collect",
        "-w",
        "-X",
        "-P",
        "-d",
        "source",
        "-c",
        "TEST01",
        "--reserve-mib",
        "0",
    ]);
    cmd
}

#[test]
fn sigma_report_matches_the_scan_including_rotated_logs_and_httperr() {
    let case = fixture();
    let root = case.path();
    let site = root.join("source/inetpub/logs/LogFiles/W3SVC1");
    let errors = root.join("source/Windows/System32/LogFiles/HTTPERR");
    fs::create_dir_all(&site).unwrap();
    fs::create_dir_all(&errors).unwrap();
    let header = "#Fields: date time c-ip cs-method cs-uri-stem sc-status sc-win32-status\n";
    for (name, line) in [
        (
            "u_ex01.log",
            "2026-12-10 09:30:00 192.0.2.1 GET /WEB~1.CON 404 0\n",
        ),
        (
            "u_ex02.log",
            "2026-12-10 09:30:02 192.0.2.1 GET /movie 206 0",
        ),
    ] {
        fs::write(site.join(name), format!("{header}{line}")).unwrap();
    }
    fs::write(errors.join("httperr1.log"),concat!(
        "#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename\n",
        "2026-12-10 09:31:00 192.0.2.1 53311 192.0.2.2 80 HTTP/1.1 GET /.git/config 400 1 BadRequest -\n",
    )).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_kumade"))
        .current_dir(root)
        .args([
            "sigma-scan",
            "-d",
            "source",
            "-c",
            "TEST01",
            "-t",
            "jsonl",
            "-o",
            "results",
            "-H",
            "sigma.html",
        ])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let standalone = fs::read_to_string(root.join("sigma.html")).unwrap();
    let stats = &block(&standalone, "context")["scans"]["sigma"];
    assert_eq!(stats["status"], "Success");
    assert_eq!(stats["logs"], 3);
    assert_eq!(stats["requests"], 2);
    assert_eq!(stats["httpErrors"], 1);
    let rows = block(&standalone, "alerts-sigma");
    let rows = rows.as_array().unwrap();
    let full = fs::read_to_string(root.join("results/SigmaAlerts.jsonl")).unwrap();
    assert_eq!(rows.len(), full.lines().count());
    assert!(rows.iter().any(|r| r["LogType"] == "HTTPERR"));
    assert_eq!(
        rows.iter()
            .filter(|r| stats["directory"][r["RuleID"].as_str().unwrap()]["correlation"] == true)
            .count(),
        2
    );
    for (row, line) in rows.iter().zip(full.lines()) {
        let json: Value = serde_json::from_str(line).unwrap();
        assert_eq!(row["Comp"], "TEST01");
        assert!(
            row.as_object()
                .unwrap()
                .iter()
                .all(|(key, v)| &json[key] == v)
        );
        let source = &stats["directory"][row["RuleID"].as_str().unwrap()];
        assert!(
            source["url"]
                .as_str()
                .unwrap()
                .starts_with("https://github.com/Yamato-Security/iis-sigma-rules/blob/v")
        );
        assert!(source["url"].as_str().unwrap().ends_with(".yml"));
        if row["LogType"] == "HTTPERR" {
            assert!(
                source["original"]
                    .as_str()
                    .unwrap()
                    .starts_with("https://github.com/SigmaHQ/sigma/blob/")
            );
        }
    }
    for (flag, path, report) in [
        ("-o", "dir", "folder.html"),
        ("--zip", "case.zip", "zipped.html"),
    ] {
        let result = collect(root)
            .args(["-b", "-a", "windows.iis", flag, path, "-H", report])
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        let html = fs::read_to_string(root.join(report)).unwrap();
        assert_eq!(&block(&html, "context")["scans"]["sigma"], stats);
        let manifest = block(&html, "rows-0");
        let summary = block(&html, "alerts-sigma");
        let summary = summary.as_array().unwrap();
        assert_eq!(summary.len(), rows.len());
        for r in summary {
            let matched = manifest
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["ObservationId"] == r["ObservationId"])
                .unwrap();
            assert_eq!(matched["SourcePath"], r["SourceFile"]);
            assert!(rows.iter().any(|original| {
                original
                    .as_object()
                    .unwrap()
                    .iter()
                    .all(|(k, v)| r[k] == *v)
            }));
        }
    }
}

#[test]
fn sigma_preserves_local_rule_without_id_and_never_overwrites_a_report() {
    let case = fixture();
    let root = case.path();
    fs::write(
        root.join("web.log"),
        concat!(
            "#Fields: date time c-ip cs-method cs-uri-stem sc-status\n",
            "2026-12-10 09:30:00 192.0.2.1 GET /index.aspx 200\n",
            "invalid\n",
        ),
    )
    .unwrap();
    fs::write(root.join("private.yml"),concat!(
        "title: Local index\n",
        "description: '</script><img src=x onerror=alert(1)>'\n",
        "references: ['https://example.org/docs', 'file:///local']\n",
        "logsource:\n  category: webserver\n",
        "detection:\n  selection:\n    cs-uri-stem: /index.aspx\n  condition: selection\nlevel: low\n",
    )).unwrap();
    let scan = |out: &str| {
        Command::new(env!("CARGO_BIN_EXE_kumade"))
            .current_dir(root)
            .args([
                "sigma-scan",
                "-q",
                "-l",
                "web.log",
                "-r",
                "private.yml",
                "-o",
                out,
                "--html-summary",
                "local.htm",
            ])
            .output()
            .unwrap()
    };
    let result = scan("results");
    assert!(result.status.success(), "{result:?}");
    let html = fs::read_to_string(root.join("local.htm")).unwrap();
    assert!(!html.contains("<img src=x"));
    let stats = &block(&html, "context")["scans"]["sigma"];
    assert_eq!(stats["status"], "Partial");
    assert_eq!(stats["malformed"], 1);
    let hits = block(&html, "alerts-sigma");
    let info = &stats["directory"][hits[0]["ReportRuleKey"].as_str().unwrap()];
    assert_eq!(info["references"][0], "https://example.org/docs");
    assert!(info["url"].is_null());
    assert_eq!(hits[0]["RuleSource"], "private.yml");
    assert!(!scan("second").status.success());
    assert!(!root.join("second").exists());
    assert_eq!(fs::read_to_string(root.join("local.htm")).unwrap(), html);
}

#[test]
fn same_title_in_a_local_pack_preserves_the_matching_document() {
    let case = fixture();
    let root = case.path();
    fs::write(
        root.join("web.log"),
        "#Fields: cs-method cs-uri-stem sc-status\nGET /one 200\nGET /two 200\n",
    )
    .unwrap();
    let docs = ["one", "two", "unused"].map(|name| {
        format!(
            r#"title: Custom check
name: {name}
description: Rule {name}
references: [https://example.org/{name}]
logsource: {{category: webserver}}
detection:
  selection: {{cs-uri-stem: /{name}}}
  condition: selection
level: medium
"#
        )
    });
    fs::write(root.join("custom.yml"), docs.join("---\n")).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_kumade"))
        .current_dir(root)
        .args([
            "sigma-scan",
            "-l",
            "web.log",
            "-r",
            "custom.yml",
            "-t",
            "jsonl",
            "-o",
            "results",
            "-H",
            "local.html",
        ])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let html = fs::read_to_string(root.join("local.html")).unwrap();
    let directory = &block(&html, "context")["scans"]["sigma"]["directory"];
    assert_eq!(directory.as_object().unwrap().len(), 2);
    let rows = block(&html, "alerts-sigma");
    assert_eq!(rows.as_array().unwrap().len(), 2);
    for (i, name) in ["one", "two"].into_iter().enumerate() {
        let row = &rows[i];
        assert!(row["RuleID"].is_null());
        let details = &directory[row["ReportRuleKey"].as_str().unwrap()];
        assert_eq!(details["description"], format!("Rule {name}"));
        assert_eq!(
            details["references"][0],
            format!("https://example.org/{name}")
        );
    }
    let jsonl = fs::read_to_string(root.join("results/SigmaAlerts.jsonl")).unwrap();
    assert!(!jsonl.contains("ReportRuleKey"));
}

#[test]
fn standalone_html_retains_the_httperr_correlation_warning() {
    let case = fixture();
    let root = case.path();
    fs::write(
        root.join("httperr1.log"),
        concat!(
            "#Fields: date time c-ip cs-method cs-uri sc-status s-reason\n",
            "2026-01-01 01:01:01 192.0.2.3 GET /report 503 QueueFull\n",
            "2026-01-01 01:01:02 192.0.2.3 GET /report 503 QueueFull\n",
        ),
    )
    .unwrap();
    fs::write(
        root.join("custom.yml"),
        r#"title: Report request
name: report_get
logsource: {category: webserver}
detection:
  selection: {cs-uri-stem: /report}
  condition: selection
---
title: Repeated requests
correlation:
  type: event_count
  rules: [report_get]
  group-by: c-ip
  timespan: 5m
  condition: {gte: 2}
"#,
    )
    .unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_kumade"))
        .current_dir(root)
        .args([
            "sigma-scan",
            "-l",
            "httperr1.log",
            "-r",
            "custom.yml",
            "-o",
            "out",
            "-H",
            "report.html",
        ])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let html = fs::read_to_string(root.join("report.html")).unwrap();
    let scan = &block(&html, "context")["scans"]["sigma"];
    assert_eq!(scan["detections"], 0);
    let warning = scan["correlationWarning"].as_str().unwrap();
    assert!(warning.contains("standalone alerts suppressed: 2"));
    assert!(String::from_utf8_lossy(&result.stderr).contains(warning));
}

#[test]
fn iis_configuration_failure_is_visible_even_when_no_log_was_discovered() {
    let case = fixture();
    let root = case.path();
    let config = root.join("source/Windows/System32/inetsrv/config");
    fs::create_dir_all(&config).unwrap();
    fs::write(config.join("applicationHost.config"), "<broken").unwrap();
    let result = collect(root)
        .args(["-a", "windows.iis", "-o", "results", "-H", "report.html"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(3), "{result:?}");
    let html = fs::read_to_string(root.join("report.html")).unwrap();
    let scan = &block(&html, "context")["scans"]["sigma"];
    assert_eq!(scan["status"], "Partial");
    assert_eq!(scan["issues"], 1);
    assert_eq!(scan["logs"], 0);
}

#[cfg(unix)]
#[test]
fn only_iis_discovery_gaps_limit_sigma_coverage() {
    use std::os::unix::fs::PermissionsExt;
    let case = fixture();
    let root = case.path();
    let logs = root.join("source/inetpub/logs/LogFiles");
    fs::create_dir_all(logs.join("W3SVC1")).unwrap();
    fs::write(
        logs.join("W3SVC1/u_ex01.log"),
        "#Fields: cs-method cs-uri-stem sc-status\nGET /one 200\n",
    )
    .unwrap();
    let config = root.join("source/Windows/System32/inetsrv/config");
    fs::create_dir_all(&config).unwrap();
    fs::write(config.join("applicationHost.config"),
        r#"<configuration><system.applicationHost><sites><siteDefaults><logFile directory="%SystemDrive%\Relocated"/></siteDefaults></sites></system.applicationHost></configuration>"#
    ).unwrap();
    for (name, path, issues) in [
        ("site", logs.join("W3SVC2"), 1),
        ("custom", root.join("source/Relocated"), 1),
        ("ftp", logs.join("FTPSVC3"), 0),
        ("unrelated", root.join("source/Windows/Prefetch"), 0),
    ] {
        fs::create_dir_all(&path).unwrap();
        let saved = fs::metadata(&path).unwrap().permissions();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(&path).is_ok() {
            // Root and filesystems without Unix permissions can still read it.
            fs::set_permissions(&path, saved).unwrap();
            return;
        }
        let report = format!("{name}.html");
        let result = collect(root)
            .args([
                "-a",
                "windows.iis",
                "-a",
                "windows.prefetch",
                "-o",
                name,
                "-H",
                &report,
            ])
            .output();
        fs::set_permissions(&path, saved).unwrap();
        let result = result.unwrap();
        assert_eq!(result.status.code(), Some(3), "{name}: {result:?}");
        let html = fs::read_to_string(root.join(report)).unwrap();
        let scan = &block(&html, "context")["scans"]["sigma"];
        assert_eq!(scan["issues"], issues, "{name}");
        assert_eq!(
            scan["status"],
            if issues == 0 { "Success" } else { "Partial" },
            "{name}"
        );
        assert_eq!(scan["logs"], 1);
    }
}

// Check the user SID explicitly. An elevated test runner can read an
// Administrators-owned file even when the same user's browser cannot.
#[cfg(windows)]
fn check_report_permissions(report: &Path, evidence: &Path) {
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(r#"
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$acl = [IO.File]::GetAccessControl($env:KUMADE_TEST_REPORT)
$rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
$read = [Security.AccessControl.FileSystemRights]::Read -bor [Security.AccessControl.FileSystemRights]::Synchronize
$allowed = @('S-1-3-4', 'S-1-5-18', 'S-1-5-32-544', $me)
if (!$acl.AreAccessRulesProtected -or @($rules | Where-Object { $_.IdentityReference.Value -notin $allowed }).Count) {
    throw 'The report must not inherit access from its parent or grant other accounts access'
}
$mine = @($rules | Where-Object {
    $_.IdentityReference.Value -eq $me -and $_.AccessControlType -eq 'Allow' -and
    $_.FileSystemRights -eq $read -and !$_.IsInherited
})
if ($mine.Count -ne 1) { throw 'The collector account needs an explicit read grant on the report' }
$evidence = [IO.Directory]::GetAccessControl($env:KUMADE_TEST_EVIDENCE)
if (!$evidence.AreAccessRulesProtected -or @($evidence.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
    Where-Object { $_.IdentityReference.Value -eq $me -and $_.FileSystemRights -eq $read }).Count) {
    throw 'The report read grant must not apply to the evidence'
}
"#)
        .env("KUMADE_TEST_REPORT", report)
        .env("KUMADE_TEST_EVIDENCE", evidence)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "Checking Windows permissions failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn separate_report_agrees_with_sealed_records_and_handles_untrusted_catalog_text() {
    let case = fixture();
    let root = case.path();
    fs::write(
        root.join("catalog.yaml"),
        r#"
SchemaVersion: 1
Artifacts:
 - Id: first
   Name: '</script><img src=x onerror="window.injected=1">'
   Category: Test
   Patterns: ['Windows/Prefetch/*.pf']
 - Id: second
   Name: Second match
   Category: Other
   Patterns: ['Windows/Prefetch/**']
"#,
    )
    .unwrap();
    let output = collect(root)
        .args([
            "-C",
            "catalog.yaml",
            "-o",
            "case",
            "-H",
            "case/reports/日本語.html",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("HTML summary"));
    let report = root.join("case/reports/日本語.html");
    let html = fs::read_to_string(&report).unwrap();
    assert!(html.starts_with("<!doctype html>"));
    assert!(!html.contains("window.injected") && !html.contains("<script src="));
    let js = html
        .split_once("<script>")
        .unwrap()
        .1
        .split_once("</script>")
        .unwrap()
        .0;
    assert!(html.contains(&format!(
        "script-src 'sha256-{}'",
        STANDARD.encode(Sha256::digest(js))
    )));
    assert!(!js.contains("innerHTML") && !js.contains("eval("));
    let run = block(&html, "run");
    let context = block(&html, "context");
    let rows = block(&html, "rows-0");
    let saved = Path::new(run["delivery"]["destination"].as_str().unwrap());
    assert!(verify::verify(saved).unwrap().1);
    let sealed: Value =
        serde_json::from_slice(&fs::read(saved.join(paths::record("Summary.json"))).unwrap())
            .unwrap();
    assert_eq!(run["summary"], sealed);
    assert_eq!(run["summary"]["Collected"], 1);
    assert_eq!(run["summary"]["BytesAcquired"], 23);
    assert_eq!(run["builtin"], false);
    assert!(
        run["catalog"][0]["Name"]
            .as_str()
            .unwrap()
            .contains("window.injected")
    );
    assert_eq!(context["coverage"][0]["Acquired"], 1);
    assert_eq!(context["coverage"][1]["Acquired"], 1);
    assert!(context["sources"][0]["host"].is_null());
    assert_eq!(context["providers"], json!([]));
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["matches"], json!(["first", "second"]));
    assert_eq!(rows[0]["relative"], "Windows/Prefetch/東京.EXE.pf");
    let lengths: Vec<_> = walkdir::WalkDir::new(saved)
        .into_iter()
        .map(Result::unwrap)
        .filter(|e| e.file_type().is_file())
        .map(|e| e.metadata().unwrap().len())
        .collect();
    assert_eq!(run["delivery"]["bytes"], lengths.iter().sum::<u64>());
    assert_eq!(run["delivery"]["files"], lengths.len());
    #[cfg(windows)]
    check_report_permissions(&report, saved);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&report).unwrap().permissions().mode() & 0o077,
            0
        );
    }
}

#[test]
fn background_zip_uses_final_archive_size_and_keeps_the_sidecar_local() {
    let case = fixture();
    let root = case.path();
    let output = collect(root)
        .args([
            "-b",
            "-T8",
            "-a",
            "windows.prefetch",
            "--zip",
            "case.zip",
            "--case",
            "IR-042",
            "--examiner",
            "A. Example",
            "--note",
            "Internal case note",
            "--html-summary",
            "results.htm",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    let zip = root.join("case.zip");
    let html = fs::read_to_string(root.join("results.htm")).unwrap();
    let run = block(&html, "run");
    assert_eq!(run["delivery"]["bytes"], fs::metadata(&zip).unwrap().len());
    for field in ["CaseId", "Examiner", "Notes"] {
        assert!(run["summary"].get(field).is_none());
    }
    assert_eq!(run["delivery"]["files"], 1);
    assert_eq!(run["selected"], json!(["windows.prefetch"]));
    assert!(
        run["settings"]
            .as_array()
            .unwrap()
            .contains(&json!(["ZIP output", "Enabled"]))
    );
    assert!(
        run["settings"]
            .as_array()
            .unwrap()
            .contains(&json!(["Low priority requested", "Enabled"]))
    );
    let mut archive = zip::ZipArchive::new(fs::File::open(zip).unwrap()).unwrap();
    let record = archive
        .file_names()
        .map(Result::unwrap)
        .find(|name| name.ends_with("Kumade/Run.json"))
        .unwrap()
        .into_owned();
    let metadata: Value = serde_json::from_reader(archive.by_name(&record).unwrap()).unwrap();
    assert_eq!(metadata["CaseId"], "IR-042");
    assert_eq!(metadata["Examiner"], "A. Example");
    assert_eq!(metadata["Notes"], json!(["Internal case note"]));
    assert!(!record.contains("IR-042"));
    assert_eq!(metadata["LowPriorityRequested"], true);
    assert_eq!(metadata["AcquisitionWorkers"], 2);
    assert!(
        !archive
            .file_names()
            .filter_map(Result::ok)
            .any(|s| s.contains("results.htm"))
    );
}

#[cfg(unix)]
#[test]
fn unwritable_report_warns_in_background_and_preserves_the_acquisition_exit_code() {
    use std::os::unix::fs::PermissionsExt;
    let case = fixture();
    let root = case.path();
    let dir = root.join("reports");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    // Root and some mounted filesystems can bypass the permission restriction.
    if fs::File::create(dir.join("probe")).is_ok() {
        return;
    }
    fs::write(root.join("bad.yar"), "not a rule").unwrap();
    for (name, status) in [("complete", 0), ("partial", 3)] {
        let mut cmd = collect(root);
        cmd.args([
            "-b",
            "-a",
            "windows.prefetch",
            "-o",
            name,
            "-H",
            "reports/summary.html",
        ]);
        if status == 3 {
            cmd.args(["--scan-files", "--yara-rules", "bad.yar"]);
        }
        let output = cmd.output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(status), "{stderr}");
        assert!(output.stdout.is_empty());
        assert!(
            stderr.contains("Warning") && stderr.contains("summary.html"),
            "{stderr}"
        );
        assert!(!dir.join("summary.html").exists());
        let saved = fs::read_dir(root.join(name))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert_eq!(verify::verify(&saved).unwrap().1, status == 0);
    }
}

#[test]
fn rejects_existing_files_source_paths_and_old_snapshot_arguments_before_collection() {
    let case = fixture();
    let root = case.path();
    fs::write(root.join("prior.html"), "keep").unwrap();
    for name in [
        "prior.html",
        "source/inside.html",
        "all",
        "newest",
        "3",
        "report.json",
        "CON.html",
    ] {
        let result = collect(root)
            .args(["-o", "case", "-H", name])
            .output()
            .unwrap();
        assert!(!result.status.success(), "{name}");
        assert!(!root.join("case").exists(), "{name}");
    }
    assert_eq!(fs::read_to_string(root.join("prior.html")).unwrap(), "keep");
    assert!(!root.join("source/inside.html").exists());
    let test = Command::new(env!("CARGO_BIN_EXE_kumade"))
        .current_dir(root)
        .args([
            "collect-test",
            "-w",
            "-X",
            "-d",
            "source",
            "-o",
            "case",
            "-H",
            "ignored.html",
        ])
        .output()
        .unwrap();
    assert!(!test.status.success());
    assert!(!root.join("ignored.html").exists());
    assert!(!root.join("case").exists());
}

#[cfg(unix)]
#[test]
fn rejects_dangling_links_and_a_parent_that_redirects_into_source() {
    let case = fixture();
    let root = case.path();
    std::os::unix::fs::symlink("missing", root.join("dangling.html")).unwrap();
    std::os::unix::fs::symlink("source", root.join("alias")).unwrap();
    for name in ["dangling.html", "alias/inside.html"] {
        assert!(
            !collect(root)
                .args(["-o", "case", "-H", name])
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    assert!(!root.join("missing").exists());
    assert!(!root.join("source/inside.html").exists());
}

#[test]
fn default_and_discovery_help_do_not_offer_or_create_a_report() {
    let temp = fixture();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kumade"));
    let help = cmd.args(["collect-test", "--help"]).output().unwrap();
    assert!(!String::from_utf8_lossy(&help.stdout).contains("--html-summary"));
    let output = collect(temp.path())
        .args(["-a", "windows.prefetch", "-o", "case"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("HTML summary"));
    assert!(
        walkdir::WalkDir::new(temp.path()).into_iter().all(|p| p
            .unwrap()
            .path()
            .extension()
            .is_none_or(|s| s != "html"))
    );
}

#[test]
fn late_scan_matches_share_a_manifest_row_and_failures_keep_the_partial_report() {
    let case = fixture();
    let root = case.path();
    fs::write(root.join("source/extra.txt"), "synthetic extra file").unwrap();
    for (dest, pattern, status) in [
        (
            "good",
            r#"rule Sample { meta: score=84 quality=66 note="</script><script>window.injected=1</script>" strings: $a = "synthetic" condition: $a }"#,
            0,
        ),
        ("broken", "broken rule", 3),
    ] {
        fs::write(root.join("rules.yar"), pattern).unwrap();
        let report = format!("{dest}.html");
        let output = collect(root)
            .args([
                "-a",
                "windows.prefetch",
                "-o",
                dest,
                "-H",
                &report,
                "--scan-files",
                "--yara-rules",
                "rules.yar",
            ])
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(status),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let html = fs::read_to_string(root.join(report)).unwrap();
        let run = block(&html, "run");
        assert!(!html.contains("window.injected"));
        let alerts = block(&html, "alerts-files");
        let scan = &block(&html, "context")["scans"]["files"];
        assert_eq!(
            alerts.as_array().unwrap().len() as u64,
            scan["detections"].as_u64().unwrap()
        );
        let rows = block(&html, "rows-0");
        if status == 0 {
            assert_eq!(scan["added"], 1);
            assert_eq!(scan["matches"], 2);
            for row in alerts.as_array().unwrap() {
                assert_eq!(row["Rule"], "Sample");
                assert_eq!(row["ForgeTier"], "Custom");
                assert_eq!(row["ScanPackage"], "Custom");
                assert_eq!(row["Level"], "High");
                assert_eq!(row["Score"], "84");
                assert_eq!(row["Quality"], "66");
                assert_eq!(row["HashMatchesAnalysis"], "true");
            }
            assert_eq!(run["summary"]["Collected"], 2);
            let rows = rows.as_array().unwrap();
            assert_eq!(rows.len(), 2);
            let pf = rows
                .iter()
                .find(|row| row["relative"].as_str().unwrap().ends_with(".pf"))
                .unwrap();
            assert_eq!(
                pf["matches"],
                json!(["windows.prefetch", "windows.files.yara"])
            );
        } else {
            assert_eq!(scan["status"], "Failed");
            assert_eq!(run["summary"]["Completeness"], "Partial");
            assert_eq!(run["summary"]["Collected"], 1);
        }
    }
}
