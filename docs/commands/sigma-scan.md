# `sigma-scan`

Scan IIS web logs with Sigma rules, live or from offline evidence.

Kumade finds IIS logs in the same way as `collect`, including the log folders that `applicationHost.config` moves elsewhere, and checks every web request against Sigma rules. It reads the logs in place without copying them. With no input option, a native Windows build scans the fixed volumes of the running system. Run it elevated so that the IIS log folders can be read.

```powershell
.\kumade.exe sigma-scan -o E:\SigmaScan
.\kumade.exe sigma-scan --volume D: -o E:\SigmaScan
.\kumade.exe sigma-scan -d F:\Mounted\C --computer WEB01 -o E:\SigmaScan
.\kumade.exe sigma-scan --image E:\Case\WEB01.E01 --computer WEB01 -o E:\SigmaScan
.\kumade.exe sigma-scan --logs E:\Case\IISLogs --format jsonl -o E:\SigmaScan
```

For a Kumade collection, use `--logs` on the host folder or `-d` on a drive folder such as `C` inside it.

Use `-d` for a mounted Windows volume or a collected drive folder, `--image` for a raw DD file or physical E01 segment set, and `--logs` for a `.log` file or a folder of logs. Kumade looks for IIS `.log` files with standard names (`u_ex*.log`) or in a `W3SVC<n>` folder. Other `.log` files must declare their W3C fields in the first 4 KiB. Kumade skips FTP, SMTP and NNTP logs.

Site access logs require a `#Fields:` header containing `cs-uri-stem`. Preserve the headers when collecting logs so that changes in field order are recorded.

Kumade also reads HTTP.sys error logs with a `#Fields:` header declaring `cs-uri` and `s-reason`. Look in `Windows/System32/LogFiles/HTTPERR`. Filter `LogType` for `HTTPERR`, then check `ErrorReason` and `QueueName`. HTTP.sys can record an error before the request reaches IIS. A missing status does not establish the outcome. Single-record Sigma rules run on these errors. IIS correlations exclude them.

`LoggedURI` preserves the complete `cs-uri` value recorded by HTTP.sys. HTTP.sys may already have decoded or truncated it, so the split into `URIStem` and `URIQuery` at the first `?` is a best estimate.

If an HTTPERR record matches a base rule used in a custom correlation, the scanner warns once per scan and counts suppressed alerts. Set `generate: true` in the Sigma `correlation` block to keep individual alerts. HTTPERR records remain outside the correlation.

For HTTPERR, the NemesIIS payload rule checks the full URI for `#End ExternalSource` together with a code marker such as `Response.Write`. A directive alone can appear in a documentation search. The IIS success and slow-error rules only evaluate site access logs.

Standard names such as `httperr1.log` also support headers after the first 4 KiB. Headerless logs are unsupported. In `ScannedLogs`, `Requests` counts site requests and `HTTPERRRecords` counts HTTP.sys errors separately.

For correlation, Kumade uses the server name from `s-computername`, the live computer name or the offline label supplied with `--computer`. If the name is unknown, Kumade groups rotated logs in the same folder and keeps separate source directories apart. Use `--computer` only when all inputs belong to one computer. If a path contains invalid UTF-8 bytes, `SourceFile` shows the escaped bytes with an `escaped:` prefix.

Kumade includes 13 generic SigmaHQ webserver rules and checks for NemesIIS (CVE-2026-142748) and IIS2Bleed (CVE-2026-145705). The IIS2Bleed correlation looks for an 8.3 short-name request followed by a partial-content response to the same client on the same site within five minutes.

The [shared IIS rules](https://github.com/Yamato-Security/iis-sigma-rules) look for SQL injection, cross-site scripting, OS command injection, path traversal and server-side request forgery in the decoded URI. The six payload rules suppress ordinary `404` responses. When the payload matches, they still alert on `404.5`, `404.11`, `404.18` and `404.19` because IIS request filtering may have blocked the attempt. Keep `sc-substatus` when exporting logs. Standard W3C logs omit POST bodies.

The rules also detect Exchange ProxyShell routing, unusual POSTs to static Exchange resources, SharePoint ToolShell indicators, wildcard probes for 8.3 filenames and POSTs to the F5 iControl Bash endpoint. These checks use IIS logs. Keep `cs-uri-query` and `cs(Referer)` when available.

Other rules flag requests for sensitive paths, forced browsing, scripts in upload folders and scanner user agents. A `304` response contains no file content. A successful `PUT` to a script path has higher priority than a WebDAV `MOVE` or `COPY`. Check file activity to identify the destination. The password guessing rule looks for at least 20 failed IIS logons from one client on one site within five minutes.

Use `--rules` to add webserver rules, including correlations. Kumade skips rules for other log sources. Run `kumade sigma-scan --rule-notices` for the source and license of each built-in rule.

The CVE-2026-105519 rule checks `cs-uri-stem` and `cs-uri-query` together for a traversal pattern at the query boundary. It flags attempts even if the server returns an error. A `200` response alone cannot prove an authorization bypass.

The IIS2heal rules help prioritize three kinds of requests.

- **NemesIIS indicators.** The rules look for payload fragments and unusual path structures. Searching for the word `NEMESIIS` alone does not trigger a payload alert. A 2xx response with indicators is rated `high`, including 202 and 207. A separate rule flags selected redirects and errors that took at least 50 ms or lack timing data. Neither status nor duration proves execution. Check ASP.NET events, worker processes and file changes.
- **Possible web shell or output paths.** A matching filename with a 200 or 206 response is rated `high`. Other or missing statuses, including 304 and 500, are rated `low`. Verify file existence and contents independently.
- **Possible CVE-2026-105519 bypass.** Within a 30-minute window, the same client receives a 302, 401 or 403 and then a 200 on an unusual spelling of the same page on the same site. The original `cs-uri-stem` values must differ. A query change alone does not count. A separate rule flags individual 200 responses to unusual paths. Both checks require a recorded `-` in `cs-username` on the 200 response. A missing column leaves the username unknown. Applications may authenticate users independently of IIS.

Keep `cs-uri-query`, `c-ip`, `sc-status`, `time-taken` and `cs(User-Agent)` in the log. The query helps distinguish other indicators from possible bypasses. Enable `s-sitename` for central W3C logging. Kumade skips site-based correlation when an unnumbered `W3SVC` directory lacks a usable site name. Preserve per-site folders when copying logs so that requests from different sites remain separate.

The result directory holds two tables:

| File | Contents |
|---|---|
| `SigmaAlerts.csv` | One row per rule match, with the request, the rule title, ID, level, author and source. Several rules can match one request. Correlation alerts follow the single-request alerts. |
| `ScannedLogs.csv` | Each log read, with its status (`Scanned`, `Partial`, `ReadError`, `NotWeb` or `UnsupportedFormat`) and its request and malformed row counts. Discovery failures include the affected path and reason (`Failed` or `Unsupported`). |

`--format jsonl` writes the same tables as `.jsonl` files. Matches alone do not change the exit code.

- `0` means the scan completed and read all discovered web logs.
- `3` means coverage was incomplete, even if no web logs could be read. Kumade keeps the results from readable logs. Check `ScannedLogs` for inaccessible folders, unreadable partitions and other errors.
- `2` indicates an error such as an invalid input path, or a completed search that found no IIS web logs.

A match is a lead to investigate, not proof of compromise. To keep the logs as evidence, collect them with `collect` (the `windows.iis` artifact family).

## Review Sigma alerts

```powershell
.\kumade.exe sigma-scan --logs E:\Case\IISLogs -o E:\SigmaScan -H E:\Reports\Sigma.html
```

Add `-H` (`--html-summary`) to save a standalone HTML report alongside the CSV or JSONL tables. Use **All levels** to select a severity and **All log types** to switch between IIS and HTTPERR. Choose **Open rule** for the bundled YAML and **Upstream** for the detection it was based on.

Treat this unencrypted report as evidence. URLs and query strings may contain sensitive information. See [automatic analysis during collection and report limits](../output/html-summary.md#review-sigma-alerts).

## Full command help

Snapshot from `kumade 1.2.0`. Check your binary's `--help` when using a different source/release revision.

??? info "Show full help"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.2.0

    Scan IIS web logs with Sigma rules, live or from offline evidence

    Usage: kumade sigma-scan [OPTIONS]

    Options:
      -q, --quiet  Suppress progress and routine console messages
      -h, --help   Print help

    Input:
      -d, --source <DIR>               Offline Windows volume or directory tree to scan (repeatable)
      -i, --image <FILE>               Scan a raw DD file or physical E01 segment set
          --map-drive <LETTER=VOLUME>  Assign an image drive letter, e.g. D=Volume-3 (repeatable)
      -D, --volume <VOLUME>            Live volume to scan, such as C: (repeatable; default: all fixed volumes)
      -l, --logs <PATH>                IIS W3C or HTTPERR .log file or folder of logs with #Fields headers
      -c, --computer <COMPUTER>        Computer name for offline evidence, used when a log does not record one
          --code-page <CODE_PAGE>      Windows ANSI code page for log lines that are not UTF-8 [default: 1252]

    Sigma Rules:
      -r, --rules <PATH>  Also load webserver Sigma rules from a YAML file or directory
          --rule-notices  Print the sources and licenses of the built-in rules

    Output:
      -o, --output <DIR>         New result directory (existing directories are refused)
      -H, --html-summary <FILE>  Save a standalone, filterable HTML report of the Sigma results
      -t, --format <FORMAT>      Result table format [default: csv] [possible values: csv, jsonl]
    ```

[Download plain-text help](help/sigma-scan.txt).
