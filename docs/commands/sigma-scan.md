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

Use `-d` for a mounted Windows volume or a collected drive folder, `--image` for a raw DD file or physical E01 segment set, and `--logs` for a log file or a folder of logs in any layout. `--logs` always reads files with standard IIS names (`u_ex*.log`) or in a `W3SVC<n>` folder. It reads other `.log` files only if they declare W3C fields in their first 4 KiB. FTP, SMTP and NNTP logs are skipped.

For IIS2Bleed correlation, Kumade uses the server name from `s-computername`, the live computer name or the offline label supplied with `--computer`. If the name is unknown, Kumade groups rotated logs in the same folder and keeps separate source directories apart. Use `--computer` only when all inputs belong to one computer. If a path contains invalid UTF-8 bytes, `SourceFile` shows the escaped bytes with an `escaped:` prefix.

The built-in rules detect CVE-2026-142748 (NemesIIS) and CVE-2026-145705 (IIS2Bleed) requests, plus 13 generic SigmaHQ webserver rules. A correlation rule reports an IIS2Bleed short-name request followed by a partial-content reply to the same client within five minutes. Add your own webserver rules, including correlation rules, with `--rules`. Rules for other log sources are skipped. Run `kumade sigma-scan --rule-notices` for the source and license of each built-in rule.

Rules translated from the log checks of IIS2heal's compromise hunt add the following:

- NemesIIS payload fragments on their own, and the outcome of an exploit request. It is rated `critical` when IIS answered with a 2xx status, because the code ran. It is rated `high` when it got another error or a redirect after 50 ms or more and its code could do harm. A rejected request (400, 403 or 404) keeps the level of the request rules.
- Requests for the web shells and command-output files that NemesIIS intrusions leave behind (`high` when IIS served them), and ordinary requests from NemesIIS scanners.
- CVE-2026-105519, the exploited IIS path-equivalence bypass of ASP.NET Forms authorization. A correlation rule reports a client that was refused on a page and then, within 30 minutes and without a signed-in user, got a 200 on another spelling of the same page. A single-request rule reports unusual spellings of a page answered with 200. No indicators have been published for this CVE, so treat these alerts as leads.

These checks read `cs-username`, `time-taken` and `cs(User-Agent)` in addition to `cs-uri-stem`, `cs-uri-query`, `c-ip` and `sc-status`. IIS logs all of them by default. A site that does not log `cs-username` looks signed out on every request.

The result directory holds two tables:

| File | Contents |
|---|---|
| `SigmaAlerts.csv` | One row per rule match, with the request, the rule title, ID, level, author and source. Several rules can match one request. Correlation alerts follow the single-request alerts. |
| `ScannedLogs.csv` | Each log read, with its status (`Scanned`, `Partial`, `ReadError`, `NotWeb` or `NotW3C`) and its request and malformed row counts. Discovery failures include the affected path and reason (`Failed` or `Unsupported`). |

`--format jsonl` writes the same tables as `.jsonl` files. Matches alone do not change the exit code.

- `0` means the scan completed and read all discovered web logs.
- `3` means coverage was incomplete, even if no web logs could be read. Kumade keeps the results from readable logs. Check `ScannedLogs` for inaccessible folders, unreadable partitions and other errors.
- `2` indicates an error such as an invalid input path, or a completed search that found no IIS web logs.

A match is a lead to investigate, not proof of compromise. To keep the logs as evidence, collect them with `collect` (the `windows.iis` artifact family).

## Full command help

Snapshot from `kumade 1.0.0`. Check your binary's `--help` when using a different source/release revision.

??? info "Show full help"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.0.0

    Scan IIS web logs with Sigma rules, live or from offline evidence

    Usage: kumade sigma-scan [OPTIONS]

    Options:
      -q, --quiet  Suppress progress and routine console messages
      -h, --help   Print help

    Input:
      -d, --source <DIR>           Offline Windows volume or directory tree to scan (repeatable)
          --image <FILE>           Scan a raw DD file or physical E01 segment set
          --volume <VOLUME>        Live volume to scan, such as C: (repeatable; default: all fixed volumes)
          --logs <PATH>            IIS W3C log file, or a folder searched for IIS logs in any layout
          --computer <COMPUTER>    Computer name for offline evidence, used when a log does not record one
          --code-page <CODE_PAGE>  Windows ANSI code page for log lines that are not UTF-8 [default: 1252]

    Sigma Rules:
          --rules <PATH>  Also load webserver Sigma rules from a YAML file or directory
          --rule-notices  Print the sources and licenses of the built-in rules

    Output:
      -o, --output <DIR>     New result directory (existing directories are refused)
          --format <FORMAT>  Result table format [default: csv] [possible values: csv, jsonl]
    ```

[Download plain-text help](help/sigma-scan.txt).
