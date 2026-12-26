# `scan-processes`

Scan running Windows processes with YARA Forge or local YARA rules.

Run a native Windows build with suitable privileges. This is a live memory
scan, not disk-file scanning or an offline RAM-image parser.

```powershell
.\kumade.exe scan-processes -o E:\Yara-Core
.\kumade.exe scan-processes --ruleset full --rules-release 20261122 -o E:\Yara-Full
.\kumade.exe scan-processes --rules .\local.yar --pid 1234 -t jsonl -o E:\Yara-Selected
```

Matching bundled packs load offline; standard binaries download Core. Pin a release or provide local ZIP/source rules for
repeatability. Protected/inaccessible processes, read gaps, exits and timeouts
remain visible. A match is a lead; no match is not a clean bill of health.
Use [`scan-files`](scan-files.md) to check files on disk. For both hunts in one collection, use `collect -w -p --scan-files -o E:\Evidence`.
See [process-memory scanning](../yara-process-scan.md) for evaluator semantics,
chunk boundaries and rule-selection limitations.

YARA detections include `Level`, `Score`, `Quality` and [image metadata](../output/html-summary.md#inspect-a-matched-image) (`Signed`, `OriginalFileName`, `Publisher`, `SHA256` and `ImpHash`). See [how Kumade rates hits](../output/html-summary.md#yara-levels) and [review alerts in the HTML report](../output/html-summary.md#investigate-alerts).

Use `--ruleset` with the standalone command. In a collection, use `--scan-processes full` to select Full for processes and optionally `--scan-files core` to select Core for files. The results are sealed with the collection. See [bundle selection](../collection/policy.md#choose-yara-forge-bundles).

## Full command help

Snapshot from `kumade 1.3.0`. Check your binary's `--help` when using a different source/release revision.

??? info "Show full help"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.3.0

    Scan running Windows processes with YARA Forge or local YARA rules

    Usage: kumade scan-processes [OPTIONS] --output <DIR>

    Options:
      -b, --background  Run without prompts or stdout and wait for completion (errors and remote receipts go to stderr)
      -q, --quiet       Suppress progress and routine console messages
      -h, --help        Print help

    Process Selection and Scan Limits:
      -p, --pid <PID>              Limit scanning to a PID; repeat (default: all except this collector)
      -T, --threads <THREADS>      Concurrent processes (default: 2 to limit live-system pressure) [default: 2]
          --timeout <TIMEOUT>      Deadline per process in seconds; expired scans retain partial matches [default: 60]
          --chunk-mib <CHUNK_MIB>  Memory read chunk size in MiB; patterns crossing chunks may be missed [default: 16]

    YARA Rules:
      -R, --ruleset <RULESET>              YARA Forge package (bundled selection by default, otherwise core) [default: core] [possible values: core, extended, full]
          --rules-release <RULES_RELEASE>  Forge release tag YYYYMMDD, or latest [default: latest]
      -r, --rules <PATH>                   Use a local Forge ZIP, YARA file or directory of .yar/.yara files offline

    Output:
      -o, --output <DIR>     New result directory (existing directories are refused)
      -t, --format <FORMAT>  Result table format [default: csv] [possible values: csv, jsonl]
    ```

[Download plain-text help](help/scan-processes.txt).
