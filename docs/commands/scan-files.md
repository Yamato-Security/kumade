# `scan-files`

Scan live Windows volumes, a directory or a file with YARA.

Use `scan-files` for a report without copying the matches. Use [`collect --scan-files`](collect.md) to preserve matching files alongside the normal evidence. Both use Boreal, the same Rust YARA engine as Juntei. [`scan-processes`](scan-processes.md) examines live process memory separately.

## Choose the input

Run as administrator on Windows to scan local fixed volumes. Save the reports on a separate drive. Repeat `--volume` to select specific volumes. Kumade normally skips the secondary destination volume and recovery partitions. It can retry a locked file through raw NTFS when scanning a live NTFS volume. Access to protected or encrypted content can still fail.

```powershell
.\kumade.exe scan-files --volume C: --ruleset core -o E:\IR\Workstation
.\kumade.exe scan-files -d C:\Users\Public -r E:\Rules -t jsonl -o E:\IR\Public
.\kumade.exe scan-files -f C:\Temp\sample.bin -r E:\Rules\triage.yar -o E:\IR\Single
```

With `-d` or `-f`, Kumade uses ordinary file access on Windows, Linux and macOS. Use `--computer` to identify an offline source. Select a new output directory outside the input tree with an existing parent.

```bash
./kumade scan-files -d /mnt/windows --computer HOST01 -r ./rules -o ./file-results
```

## Select rules and control the cost

- Choose `--ruleset core`, `--ruleset extended` or `--ruleset full`. A matching bundled pack runs offline. A standard binary downloads Core by default. Pin a dated release with `--rules-release YYYYMMDD` for repeatable scans.
- For offline use, pass `--rules` with a [Forge ZIP](update-rules.md), a UTF-8 rule file or a directory. Kumade reads the ZIP in memory. Directory rules load recursively in sorted order from `.yar` and `.yara` files. Use self-contained rules. Includes are disabled and compilation errors stop the scan.
- By default, two workers share a 256 MiB input buffer budget. `--max-file-mib` changes both the largest file accepted and that shared budget. Rule compilation and evaluation need additional memory. `-T` controls parallelism and `--timeout` sets the evaluation deadline per file in seconds (default 60).
- Use `--exclude 'Windows/Temp/**'` to skip a source-relative glob. Repeat it for other paths. Matches are case-insensitive. The scanner skips links, reparse points, the running collector, the rule inputs and its own output.
- Kumade reads each eligible regular file in full. It scans the unnamed stream as stored, without unpacking archives or carving deleted records. Run Juntei's `yara-scan` on a collected `$MFT` to examine individual resident streams.

## Read the results

| Output | What to check |
|---|---|
| `YaraFiles.csv` | Review the path relative to its source, size, SHA-256, read method, elapsed milliseconds, status and reason. Check `SizeLimit` and `Excluded` before interpreting a zero-hit result. |
| `YaraDetections.csv` | One row per matching rule and file. Review tags, metadata and the first byte offset per pattern for up to 16 patterns. The report omits matched bytes. |
| `Summary.json` | Check the rule source and hash, settings, warnings, scanned files, incomplete files and matches. `RunStarted.json` identifies the input roots. A missing summary means the run did not finish. |

YARA detections include `Level`, `Score`, `Quality` and [image metadata](../output/html-summary.md#inspect-a-matched-image) (`Signed`, `OriginalFileName`, `Publisher`, `SHA256` and `ImpHash`). See [how Kumade rates hits](../output/html-summary.md#yara-levels) and [review alerts in the HTML report](../output/html-summary.md#investigate-alerts).

Select `-t jsonl` for JSON Lines tables. Exit code `0` means the selected scope completed, `3` means a partial scan (including no eligible files), and `2` means a setup or command error. A rule match alone does not change the exit code. Investigate the file and its context before treating it as malicious.

## Preserve matching files

Add `-f core` to a collection to scan files. Add `-p extended` for a separate live process scan. See [bundle selection and limits on additional copies](../collection/policy.md#choose-yara-forge-bundles).

```powershell
.\kumade.exe collect-test --volume C: --scan-files --yara-rules E:\Rules -o E:\Plans\HOST01
.\kumade.exe collect -w --volume C: --scan-files --yara-rules E:\Rules -o E:\Evidence
.\kumade.exe collect -w -p --scan-files --yara-ruleset extended --yara-max-file-mib 512 --yara-file-timeout 120 --yara-exclude "Windows/Temp/**" -o E:\Evidence
```

The file hunt is off by default. It searches the selected volumes or directories independently of the catalog filters. A narrow `--artifact` selection does not limit this scan. `--image` is unsupported. Mount the image read-only and use a directory input. A preview performs the scan without copying files.

## Check the setup before collecting

Both `collect` and `collect-test` check `--yara-rules`, `--yara-release` and `--yara-exclude` before discovery. An inaccessible local input, a directory without `.yar` or `.yara` files, an invalid release date or a malformed glob stops the command with exit code `2` before it creates output. Use `latest` or a calendar date such as `20261122`. The standalone commands call this option `--rules-release`.

Kumade checks release availability and compiles rules at scan time. A network failure, missing release or compilation error at that stage leaves earlier evidence sealed in a partial collection (exit code `3`). Check `YaraFileSummary.json` for the file scan error. A local rule pack or a matching bundled pack allows offline use.

## Avoid scanning earlier collections

Save evidence on a separate drive. If you allow output on a scanned volume, both preview and collection keep existing files under `-o` in scope. For example, using the Desktop as the output parent leaves the rest of the Desktop visible. Kumade skips the current run and warns if it finds earlier collection metadata in a sibling directory. A folder with those filenames could also contain unrelated evidence.

After confirming which run to skip, add a source-relative exclusion such as `--yara-exclude "Users/Analyst/Desktop/HOST01_2026-12-10_09-30-00/**"`. Repeat the option for each earlier run. The exclusion applies to the YARA file scan only. Catalog collection is independent.

## Verify the collection

In a collection, hot evidence and ordinary catalog files come first. File and process scans can each use a different YARA Forge bundle. When they share a rule source, Kumade can reuse the compiled rules with separate evaluation settings. Kumade scans available preserved copies and reads other files from the selected source. Each new matching path enters the normal copy, hashing and delivery workflow once, regardless of the number of hits.

Review `YaraFileSummary.json` and `YaraFileDetections.csv` in the collection's `ScanResults` folder. Use `ObservationId` to join the detections to the manifest. Compare `SHA256` with `AcquiredSHA256`. A false `HashMatchesAnalysis` means the bytes differ, for example because the source changed after upload. The collection is partial. A blank comparison means no captured hash was available. Check `DiscoveryIssues.csv` for failures and oversized files. Protect the output and avoid executing recovered files.

## Full command help

Snapshot from `kumade 1.3.0`. Check your binary's `--help` when using a different source/release revision.

??? info "Show Windows help"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.3.0

    Scan live Windows volumes, a directory or a file with YARA

    Usage: kumade.exe scan-files [OPTIONS] --output <DIR>

    Options:
      -b, --background  Run without stdout and wait for completion
      -q, --quiet       Suppress progress and routine messages
      -h, --help        Print help

    Input:
      -d, --directory <DIR>              Scan a directory recursively
      -f, --file <FILE>                  Scan one regular file
      -D, --volume <VOLUME>              Select a live Windows volume such as C: (repeatable, default: local fixed volumes)
          --include-recovery-partitions  Include Windows recovery partitions in live discovery
      -c, --computer <COMPUTER>          Identify the computer for an explicit file or directory

    Output:
      -X, --allow-same-volume-output  Permit writing reports on a live volume being scanned
      -o, --output <DIR>              New result directory outside the input
      -t, --format <FORMAT>           Result table format [default: csv] [possible values: csv, jsonl]

    YARA Rules:
      -r, --rules <PATH>                   Use a local Forge ZIP, YARA file or directory of .yar/.yara files offline
      -R, --ruleset <RULESET>              YARA Forge package (bundled selection by default, otherwise core) [default: core] [possible values: core, extended, full]
          --rules-release <RULES_RELEASE>  Forge release tag YYYYMMDD, or latest [default: latest]

    Scan Limits:
      -T, --threads <THREADS>            Parallel file scans [default: 2]
          --timeout <TIMEOUT>            YARA evaluation deadline per file in seconds [default: 60]
          --max-file-mib <MAX_FILE_MIB>  Skip and report larger files instead of scanning a prefix [default: 256]
          --exclude <GLOB>               Skip a source-relative path glob (repeatable, case-insensitive)
    ```

[Windows help](help/scan-files.txt) · [Linux offline help](help/scan-files-linux.txt).
