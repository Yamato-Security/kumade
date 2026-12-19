# Analyze and validate a Kumade collection

Kumade verifies that the retained bytes match its receipt. Juntei and Hayabusa answer a different question: can an analyst read records from those bytes? For example, Kumade can faithfully copy and verify a truncated event log. Preserve the original evidence and write all analysis results to a separate case directory.

## Start with a directory collection

These PowerShell examples assume `kumade`, `juntei` and `hayabusa` are on your PATH. If you use the versioned release executables, substitute their full paths. Extract the whole Hayabusa package so its `rules` and `config` directories stay beside the executable. The validator is tested against [Juntei v1.2.0](https://github.com/Yamato-Security/juntei/releases/tag/v1.2.0) and the latest published Hayabusa. The Windows compatibility job prints the Juntei commit and Hayabusa version for each run.

On the source Windows system, an elevated collection to an external drive might look like this:

```powershell
kumade collect -w -o E:\Evidence
```

On the analysis machine, set the paths to the actual run and a fresh analysis directory:

```powershell
$collection = 'E:\Evidence\HOST01_2026-12-06_09-00-00'
$analysis = 'D:\Cases\HOST01-analysis'
New-Item -ItemType Directory -Path $analysis -ErrorAction Stop | Out-Null
kumade verify $collection
```

The run root contains one folder per collected drive, `client_info.json`, the `Kumade` folder with `Manifest.jsonl`, `Coverage.csv` and `Seal.json`, and the `ScanResults` folder when the persistence hunt or a scan ran. Typical paths include `C/Windows/System32/config/SYSTEM`, `C/Windows/System32/winevt/Logs/System.evtx` and `C/$MFT`. Consult `RelativeOutputPath` in the manifest for the actual stored name. Keep registry transaction logs, ESE recovery files and SQLite WAL files beside their primary files. Check the acquisition exit code and `Kumade/Coverage.csv` for missing or partial evidence.

```powershell
juntei auto-parse -d $collection -o "$analysis\Juntei" -t csv
hayabusa dfir-timeline -d $collection -w -U -p verbose -t jsonl -o "$analysis\Hayabusa.jsonl"
```

Juntei uses the host marker to group output by computer. Check `Juntei/manifest.csv` for each parser task's status, output path and diagnostic log. Hayabusa scans EVTX files recursively. Its UTC JSONL timeline contains rule matches. A readable event log can produce zero detections. [Takajo](https://github.com/Yamato-Security/takajo) can post-process that JSONL to investigate logons, process relationships and script blocks.

## Start with a Kumade VHDX

Set `$analysis` as above and point both parsers at the image:

```powershell
$image = 'E:\Evidence\HOST01_2026-12-06_09-00-00.vhdx'
juntei auto-parse --vhdx -d $image -o "$analysis\Juntei" -t csv
hayabusa dfir-timeline --vhdx -f $image -w -U -p verbose -t jsonl -o "$analysis\Hayabusa.jsonl"
```

Both readers open the image read-only. Juntei stages selected files on the analysis machine and accepts `--temp-dir <DIR>` for that space. For seal verification or the per-file CSV below, mount the **evidence** VHDX read-only and point the directory commands at the enclosed run folder containing `Manifest.jsonl`. Do not use the container filesystem's own MFT as the acquired source MFT. [Kumade VHDX layout and verification](../vhdx-output.md)

## Start with an SFTP delivery

On the trusted receiver, revoke the upload credential and end active upload sessions. Use the collector's delivery name and independently recorded SHA-256. Set `$collection` to a **new** restore directory named for the original collection, then run:

```powershell
$collection = 'E:\Restored\HOST01_2026-12-06_09-00-00'
$incoming = 'E:\Receiver\incoming'
$delivery = Read-Host 'Delivery object name (UUID-delivery.json)'
$sha = Read-Host 'Delivery SHA-256 from the collector'
kumade verify-delivery --incoming $incoming --delivery $delivery --delivery-sha256 $sha --uploader-revoked --receipt "$analysis\DeliveryReceipt.json" --restore $collection
```

Create the restore parent beforehand. The restore reconstructs the drive folders and manifests directly under `$collection`. After successful readback, run the two **directory** parser commands there. Preserve the delivery receipt: the remote manifest can still say `Transferred`. Use `verify-delivery` for this input. The restore does not reproduce source timestamps and ACLs on ordinary files. For S3, use the separate [S3 verification and restore guide](../S3.md).

## Per-file structural validation

From a Kumade source checkout, run the optional Python 3.10+ script on the verified directory. It invokes the parser binaries you specify. To reproduce a compatibility run, use the Juntei v1.2.0 release executable and the Hayabusa version printed by the Windows job. It never executes collected files. Give it a new, private output directory on the analysis disk, with room for the largest single-file parser CSV.

```powershell
python scripts/validate_collection.py $collection --output "$analysis\Validation" --juntei juntei --hayabusa hayabusa
```

`Validation/Validation.csv` has one row per `Manifest.jsonl` observation. Join on `ObservationId`. It also includes the acquisition status, source and stored paths, parser name, record count and the first reported problem. The script processes one file at a time and removes its scratch parser output. For EVTX and registry hives it also checks whether the stored file is shorter than the chunks or hive bins declared in its header. For the MFT it reads the record size from the first FILE header and checks that the last record fits. A readable prefix can still yield records from a truncated file.

| Family | Parser command | Meaning of the count |
|---|---|---|
| Registry | Juntei `parse-registry read` | Key/value output rows from common system and user hives, including the Amcache hive. Available transaction logs are companions. |
| MFT | Juntei `parse-ntfs mft` | CSV rows for file names and streams. One MFT entry can yield several rows. |
| LNK | Juntei `parse-file lnk` | Parsed standalone shortcut records. |
| Prefetch | Juntei `parse-file prefetch` | Parsed Prefetch files, independent of the execution count stored inside. |
| EVTX | Hayabusa `eid-metrics` | Events summed across the per-channel, per-event-ID totals. No rule match is required. |

| Result | Interpretation |
|---|---|
| `Parsed` | The parser emitted records and the validator found no structural problem or recognized diagnostic. This counts toward `--require`. |
| `Review` | Inspect the detail and any recovered rows. Examples include a dirty hive whose transaction logs could not be applied, an incomplete final MFT record and a partial acquisition. |
| `Failed` | A primary file is zero bytes, the parser failed, or the output is unusable. A zero-byte primary `config/SYSTEM` or `Security.evtx` belongs here. |
| `Empty` | A standard zero-byte system hive backup under `Windows/System32/config/RegBack`, or a recognized EVTX channel whose intact file and chunk headers indicate no active records and for which Hayabusa reported zero events. Neither counts toward `--require`. EVTX slack can still contain historical data. |
| `NoRecords` | The parser returned no rows and the validator could not confirm an expected empty file. Inspect the evidence. |
| `NotAcquired` / `NotChecked` | The payload was unavailable or its artifact family falls outside this validation profile. |

The script exits nonzero if a supported file failed, needs review or has an unexplained zero-record result. It also exits nonzero if there are no positively parsed files, or an explicitly required family has none. For example, `--require EVTX` requires at least one EVTX with parsed events. A healthy empty channel alongside a readable populated log passes. Check `Coverage.csv` for acquisition gaps that produced no manifest row. Parser success alone cannot establish that the source was complete.

The [Windows compatibility workflow](https://github.com/Yamato-Security/kumade/actions/workflows/analysis-pipeline.yml) builds Juntei from the pinned v1.2.0 release commit with its lockfile and verifies the Hayabusa release package digest. It collects the runner’s SYSTEM hive, MFT and System event log, then checks all five families using a generated shortcut and a known Prefetch fixture. Separate tests use dirty, truncated, corrupt and expected-empty inputs to verify the per-file results and exit status.
