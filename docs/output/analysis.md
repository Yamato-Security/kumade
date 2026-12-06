# Analyze and validate a Kumade collection

Kumade verifies that the retained bytes match its receipt. Juntei and Hayabusa answer a different question: can an analyst read records from those bytes? For example, Kumade can faithfully copy and verify a truncated event log. Preserve the original evidence and write all analysis results to a separate case directory.

## Start with a directory collection

These PowerShell examples assume `kumade`, `juntei` and `hayabusa` are on your PATH. If you use the versioned release executables, substitute their full paths. Extract the whole Hayabusa package so its `rules` and `config` directories stay beside the executable. The commands below were checked with Juntei 1.1.0 and Hayabusa 4.5.1.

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

The run root contains `Manifest.jsonl`, `Coverage.csv`, `Seal.json`, `client_info.json` and one folder per collected drive. Typical paths include `C/Windows/System32/config/SYSTEM`, `C/Windows/System32/winevt/Logs/System.evtx` and `C/$MFT`. Consult `RelativeOutputPath` in the manifest for the actual stored name. Keep registry transaction logs, ESE recovery files and SQLite WAL files beside their primary files. Check the acquisition exit code and `Coverage.csv` for missing or partial evidence.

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
kumade verify-delivery --incoming $incoming --delivery $delivery --sha256 $sha --uploader-revoked --receipt "$analysis\DeliveryReceipt.json" --restore $collection
```

Create the restore parent beforehand. The restore reconstructs the drive folders and manifests directly under `$collection`. After successful readback, run the two **directory** parser commands there. Preserve the delivery receipt: the remote manifest can still say `Transferred`. Use `verify-delivery` for this input. The restore does not reproduce source timestamps and ACLs on ordinary files. For S3, use the separate [S3 verification and restore guide](../S3.md).

## Per-file structural validation

From a Kumade source checkout, run the optional Python 3.10+ script on the verified directory. It invokes the installed release parsers. It never executes collected files. Give it a new, private output directory on the analysis disk, with room for the largest single-file parser CSV.

```powershell
python scripts/validate_collection.py $collection --output "$analysis\Validation" --juntei juntei --hayabusa hayabusa
```

`Validation/Validation.csv` has one row per `Manifest.jsonl` observation. Join on `ObservationId`. It also includes the acquisition status, source and stored paths, parser name, record count and the first reported problem. The script processes one file at a time and removes its scratch parser output. For EVTX and registry hives it also checks whether the stored file is shorter than the chunks or hive bins declared in its header. A readable prefix can still yield records from a truncated file.

| Family | Parser command | Meaning of the count |
|---|---|---|
| Registry | Juntei `parse-registry read` | Key/value output rows from common system and user hives, including the Amcache hive. Available transaction logs are companions. |
| MFT | Juntei `parse-ntfs mft` | CSV rows for file names and streams. One MFT entry can yield several rows. |
| LNK | Juntei `parse-file lnk` | Parsed standalone shortcut records. |
| Prefetch | Juntei `parse-file prefetch` | Parsed Prefetch files, independent of the execution count stored inside. |
| EVTX | Hayabusa `eid-metrics` | Events summed across the per-channel, per-event-ID totals. No rule match is required. |

`Parsed` means the parser emitted records with no recognized error or damage diagnostic. `Review` means there are records alongside a partial acquisition or reported problem. `Failed` covers unreadable input, parser errors and unusable output. `NoRecords` can mean a valid empty log and needs examiner review. `Empty` means the stored file has 0 bytes, so there is nothing to parse; Windows 10 1803 and later leave the hives in `Windows/System32/config/RegBack` this way. `Empty` rows are listed but are not counted as problems. `NotAcquired` and `NotChecked` distinguish an unavailable input from a family outside this profile. Parsing can succeed despite localized damage a parser does not report; it does not certify forensic completeness or source authenticity.

The script exits nonzero for a supported file that failed, needs review or produced zero records, or when no file parsed positively. Add `--require Registry MFT EVTX` (or any listed families) to also fail when an expected family has no positively parsed file. Leave it off for families you did not collect. Check `Coverage.csv` for acquisition gaps that produced no manifest row.

The Windows compatibility workflow verifies a live runner collection, parses its SYSTEM hive, RegBack copies, MFT and System event log using the latest published Juntei and Hayabusa, and checks positive counts. It also checks a generated shortcut and a known Prefetch fixture, since Server runners need not generate Prefetch. A second, deliberately unreadable EVTX must pass byte verification and fail structural validation. [Compatibility workflow](https://github.com/Yamato-Security/kumade/actions/workflows/analysis-pipeline.yml)
