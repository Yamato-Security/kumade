# Manifests and verification

## Which report answers which question?

Kumade saves these records in the collection's `Kumade` folder. Only `client_info.json` stays at the top level, beside the drive folders. Collections from Kumade 1.1 and earlier keep all of them at the top level.

| File | What to use it for |
|---|---|
| `Plan.json` | Planned sources, selected files/streams, profile roots, issues and estimates |
| `Run.json` | Run context and acquisition settings |
| `Manifest.csv` / `Manifest.jsonl` | Per-observation source path, method, bytes, hashes and outcome |
| `Coverage.csv` | Family-level planned/acquired/partial/failed/absent accounting |
| `DiscoveryIssues.csv` | Inaccessible, excluded or unsupported sources/paths |
| `Errors.csv` | Partial and failed acquisition records |
| `Summary.json` | Overall counters, completeness, source read retries, grouped file errors and optional-provider results |
| `Seal.json` | Recorded hashes binding metadata and manifest state |
| `client_info.json` | Host grouping marker for downstream tools |

The persistence hunt and the optional scans save their reports in the `ScanResults` folder. These and other feature or container reports are described in their respective guides.

## Case records { #case-records }

When you [enter case information](../collection-wizard.md#case-information), `Run.json` and `Summary.json` contain the same optional fields. `CaseId` identifies the case, `Examiner` records the name supplied by the operator and `Notes` lists notes in entry order. Unused fields are omitted. Collections without these fields still verify.

Kumade includes both files in `Seal.json`. After successful verification, `verify` displays the recorded details. A difference between the two records fails verification. Keep the original seal separately so you can detect changes to the seal itself. The entered name does not prove the examiner's identity.

The standalone HTML summary and the separate E01 report omit these fields. A live process inventory may still include the command line used to run Kumade.

## Important manifest fields

| Field | Meaning |
|---|---|
| `Computer`, `SourceId`, `SourcePath`, `StreamName` | Observed host, source namespace, path and named stream |
| `RelativeOutputPath` | Where the retained bytes are mapped in this collection |
| `Method` | The acquisition path actually used, for example `NativeRead`, `RawNTFS` or `RawFAT32` |
| `Status`, `Reason` | Outcome and its explanation; read both |
| `BytesRead`, `LogicalSize` | Captured byte count and observed source length |
| `SHA-256`, `Verified` | Recorded content hash and stored-byte check state |
| `SourceReadRetries` | Number of extra source read attempts for this file (0–2). A successful retry still counts as one collected file. |
| `ChangedDuringRead` | A difference observed between planning, opening, or finishing a source read. Size and timestamp changes alone are informational on live volumes. |
| `StartedUtc`, `FinishedUtc` | Observation interval, not the time of an attacker action |
| `CreatedUtc`, `ModifiedUtc`, `AccessedUtc`, `SourceFileId` | Source metadata/identity where available |

On a live volume, a successful read counts as `Acquired` (or `Transferred` for remote delivery) even if the file grew, shrank, or its timestamps changed. Use `ChangedDuringRead`, `LogicalSize` (at open), and `BytesRead` to identify and review these files. Kumade bounds the read at the opening size so continuously appended logs can finish. For a native read that reaches EOF earlier, the final size must confirm the truncation.

An inaccessible file, read error, confirmed file replacement, or failed verification still affects completeness. Offline inputs and VSS snapshots retain the stricter source-change checks. Collections made by older versions retain their recorded status.

## Source read retries and file errors

Kumade automatically retries a transient source read twice per file at most, waiting 100 ms before the first retry and 300 ms before the second. Eligible errors include unexpected end of input, timeouts, and Windows sharing or byte-range locks. A retry continues from the first byte that has not reached the destination. A raw NTFS retry clears the cached device block and rebuilds the stream cursor. On Windows, a raw read that spans the last readable NTFS cluster keeps the bytes Windows returned. Requesting a byte beyond that readable boundary still raises an error. On Windows, if the first read stays locked, Kumade can restart through raw NTFS on the same volume or VSS snapshot. It checks the volume serial, MFT record number and sequence against the open handle before copying. If a lock starts after some bytes have already been saved, Kumade retains the incomplete observation. Permanent permission errors, unsupported reparse points, and destination write failures bypass source retries.

Kumade also retries an open when a file seen during live discovery briefly disappears. If it stays missing, the manifest records a failure. The next numbered log cannot replace the original. For Windows Search gather logs and small content delivery cache files, a changed file ID means the name was reused. Kumade retains the new bytes and marks the row `Partial` when it can confirm the change. [Locked FAT32 boot stores](../collection/locked-files.md#locked-boot-files-on-fat32) have a separate read-only fallback.

The Results Summary shows how many files needed a retry and how many of them were collected. For remaining failed or partial files it shows the most frequent reasons, with a count and one example path or named stream per reason. `Summary.json` contains the complete `FileErrorGroups` list, `RetriedFiles`, and `CollectedAfterRetry`. Open `Errors.csv` for the exact error and retained output path for each file.

## Local verification

```powershell
.\kumade.exe verify E:\Evidence\HOST01_2026-11-25_09-00-00
```

The verifier checks metadata seals, accounting, safe paths and referenced
payload hashes. Keep the whole collection together. Do not modify manifests
or remove a failed/partial record merely to make the summary appear complete.

For a standalone `live-info` export, point `verify` at the folder containing
only `LiveInfo/`. If the folder also contains other files or directories, Kumade
requires the collection seal. The seal in `LiveInfo/` covers only the live data.

Save `collect-test` plans outside the collection. Kumade refuses to write a
plan anywhere inside an existing collection, including `ScanResults/`.

A hash seal is not currently an authenticated signing identity. Hash agreement
is not structural validation of a hive, database, EVTX or memory image. An
attacker or administrator controlling both payload and seal is outside that
stored-byte verification claim. For per-file parser results and their manifest observation IDs, see [structural validation](analysis.md#per-file-structural-validation).

## Remote verification

An SFTP record can be `Transferred` with `Verified=false` while waiting for the
receiver. Compare the collector's Delivery SHA256 over a trusted channel, revoke
the upload credential and obtain a successful trusted readback receipt. The
[built-in receiver](../SFTP-Receiver.md) performs this automatically at final delivery.
`verify-delivery` supports independent verification and optional restoration.

For S3, record the URI and SHA-256 printed by the collector. An analyst with
separate read credentials runs `verify-s3` against those values. Hybrid and
fully staged runs support verification of individual published phases before
the whole case arrives. Direct mode uses the final delivery record. Preserve
the verification receipt with the case. See [S3 verification and restore](../S3.md).

A valid receipt does not repair partial source coverage, prove source authenticity
or turn live acquisition into an atomic snapshot. Ordinary `verify` deliberately
refuses an unverified remote metadata directory.

## Exit codes

Collection/verification generally use `0` for completed work, `3` for a partial
result and `2` for a fatal/setup error. Interpret the selected command's reports
as well. In process scanning, rule matches alone do not set a failure code;
incomplete process coverage is a separate state.
