<p align="center">
  <img src="art/Kumade-Logo.png" alt="Kumade — Windows live response triage and evidence collection tool" width="480">
</p>

# Kumade（熊手）

<p align="center"><b>English</b> | <a href="README-Japanese.md" lang="ja">日本語</a></p>

**Windows live response triage and evidence collection tool by Yamato Security.**

If you suspect a Windows machine may be compromised, use Kumade to [review running processes and network connections](docs/commands/live-info.md), then scan [process memory](docs/commands/scan-processes.md) and [files on disk](docs/commands/scan-files.md) with YARA. You can run these checks independently before deciding what evidence to collect.

For a deeper investigation, [collect forensic artifacts](docs/commands/collect.md) and analyze them with [Juntei](https://yamato-security.github.io/juntei/) and [Hayabusa](https://yamato-security.github.io/hayabusa/).

Kumade is free and open source. Its name (pronounced **Koo**-mah-day) means “rake” in Japanese. The characters 熊手 literally mean “bear’s paw.” Just as [kumade sold at Shinto shrines](https://www.kanpai-japan.com/japan-lifestyle/kumade) are said to rake in good fortune, Kumade gathers evidence for your investigation.

**[Read the detailed Kumade documentation here!](https://yamato-security.github.io/kumade/)** —
installation, command reference, collection guides, output formats and benchmarks.

## Collector comparison

Compare Windows DFIR triage collectors by the evidence they select and the workflows they support.

**◎ Excellent · ○ Good · △ Partial or indirect · × Unavailable**

| Capability | Kumade | Tool A | Tool B | Tool C | Tool D |
|---|:---:|:---:|:---:|:---:|:---:|
| Default collected artifacts | ≈54 | ≈20 | ≈37† | ≈13 | ≈23 |
| Automatic collection in order of volatility across RAM, live system state, and disk artifacts | ◎ | △ | △ | △ | × |
| Single-file Windows collector | ○ | ○ | △ | × | △ |
| Native Linux binary for collecting evidence to a Linux machine | ◎ | × | × | × | ○ |
| Customize collection without rebuilding | ○ | ○ | ◎ | △ | ○ |
| Locked-file collection / raw NTFS reads | ○ | ○ | ○ | ○ | ○ |
| VSS-backed artifact collection | ◎ | ○ | ○ | × | × |
| RAM capture integration | ○ | ○ | ○ | ○ | × |
| Paired RAM + pagefile workflow | ◎ | △ | △ | × | × |
| `hiberfil.sys` acquisition | ○ | ○ | ○ | × | △ |
| Structured live-system inventory | ◎ | × | △ | × | × |
| YARA process memory scans | ◎ | × | △ | × | × |
| YARA file scans | ◎ | ○ | △ | × | × |
| Automatic YARA Forge Core / Extended / Full rules | ○ | × | × | × | × |
| Persistence hunting | △‡ | ○ | △ | × | × |
| High-entropy PE discovery and collection | ○ | × | × | × | × |
| Remote evidence delivery over SFTP | ◎ | × | ○ | × | ○ |
| Stream SFTP payloads without a local collection archive | ○ | × | × | × | × |
| Built-in SFTP receiver | ◎ | × | ◎ | × | × |
| NTFS VHDX output container | ○ | × | ○ | × | × |
| Compressed E01 output container | ○ | × | × | × | × |
| Free for commercial engagements | ○ | ○ | × | ○ | ○ |
| Open-source collector | ○ | ○ | × | ○ | ○ |
| Recent public development of the collector | ○ | △ | × | × | × |
| Documentation | ◎ | ○ | ○ | △ | △ |

† Tool B requires a target. Its estimate uses the compound triage profile (v4.2). All five counts use the same 64 on-disk artifact families. Each family counts once, regardless of the number of files or products covered. [Download the artifact checklist (CSV)](docs/collector-artifact-coverage.csv)

‡ Kumade currently lists startup entries, services, scheduled tasks and WMI subscriptions for manual review. The dedicated hunter in development aims to flag suspicious entries automatically (target rating ◎).

See the **[comparison guide](https://yamato-security.github.io/kumade/tool-comparison/)**
for what each rating covers and how it was reviewed, and the **[collection benchmarks](https://yamato-security.github.io/kumade/benchmarks/)**
for Kumade's measurements.

## Features

1. **[Volatility-aware acquisition](docs/acquisition-order.md)**: preserve fast live state and hot disk artifacts before bulk data, entropy analysis and compression in order to minimize the risk of overwriting evidence.

2. **Interactive [collection wizard](docs/collection-wizard.md)** with estimated logical transfer sizes, artifact selection and conservative defaults. Use `-w` (`--no-wizard`) to collect with the defaults and your explicit options, or `-b` (`--background`) to run from a script without prompts or standard output. Preview the files in a spreadsheet with `kumade collect-test --plan-format csv -o E:\Plans`.

3. **[Hibernation-file acquisition](docs/hibernation-acquisition.md)** includes `hiberfil.sys` by default. Use `--no-hibernation` to skip it or `--hibernation` to add it to a restricted selection. The wizard shows its estimated size.

4. **[High-entropy binary collection](docs/high-entropy.md)**: `--high-entropy` scans selected source drives for PE executable-section packing candidates, copies them through normal acquisition, and records sealed CSV/JSONL analysis with source hashes.

5. **[VSS acquisition](docs/vss.md) with `--create-vss-snapshot`**: creates a temporary, crash-consistent snapshot for locked-file collection or partition imaging. Kumade records the snapshot ID and removes the snapshot after acquisition. `--volume C:` selects live collection volumes.

6. **[Historical VSS collection](docs/vss-existing.md)**: `--vss-snapshots` adds existing snapshots; choose all, newest, newest N per volume or a snapshot GUID. `list-vss` lists volumes, IDs and UTC creation times with CSV/JSON/JSONL export. Historical versions retain separate paths and provenance, including identical copies

7. **[Raw partition imaging](docs/forensic-copy.md)**: `forensic-copy` reads a Windows logical volume or an unmounted partition from a Linux live boot into a `.dd` file on a different external disk, with physical-disk separation checks and a JSON receipt. Add `--verify-sha256` for local readback, or use `--sftp` to stream directly to a receiver that verifies the image SHA-256.

8. **[Live-response inventory](docs/live-info.md)**: 59 structured Windows data sets in CSV, JSON or JSONL, with UTC observation times, PascalCase fields and sealed provenance. Included automatically in live collections; inventory-only `live-info` is also available.

9. **Embedded acquisition catalog** with 50 artifact families, including event logs,
  registry, Prefetch, Jump Lists, SRUM recovery families, browsers, Outlook,
  local GPO/SYSVOL, Defender, standard paging-file locations, etc...

10.  **Offline collection** of a read-only mounted Windows volume on a live Linux bootup or remote collection to a Linux machine.

11.  **Read-only raw NTFS fallback** for discovered locked files and hidden metadata,
  including resident/nonresident data, named streams and sparse logical content.

12.  **Parallel acquisition**, bounded copy/hash buffers, sparse output where supported,
  SHA-256 verification, original access/modified times and separate provenance.

13.  **JSONL/CSV manifests**, family coverage, explicit failures, metadata seals and a
  verifier that rejects modified payloads and unsafe manifest paths.

14.  **[NTFS VHDX output](docs/vhdx-output.md)** with direct acquisition into
  a dynamic image, native alternate streams and explicit NTFS metadata preservation.

15.  **[Compressed E01 output](docs/e01-output.md)**, with the same NTFS
  preservation, split EWF1 segments, automatic hash verification and a receipt.

16.  **[S3](docs/S3.md) and [SFTP](docs/SFTP.md) delivery** with a temporary upload-only account and receiver verification.

17.  **[ZIP output](docs/output/zip.md)** with Deflate compression, ZIP64 support and SHA-256 readback before publication.

18.  **[Sigma scanning of IIS logs](docs/commands/sigma-scan.md)**: `sigma-scan` checks IIS web logs on a live server, a mounted volume, a disk image or a log folder against built-in NemesIIS, IIS2Bleed and SigmaHQ webserver rules, including correlation rules, without copying the logs first.

19.  **[YARA file scanning](docs/commands/scan-files.md)**. Use `scan-files` for a report on live volumes, a directory or a file. Add `--scan-files` to `collect` to preserve matching files and compare their SHA-256 hashes with the scanned bytes.

20.  **[Persistence hunting](docs/commands/hunt-persistence.md)**: `hunt-persistence` checks 131 persistence locations, including Run keys, services, scheduled tasks, startup folders and WMI event subscriptions in every namespace, and rates each entry as an alert or an allow-listed default in a CSV file. By default, `collect` runs the same hunt and collects the programs and scripts that the entries start. The checks are Juntei's `persistence-hunter`, adapted from Hexastrike's PyrsistenceSniper.

## Acknowledgements

This tool was inspired from [Washizukami-Collector](https://github.com/tadmaddad/Washizukami-Collector) by [@tadmaddad](https://x.com/tadmaddad)

# Detailed Documentation

**[Read the detailed Kumade documentation here!](https://yamato-security.github.io/kumade/)**
