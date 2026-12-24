<p align="center">
  <img src="art/Kumade-Logo.png" alt="Kumade — Windows live response triage and evidence collection tool" width="480">
</p>

# Kumade（熊手）

<p align="center"><b>English</b> | <a href="README-Japanese.md" lang="ja">日本語</a></p>

**Windows live response triage and evidence collection tool by Yamato Security.**

If you suspect a Windows machine may be compromised, use Kumade to [review running processes and network connections](docs/commands/live-info.md), then scan [process memory](docs/commands/scan-processes.md) and [files on disk](docs/commands/scan-files.md) with YARA. You can run these checks independently before deciding what evidence to collect.

For a deeper investigation, [collect forensic artifacts](docs/commands/collect.md) and analyze them with [Juntei](https://yamato-security.github.io/juntei/) and [Hayabusa](https://yamato-security.github.io/hayabusa/).

Use `collect --html-summary report.html` with your output options to explore the [standalone HTML summary](docs/output/html-summary.md), including file sizes, paths, processes and connections. Keep this unencrypted report with your protected evidence.

**Upgrading from v1.2.0?** In that release, `-H` selected historical VSS snapshots. In this build, `-H` writes the HTML report and `-s` selects snapshots. Use `--vss-snapshots` in existing scripts. Check `kumade collect --help` for `--html-summary` before using it.

Kumade is free and open source. Its name (pronounced **Koo**-mah-day) means “rake” in Japanese. The characters 熊手 literally mean “bear’s paw.” Just as [kumade sold at Shinto shrines](https://www.kanpai-japan.com/japan-lifestyle/kumade) are said to rake in good fortune, Kumade gathers evidence for your investigation.

**[Read the detailed Kumade documentation here!](https://yamato-security.github.io/kumade/)** —
installation, command reference, collection guides, output formats and benchmarks.

## Collector comparison

Kumade’s [catalog](https://yamato-security.github.io/kumade/collection/catalogue/) contains **816 collection definitions** across 22 topics. Kumade enables **59 by default** and offers **757 opt-in definitions**. Use the first row to compare the tools on the same [64-item checklist](docs/collector-artifact-coverage.csv). Each tool counts its own definitions differently.

**◎ Excellent · ○ Good · △ Partial or indirect · × Unavailable · — Unverified**

| Capability | Kumade | Tool A | Tool B | Tool C | Tool D | MS Defender for Endpoint |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| Default disk artifact types (out of 64) | 62 | 20 | 37 | 13 | 23 | 4 |
| Catalog size (units vary) | 816 definitions | 40 core + 15 examples | 432 targets | 9 groups | 42 paths + USN | Fixed package |
| Automatic collection in order of volatility across RAM, live system state, and disk artifacts | ◎ | △ | △ | △ | × | △ |
| Single-file Windows collector | ○ | ○ | △ | × | △ | × |
| Native Linux binary for collecting evidence to a Linux machine | ◎ | × | × | × | ○ | × |
| Windows 7 SP1 (legacy builds) | ○ | × | △ | ○ | ○ | × |
| Windows 8.1 and Server 2008 R2 / 2012 R2 | ○ | × | △ | ○ | ○ | △ |
| Customize collection without rebuilding | ○ | ○ | ◎ | △ | ○ | ○ |
| Filter sensitive data by tag (`Sensitive`) | ◎ | × | × | × | × | × |
| Filter potential threats by tag (`PotentiallyMalicious`) | ◎ | × | × | × | × | × |
| Filter bulky evidence by tag (`Large`) | ◎ | × | × | × | × | × |
| Create Windows shortcuts (`.lnk`) for custom collections | ◎ | × | △ | × | × | × |
| Locked-file collection / raw NTFS reads | ○ | ○ | ○ | ○ | ○ | △ |
| Native WOF decompression in DD and E01 images | ◎ | — | — | — | — | — |
| VSS-backed artifact collection | ◎ | ○ | ○ | × | × | × |
| RAM capture integration | ○ | ○ | ○ | ○ | × | △ |
| Paired RAM + pagefile workflow | ◎ | △ | △ | × | × | × |
| `hiberfil.sys` acquisition | ○ | ○ | ○ | × | △ | × |
| Structured live-system inventory | ◎ | × | △ | × | × | ○ |
| YARA process memory scans | ◎ | × | △ | × | × | × |
| YARA file scans | ◎ | ○ | △ | × | × | × |
| Automatic YARA Forge Core / Extended / Full rules | ○ | × | × | × | × | × |
| Persistence hunting | ◎ | ○ | △ | × | × | ○ |
| IIS log evidence collection | ◎ | △ | ○ | × | △ | △ |
| Built-in IIS attack detection from W3C logs | ◎ | × | × | × | × | × |
| High-entropy PE discovery and collection | ○ | × | × | × | × | × |
| Remote evidence delivery over SFTP | ◎ | × | ○ | × | ○ | × |
| Stream SFTP payloads without a local collection archive | ○ | × | × | × | × | × |
| Built-in SFTP receiver | ◎ | × | ◎ | × | × | × |
| NTFS VHDX output container | ○ | × | ○ | × | × | × |
| Compressed E01 output container | ○ | × | × | × | × | × |
| Encrypt the output archive with a key or password | ◎ | × | ○ | × | ○ | × |
| Standalone interactive HTML collection report | ◎ | × | × | × | × | × |
| Free for commercial engagements | ○ | ○ | × | ○ | ○ | × |
| Open-source collector | ○ | ○ | × | ○ | ○ | × |
| Recent public development of the collector | ○ | △ | × | × | × | ○ |
| Documentation | ◎ | ○ | ○ | △ | △ | ○ |

**Select evidence.** Start with the defaults or use `-A` for every compatible catalog definition. Use [`--include-sensitivity` and `--exclude-sensitivity`](https://yamato-security.github.io/kumade/collection/policy/) to adjust the selection. `Large` applies to whole groups. Use `--max-size` to limit bytes. YARA scans require separate options.

**Protect the results.** [`-Z`](docs/output/zip.md#post-quantum-encryption) encrypts a ZIP, including a ZIP containing VHDX or E01 evidence, with the analyst’s public key. The [`-H` HTML report](docs/output/html-summary.md) stays separate and unencrypted. Keep it on protected storage.

**Windows 7.** Use `win-x64-legacy` on 64-bit systems. Read the [live test results and limits](docs/testing.md#windows-7-live-validation) before collecting. The supported baseline is SP1.

Kumade’s [`custom-collector`](docs/commands/custom-collector.md) saves your settings in a reusable Windows shortcut. Tool B (△) lets you save collection commands in a file for batch processing.

See the **[comparison guide](https://yamato-security.github.io/kumade/tool-comparison/)**
for what each rating covers and how it was reviewed, and the **[collection benchmarks](https://yamato-security.github.io/kumade/benchmarks/)**
for Kumade's measurements.

## Features

1. **[Volatility-aware acquisition](docs/acquisition-order.md)**: preserve fast live state and hot disk artifacts before bulk data, entropy analysis and compression in order to minimize the risk of overwriting evidence.

2. **Interactive [collection wizard](docs/collection-wizard.md)** with estimated logical transfer sizes, artifact selection and conservative defaults. Use `-w` (`--no-wizard`) to collect with the defaults and your explicit options, or `-b` (`--background`) to run from a script without prompts or standard output. Preview the files in a spreadsheet with `kumade collect-test --plan-format csv -o E:\Plans`. Enter `?` at a question for an explanation. [`custom-collector`](docs/commands/custom-collector.md) saves the answers in a Windows shortcut that runs the collection without questions.

3. **[Hibernation-file acquisition](docs/hibernation-acquisition.md)** includes `hiberfil.sys` by default. Use `--no-hibernation` to skip it or `--hibernation` to add it to a restricted selection. The wizard shows its estimated size.

4. **[High-entropy binary collection](docs/high-entropy.md)**: `--high-entropy` scans selected source drives for PE executable-section packing candidates, copies them through normal acquisition, and records sealed CSV/JSONL analysis with source hashes.

5. **[VSS acquisition](docs/vss.md) with `--create-vss-snapshot`**: creates a temporary, crash-consistent snapshot for locked-file collection or partition imaging. Kumade records the snapshot ID and removes the snapshot after acquisition. `--volume C:` selects live collection volumes.

6. **[Historical VSS collection](docs/vss-existing.md)**: `--vss-snapshots` adds existing snapshots; choose all, newest, newest N per volume or a snapshot GUID. `list-vss` lists volumes, IDs and UTC creation times with CSV/JSON/JSONL export. Historical versions retain separate paths and provenance, including identical copies

7. **[Raw partition imaging](docs/forensic-copy.md)**: `forensic-copy` reads a Windows logical volume or an unmounted partition from a Linux live boot into a `.dd` file on a different external disk, with physical-disk separation checks and a JSON receipt. Add `--verify-sha256` for local readback, or use `--sftp` to stream directly to a receiver that verifies the image SHA-256.

8. **[Live-response inventory](docs/live-info.md)**: 59 structured Windows data sets in CSV, JSON or JSONL, with UTC observation times, PascalCase fields and sealed provenance. Included automatically in live collections; inventory-only `live-info` is also available.

9. **Built-in collection catalog** for event logs, registry hives, Prefetch, Jump Lists, SRUM, IIS logs and more. Run `kumade list-artifacts --builtin` to list the 816 definitions. Add `--ai` to include [AI assistant activity and Windows Recall](https://yamato-security.github.io/kumade/collection/ai-assistants/). For [Windows applications](https://yamato-security.github.io/kumade/collection/apps/), use `--apps` for activity and `--app-content` for selected files and caches. For [mail and chat](https://yamato-security.github.io/kumade/collection/comms/), use `--comms` for activity and `--comms-content` for mailboxes, attachments and media. Full Thunderbird profiles are off by default. [Browser history and download records](https://yamato-security.github.io/kumade/collection/browsers/) are on by default. Additional activity, caches and full profiles are separate opt-ins. For [Windows servers](https://yamato-security.github.io/kumade/collection/servers/), choose `--server-logs` for extra logs and `--server-content` for selected settings and data. For [Windows software](https://yamato-security.github.io/kumade/collection/software/), add `--software` for installation and update evidence, `--software-content` for caches and larger stores, or `--appx-packages` for recursive package trees. [Storage](https://yamato-security.github.io/kumade/collection/storage/) offers separate choices for metadata (`--storage`), catalogs and kernel live dumps (`--storage-content`), WSL (`--wsl`) and VSS backing files (`--vss-store-files`).

    [Windows security](https://yamato-security.github.io/kumade/collection/security/) has separate options for additional logs, scan records and application control policies (`--security-logs`) and for additional quarantine files, suspect files and settings (`--security-content`). Both are off by default. The standard Defender selection already includes its quarantine.

    [Windows network](https://yamato-security.github.io/kumade/collection/network/) offers four independent opt-ins for network and VPN logs (`--network-logs`), settings (`--network-profiles`), pending print jobs (`--print-jobs`) and Apple device backups (`--mobile-backups`).

    [Windows remote access](https://yamato-security.github.io/kumade/collection/remote/) has separate options for connection logs (`--remote-logs`), settings (`--remote-profiles`), session content (`--remote-content`) and selected programs and scripts (`--remote-binaries`). All four are off by default.

    [Windows diagnostic logs](https://yamato-security.github.io/kumade/collection/logs/) include management and Office logs (`--system-logs`), ETW and performance traces (`--system-traces`) and WER attachments (`--wer-content`). Each is optional.

    [Windows account activity](https://yamato-security.github.io/kumade/collection/accounts/) separates event and client logs (`--account-logs`), preferences and aliases (`--account-profiles`), and command history (`--account-history`). All three are off by default.

    [Windows persistence evidence](https://yamato-security.github.io/kumade/collection/persistence/) adds optional startup files, binaries, drivers and WMI backups. Persistence Hunter also checks the Safe Mode shell and classic Outlook VBA projects.

    [Windows file activity and transfers](https://yamato-security.github.io/kumade/collection/files/) separates indexes and transfer histories from recovered documents, screenshots and local sync folders.

    [Windows execution and command history](https://yamato-security.github.io/kumade/collection/execution/) separates application traces, shell histories, job output and saved clipboard data.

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

17.  **[ZIP output](docs/output/zip.md)** with Deflate compression, ZIP64, SHA-256 readback and optional post-quantum encryption using an age public key (`-Z`). Generate the pair with [`create-encryption-keys`](docs/commands/create-encryption-keys.md) and recover the ZIP with [`decrypt`](docs/commands/decrypt.md). Both commands are built into Kumade. You can also [package a VHDX or all E01 segments](docs/output/zip.md#packaging-images) in one plain or encrypted ZIP, and [split any ZIP](docs/output/zip.md#split-archives) into numbered files of a maximum size with `--zip-split-mib`.

18.  **[Sigma scanning of IIS logs](docs/commands/sigma-scan.md)**: `sigma-scan` checks IIS web logs on a live server, a mounted volume, a disk image or a log folder against built-in NemesIIS, IIS2Bleed, CVE-2026-105519 and SigmaHQ webserver rules, including correlation rules, without copying the logs first.

19.  **[YARA file scanning](docs/commands/scan-files.md)**. Use `scan-files` for a report on live volumes, a directory or a file. Add `--scan-files` to `collect` to preserve matching files and compare their SHA-256 hashes with the scanned bytes.

20.  **[Persistence hunting](docs/commands/hunt-persistence.md)** runs 136 checks on a live Windows machine, covering Run keys, services, scheduled tasks, startup folders and WMI event subscriptions. `hunt-persistence` rates each entry and flags `MEDIUM` and `HIGH` findings. By default, `collect` runs the same checks and preserves related files rated `LOW` or higher.

## Acknowledgements

This tool was inspired by [Washizukami-Collector](https://github.com/tadmaddad/Washizukami-Collector) by [@tadmaddad](https://x.com/tadmaddad).

Kumade also builds on the work of:

- [artefacts.sh](https://artefacts.sh/) by Michael Abbassat, for artifact locations.
- [Sigma](https://github.com/SigmaHQ/sigma), the SigmaHQ community and the IIS detection authors credited in the [Sigma rule sources](THIRD_PARTY_NOTICES/sigma/README.md), for the IIS rules.
- [YARA Forge](https://yarahq.github.io/), for the YARA rule packages that [Boreal](https://github.com/vthib/boreal) evaluates.
- [PyrsistenceSniper](https://github.com/Hexastrike/PyrsistenceSniper) by Hexastrike, for the persistence checks.
- [Velociraptor](https://docs.velociraptor.app/), for live-response artifact references.

The [full acknowledgements](docs/resources/acknowledgements.md) list the other reference projects, libraries and test data.

# Detailed Documentation

**[Read the detailed Kumade documentation here!](https://yamato-security.github.io/kumade/)**
