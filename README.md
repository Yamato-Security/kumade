<p align="center">
  <img src="art/Kumade-Logo.png" alt="Kumade — Windows Triage Collector" width="480">
</p>

# Kumade（熊手）

<p align="center"><b>English</b> | <a href="README-Japanese.md" lang="ja">日本語</a></p>

**Windows DFIR evidence collector by Yamato Security.**

Kumade (pronounced "Koo-Mah-Day" with slight emphasis on "Koo", not "Mah") is a free and open source Windows DFIR evidence collector.
"Kumade" directly translates to "Bear Hands" and means "Rake" in Japanese.
[Kumade are often sold at Shinto shrines for good fortune](https://www.kanpai-japan.com/japan-lifestyle/kumade) as they are believed to "rake in" good things for you.
In this case, Kumade is meant to rake in all of the evidence you need for analysis.

After collecting your evidence, you can then analyze it with other Yamato Security tools such as [Juntei](https://yamato-security.github.io/juntei/) and [Hayabusa](https://yamato-security.github.io/hayabusa/).

**[Read the detailed Kumade documentation here!](https://yamato-security.github.io/kumade/)** —
installation, command reference, collection guides, output formats and benchmarks.

## Collector comparison

The following table shows how Kumade compares to other popular Windows DFIR triage collectors.

**○ Supported · △ Partial or indirect support · × Not provided in the reviewed collector.**

| Capability | Kumade | Tool A | Tool B | Tool C | Tool D |
|---|:---:|:---:|:---:|:---:|:---:|
| Fast, targeted artifact collection¹ | ○ | ○ | ○ | ○ | ○ |
| Standalone Windows base collector² | ○ | ○ | △ | × | △ |
| Native Linux binary for collecting evidence to a Linux machine³ | ○ | × | × | × | ○ |
| Customize collection without rebuilding | ○ | ○ | ○ | △ | ○ |
| Locked-file collection / raw NTFS reads | ○ | ○ | ○ | ○ | ○ |
| VSS-backed artifact collection | ○ | ○ | ○ | × | × |
| RAM capture integration⁴ | ○ | ○ | ○ | ○ | × |
| Paired RAM + pagefile workflow⁴ | ○ | △ | △ | × | × |
| `hiberfil.sys` acquisition⁵ | ○ | ○ | ○ | × | △ |
| Structured live-system inventory | ○ | × | △ | × | × |
| YARA scan integration⁶ | ○ | ○ | △ | × | × |
| Automatic YARA Forge Core / Extended / Full rules | ○ | × | × | × | × |
| High-entropy PE discovery and collection | ○ | × | × | × | × |
| Remote evidence delivery over SFTP | ○ | × | ○ | × | ○ |
| Stream SFTP payloads without a local collection archive | ○ | × | × | × | × |
| Built-in SFTP receiver | ○ | × | ○ | × | × |
| NTFS VHDX output container | ○ | × | ○ | × | × |
| Compressed E01 output container | ○ | × | × | × | × |
| Free for commercial engagements⁷ | ○ | ○ | × | ○ | ○ |
| Open-source collector | ○ | ○ | × | ○ | ○ |
| Recent collector-engine development⁸ | ○ | △ | × | × | × |
| Extensive documentation⁹ | ○ | ○ | ○ | × | △ |

1. **Speed:** ○ means designed for targeted triage, not a measured speed ranking. Kumade's default C:-only collection took only **41s** in the documented Windows 11 ARM64 VM test.
2. **Standalone:** Kumade and Tool A embed their base acquisition definitions. Tool B uses external definitions and a .NET Framework runtime; Tool C requires supporting DLLs; Tool D's self-contained package unpacks a bundled runtime into a cache. Optional memory providers and rule files are outside the standalone base-collection claim.
3. **Linux.** Kumade’s [release-package workflow](https://github.com/Yamato-Security/kumade/actions/workflows/release.yml) provides static x64 and ARM64 binaries. For offline collection, boot the computer from a live Linux USB drive, mount the Windows partition read-only, and pass its mount point to `kumade collect -d`. To receive evidence from remote machines, run `receive-sftp` on the Linux machine. Tool D provides a Linux x64 collector. Tools B and D can also upload to a separately configured Linux SFTP server.
4. **RAM and pagefiles:** Kumade invokes a separately supplied DumpIt provider; it does not bundle a memory driver. Tools A–C also integrate external memory utilities. Tool A can add paging files through custom definitions, and Tool B through targets/modules; those are marked △ for the paired capture workflow. Kumade collects active pagefiles and the system swapfile alongside RAM. The paired capture is coordinated but is not an atomic RAM/disk snapshot.
5. **Hibernation file:** Kumade includes `hiberfil.sys` in its default disk collection. Tool A supplies an opt-in paging/hibernation definition that must be loaded. Tool B includes the file in its supplied memory-files target. Tool C has no hibernation-file collection path in its shipped configuration/source. Tool D can use a user-specified path with its raw NTFS collector, but has no dedicated supplied hibernation definition (△). These ratings describe documented configurations; live locked-file acquisition was not benchmarked across the other tools.
6. **Inventory and YARA:** Kumade provides structured live inventory and a built-in process-memory YARA engine. Tool A integrates an external YARA-X executable to scan persistence-linked files. Tool B can invoke external inventory/scanning tools through modules (△)
7. **Commercial use:** This row means no collector license fee for paid third-party engagements, subject to each license. External memory providers and downloaded rules keep their own terms. Tool B's published terms exclude third-party-network / paid-engagement use, although internal-company, educational and government uses are treated separately.
8. **Development activity:** This row rates visible collector-engine activity as of 2026-11-25: ○ ongoing updates, △ intermittent updates, × no public engine update found within the preceding 12 months. Tool A's latest release reviewed was August 2026; Tool B's published engine changelog ends in December 2022; Tool C's latest release was October 2024; Tool D's latest release was February 2021. Tool B's community collection definitions still receive updates, including November 2026; its × does not mean those definitions or vendor support have ended.
9. **Documentation:** ○ means usage, configuration and output are documented in depth, beyond a short README. Kumade's [documentation site](https://yamato-security.github.io/kumade/) covers installation, every command, collection and delivery guides, output formats and benchmarks. Tool A documents its modes, collected artifacts, output and customization in detailed English and Japanese READMEs and guide pages. Tool B has a dedicated documentation site for its targets, modules, usage, logging and SFTP mode. Tool D documents its options, default collection paths and examples in one README (△). Tool C's README lists the collected data and build components, without a usage or configuration reference (×). Reviewed 2026-12-07.

See the **[comparison guide](https://yamato-security.github.io/kumade/tool-comparison/)**
for capability details and the **[collection benchmarks](https://yamato-security.github.io/kumade/benchmarks/)**
for Kumade's measurements.

## Features

1. **[Volatility-aware acquisition](docs/acquisition-order.md)**: preserve fast live state and hot disk artifacts before bulk data, entropy analysis and compression in order to minimize the risk of overwriting evidence.

2. **Interactive [collection wizard](docs/collection-wizard.md)** with estimated logical transfer sizes, artifact selection and conservative defaults. Use `-w` (`--no-wizard`) to collect with the defaults and your explicit options, or `-b` (`--background`) to run from a script without prompts or standard output. Preview the files in a spreadsheet with `kumade collect-test --plan-format csv -o E:\Plans`.

3. **[Hibernation-file acquisition](docs/hibernation-acquisition.md)** includes `hiberfil.sys` by default. Use `--no-hibernation` to skip it or `--hibernation` to add it to a restricted selection. The wizard shows its estimated size.

4. **[High-entropy binary collection](docs/high-entropy.md)**: `--high-entropy` scans selected source drives for PE executable-section packing candidates, copies them through normal acquisition, and records sealed CSV/JSONL analysis with source hashes.

5. **[VSS acquisition](docs/vss.md) with `--create-vss-snapshot`**: creates a temporary, crash-consistent snapshot for locked-file collection or partition imaging. Kumade records the snapshot ID and removes the snapshot after acquisition. `--volume C:` selects live collection volumes.

6. **[Historical VSS collection](docs/vss-existing.md)**: `--vss-snapshots` adds existing snapshots; choose all, newest, newest N per volume or a snapshot GUID. `list-vss` lists volumes, IDs and UTC creation times with CSV/JSON/JSONL export. Historical versions retain separate paths and provenance, including identical copies

7. **[Raw partition imaging](docs/forensic-copy.md)**: `forensic-copy` reads a Windows logical volume or an unmounted partition from a Linux live boot into a `.dd` file on a different external disk, with physical-disk separation checks and a JSON receipt. Add `--hash` for local readback, or use `--sftp` to stream directly to a receiver that verifies the image SHA-256.

8. **[Live-response inventory](docs/live-info.md)**: 59 structured Windows data sets in CSV, JSON or JSONL, with UTC observation times, PascalCase fields and sealed provenance. Included automatically in live collections; inventory-only `live-info` is also available.

9. **Embedded acquisition catalog** with 46 artifact families, including event logs,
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

## Acknowledgements

This tool was inspired from [Washizukami-Collector](https://github.com/tadmaddad/Washizukami-Collector) by [@tadmaddad](https://x.com/tadmaddad)

# Detailed Documentation

**[Read the detailed Kumade documentation here!](https://yamato-security.github.io/kumade/)**
