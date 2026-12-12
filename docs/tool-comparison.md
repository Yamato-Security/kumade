# Collector comparison

The first row estimates the number of Windows artifact families each configuration selects. The ratings below it compare capabilities, including optional features.

<div class="km-comparison-legend" markdown>

<span class="km-support km-support-excellent" role="img" aria-label="Excellent" title="Excellent">◎</span> **Excellent** &nbsp;
<span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> **Good** &nbsp;
<span class="km-support km-support-partial" role="img" aria-label="Partial or indirect" title="Partial or indirect">△</span> **Partial or indirect** &nbsp;
<span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> **Unavailable**

</div>

<div class="km-comparison" markdown>

| Capability | Kumade | Tool A | Tool B | Tool C | Tool D |
|---|:---:|:---:|:---:|:---:|:---:|
| Default collected artifacts¹ | ≈54 | ≈20 | ≈37† | ≈13 | ≈23 |
| Automatic collection in order of volatility across RAM, live system state, and disk artifacts² | <span class="km-support km-support-excellent" role="img" aria-label="Excellent" title="Excellent">◎</span> | <span class="km-support km-support-partial" role="img" aria-label="Partial or indirect" title="Partial or indirect">△</span> | <span class="km-support km-support-partial" role="img" aria-label="Partial or indirect" title="Partial or indirect">△</span> | <span class="km-support km-support-partial" role="img" aria-label="Partial or indirect" title="Partial or indirect">△</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> |
| Single-file Windows collector³ | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-partial" role="img" aria-label="Partial or indirect" title="Partial or indirect">△</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-partial" role="img" aria-label="Partial or indirect" title="Partial or indirect">△</span> |
| Native Linux binary for collecting evidence to a Linux machine⁴ | <span class="km-support km-support-excellent" role="img" aria-label="Excellent" title="Excellent">◎</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> |
| Customize collection without rebuilding | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-excellent" role="img" aria-label="Excellent" title="Excellent">◎</span> | <span class="km-support km-support-partial" role="img" aria-label="Partial or indirect" title="Partial or indirect">△</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> |
| Locked-file collection / raw NTFS reads | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> |
| VSS-backed artifact collection | <span class="km-support km-support-excellent" role="img" aria-label="Excellent" title="Excellent">◎</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> |
| RAM capture integration⁵ | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> |
| Paired RAM + pagefile workflow⁵ | <span class="km-support km-support-excellent" role="img" aria-label="Excellent" title="Excellent">◎</span> | <span class="km-support km-support-partial" role="img" aria-label="Partial or indirect" title="Partial or indirect">△</span> | <span class="km-support km-support-partial" role="img" aria-label="Partial or indirect" title="Partial or indirect">△</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> |
| `hiberfil.sys` acquisition⁶ | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-partial" role="img" aria-label="Partial or indirect" title="Partial or indirect">△</span> |
| Structured live-system inventory | <span class="km-support km-support-excellent" role="img" aria-label="Excellent" title="Excellent">◎</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-partial" role="img" aria-label="Partial or indirect" title="Partial or indirect">△</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> |
| YARA process memory scans⁷ | <span class="km-support km-support-excellent" role="img" aria-label="Excellent" title="Excellent">◎</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-partial" role="img" aria-label="Partial or indirect" title="Partial or indirect">△</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> |
| YARA file scans⁸ | <span class="km-support km-support-excellent" role="img" aria-label="Excellent" title="Excellent">◎</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-partial" role="img" aria-label="Partial or indirect" title="Partial or indirect">△</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> |
| Automatic YARA Forge Core / Extended / Full rules | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> |
| Persistence hunting⁹ | <span class="km-support km-support-partial" role="img" aria-label="Partial or indirect" title="Partial or indirect">△</span>‡ | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-partial" role="img" aria-label="Partial or indirect" title="Partial or indirect">△</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> |
| High-entropy PE discovery and collection | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> |
| Remote evidence delivery over SFTP | <span class="km-support km-support-excellent" role="img" aria-label="Excellent" title="Excellent">◎</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> |
| Stream SFTP payloads without a local collection archive | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> |
| Built-in SFTP receiver | <span class="km-support km-support-excellent" role="img" aria-label="Excellent" title="Excellent">◎</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-excellent" role="img" aria-label="Excellent" title="Excellent">◎</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> |
| NTFS VHDX output container | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> |
| Compressed E01 output container | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> |
| Free for commercial engagements¹⁰ | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> |
| Open-source collector | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> |
| Recent public development of the collector¹¹ | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-partial" role="img" aria-label="Partial or indirect" title="Partial or indirect">△</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> | <span class="km-support km-support-no" role="img" aria-label="Unavailable" title="Unavailable">×</span> |
| Documentation¹² | <span class="km-support km-support-excellent" role="img" aria-label="Excellent" title="Excellent">◎</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-yes" role="img" aria-label="Good" title="Good">○</span> | <span class="km-support km-support-partial" role="img" aria-label="Partial or indirect" title="Partial or indirect">△</span> | <span class="km-support km-support-partial" role="img" aria-label="Partial or indirect" title="Partial or indirect">△</span> |

</div>

† Tool B requires a target. Its estimate uses the compound triage profile (v4.2). All five counts use the same 64 on-disk artifact families. Each family counts once, regardless of the number of files or products covered.

‡ Kumade currently lists startup entries, services, scheduled tasks and WMI subscriptions for manual review. The dedicated hunter in development aims to flag suspicious entries automatically (target rating ◎).

## How we counted artifacts

[Download the 64-family checklist (CSV)](collector-artifact-coverage.csv) to see the example path and the five decisions for each family. A **1** means the configuration targets that source. A **0** means it falls outside the selection. The counts describe potential coverage on Windows. The files present, permissions and read errors determine what an examiner actually receives.

| Evidence group | Families | Kumade | Tool A | Tool B† | Tool C | Tool D |
|---|---:|---:|---:|---:|---:|---:|
| NTFS | 7 | 6 | 3 | 6 | 3 | 2 |
| Windows activity and registry | 11 | 8 | 6 | 11 | 5 | 7 |
| Persistence and management | 6 | 6 | 3 | 2 | 1 | 2 |
| User activity | 8 | 7 | 4 | 5 | 0 | 5 |
| Applications and security | 12 | 8 | 3 | 8 | 3 | 3 |
| Systems and networking | 6 | 6 | 1 | 3 | 1 | 3 |
| Servers | 7 | 7 | 0 | 0 | 0 | 1 |
| Incident and recovery files | 7 | 6 | 0 | 2 | 0 | 0 |
| **Total** | **64** | **54** | **20** | **37** | **13** | **23** |

We reviewed the published configurations and source code for Windows collection. We excluded live queries, optional scans, custom definitions and extra snapshots. The checklist groups related sources by forensic use. All event log channels count once, as do all Chromium browsers. Recent shortcuts and Jump Lists count separately because they record different user activity.

- **Kumade** selects 50 entries in the [default catalog](collection/catalogue.md). Some cover multiple checklist items, including the NTFS boot sector and allocation bitmap. Kumade selected 54 of the 64 sample paths in a discovery test. The estimate excludes the [59 live inventory datasets](live-info.md).
- **Tool A** uses its embedded core set. It includes individual event channels and separate WMI repository files. Optional definitions for paging files and email stay outside the estimate.
- **Tool B** requires an explicit selection. The reviewed profile combines 18 groups. Its broad coverage of remote support, antivirus and cloud applications counts once per family. An analyst can select other targets for server logs or memory files.
- **Tool C** uses the supplied Windows collection settings. The web setting covers several browser stores.
- **Tool D** uses the built-in Windows paths. The USN journal requires a separate switch. Its IIS rule covers the legacy W3SVC1 location, so check the actual server log directory before relying on it.

## What the symbols include

◎ marks a documented advantage for a specific task. ○ means the tool supports the task well. △ indicates limited coverage or a separate integration. × indicates no support in the reviewed configuration. Licensing and open-source availability are yes-or-no questions. We haven't run a five-tool speed test.

1. **Default collection.** Counts above use the same [checklist](collector-artifact-coverage.csv). A family can qualify even when a tool selects only some of its files. For example, Tool A selects specific event channels while Kumade selects the entire event log directory.
2. **Order of volatility.** Kumade captures requested RAM first, then time-sensitive live state. It finishes the USN journal, NTFS `$LogFile` and `$MFT` stages in that order before copying bulk files. Tools A and C can capture RAM first. Tool B allows manual sequencing and deferral. Tool D expands paths and archives the matches. See [acquisition order](acquisition-order.md).
3. **Single executable.** Kumade and Tool A embed their base definitions. Tool B needs external target files and .NET Framework. Tool C requires additional DLLs. Tool D unpacks a bundled runtime into a cache. Optional RAM utilities and rule packs are separate.
4. **Linux.** Kumade's [x64 and ARM64 Linux builds](https://github.com/Yamato-Security/kumade/actions/workflows/release.yml) can receive SFTP uploads. You can also boot a live Linux USB drive, mount a Windows partition read-only and run `kumade collect -d` with its mount point. Tool D provides a Linux x64 collector. Tools B and D can send files to a Linux SFTP server.
5. **RAM and paging files.** Tools A–C integrate external memory utilities. Kumade uses a separately supplied DumpIt and reads active pagefiles and the swapfile alongside RAM by default when memory capture is enabled. The reads can overlap in time without being an atomic snapshot. Tools A and B can gather paging files separately.
6. **Hibernation.** Kumade includes `hiberfil.sys` by default. Tool A offers an opt-in definition and Tool B a separate memory-files target. Tool D can attempt a custom raw path. To acquire a live hibernation file with Kumade, run without `--create-vss-snapshot` because VSS excludes it.
7. **YARA process memory scans.** Kumade’s [`scan-processes`](commands/scan-processes.md) uses a built-in engine to scan running Windows processes and reports gaps in memory coverage. It can [verify and load compressed rule packs in memory](yara-process-scan.md). Tool B can run an external scanner through a module.
8. **YARA file scans.** Kumade’s [`scan-files`](commands/scan-files.md) checks a file, directory or live Windows volume. With `collect --scan-files`, Kumade preserves matching files and compares the SHA-256 hashes of the scanned and collected bytes. Tool A calls an external YARA-X executable to scan files referenced by persistence settings and archives the matches. Tool B supports external scanner modules.
9. **Persistence hunting.** In Kumade, use [`live-info`](commands/live-info.md) to compare commands in `Autoruns` and `ScheduledTasks` with running processes. Tool A identifies and scans files launched by registry `Run` keys and scheduled tasks. Tool B uses modules to examine startup entries and WMI settings. This row counts tools that identify or inspect startup entries. The separate artifact checklist covers raw hive and task file collection.
10. **Commercial engagements.** The ○ indicates no collector license fee for paid third-party work, subject to the applicable license. Kumade uses RPL-1.5. Rules and external tools have their own terms. Tool B restricts paid engagements and use on third-party networks. Its terms address education, internal use and government separately.
11. **Public development.** We looked for published collector-engine work over the past 12 months. Kumade shows ongoing development. Tool A shows intermittent changes, including a December 2026 update. We found no public engine updates in that period for Tools B–D. Tool B's collection definitions continue to change independently of its engine.
12. **Documentation.** Kumade combines [command references](commands/index.md), worked examples, [output verification](output/verification.md), failure handling and reproducible benchmarks in English and Japanese. Tools A and B have detailed usage and configuration guides. Tool C offers basic setup instructions and Tool D covers options and examples in its README.

### Other standout capabilities

- **Customization.** Tool B lets analysts combine reusable target groups, set variables and chain processing modules. The collection profile can evolve independently of the executable.
- **VSS.** Kumade can [create and clean up a new snapshot](vss.md) or [collect from historical snapshots](vss-existing.md). Tools A and B support reading existing copies.
- **SFTP.** Kumade can stream evidence, reconnect during a run and [verify the delivery on the receiver](SFTP-Receiver.md). It issues temporary upload-only credentials per source. Tool B's receiver provides per-user directory isolation and configurable permissions. Tools B and D prepare a local archive or container before transfer. Kumade may still need temporary space for metadata or external providers.

## Kumade's measured speed

The default C:-only benchmark median was **41s**, with **3.460 GiB allocated
output**, on a four-vCPU, 4 GiB Windows 11 ARM64 VM. These were warm-system
measurements, and the live collections reported partial source coverage.
This is an observation for that source and configuration, not a promise that
every machine finishes in under a minute or that Kumade is faster than Tool A–D.

Adding features changes the work. RAM plus pagefile, VSS and VHDX output took
**2m 12s**. Adding entropy discovery and a YARA Forge Full process memory scan took **7m 19s**. The
corresponding maximum-feature SFTP case took **8m 14s** for collection/upload
and **8m 24s** through receiver verification. These modes do not acquire
identical payloads, so compare the configurations and coverage as well as time.

[Benchmark overview](benchmarks/index.md) ·
[Configuration measurements](benchmarks/2026-11-25/README.md) ·
[Combined scans and SFTP](benchmarks/2026-11-25/Kumade-Combined-Scans-SFTP-Benchmarks.md)

## Choose the workflow you need

- **Acquire evidence:** Use the built-in or a custom catalog, then inspect coverage and failure reports.
- **Preserve volatile state:** Enable RAM when needed, retain the paired pagefile capture, and collect live-system inventory.
- **Hunt while collecting.** Use `.\kumade.exe collect -w --scan-processes --scan-files -o E:\Evidence` to scan process memory and files, then preserve matching files. Both scans are optional and add CPU and disk work. Review matches in context.
- **Deliver evidence:** Choose directory, [ZIP](output/zip.md), VHDX, E01, SFTP or [Amazon S3](S3.md) output. Kumade's receiver creates temporary, upload-only credentials and prevents replacement or deletion of committed evidence.

[Capabilities and limits](overview/capabilities.md) ·
[Choose a collection](getting-started/choose-options.md) ·
[License and external components](resources/license.md)
