# Local validation

The results below describe particular builds and test environments. For timing and output sizes, see the [Windows 11 benchmarks](benchmarks/index.md). The older tests for `0.1.0` describe the features available in November 2026.

## Windows 7 live validation

On 22 December 2026 we ran Kumade `1.2.0` development builds on a live Windows 7 Enterprise x64 VM over WinRM. The VM had build 7600 (before SP1), 1 GiB of RAM and Windows PowerShell 2.0. The supported Windows 7 baseline remains SP1. Use `win-x64-legacy` on a 64-bit system. We also tested `win-x86-legacy` under WOW64. Native 32-bit Windows remains untested.

| Check | What we observed |
|---|---|
| Collection and verification | Directory output, ZIP and encrypted ZIP all passed a two-file test. We checked the SHA-256 hashes after extraction and decryption and checked the standalone HTML report. A second test acquired 62 Prefetch files in both a directory and a ZIP. All hashes verified. |
| Process and file YARA scans | YARA Forge Core compiled 5,088 rules with one worker. A harmless test marker matched in both scans. A live file scan examined 69,440 files and skipped 35 above the 24 MiB test limit. Some system processes could not be read. A signature match in an antivirus service needs independent confirmation. |
| Large rule sets | The WinRM job limited memory to 150 MiB. Loading either Extended or Full as a single pack exhausted that limit during compilation. Neither run produced scan results. Windows Error Reporting wrote a crash dump. Start with a local Core ZIP and `-T 1`. Check that the scanner reached its final summary. |
| Live inventory | The version check could not isolate the PowerShell worker in a second job. All 59 datasets were marked failed in `LiveInfo/Manifest.csv`. Even outside WinRM, live inventory requires Windows PowerShell 3.0 or later. |
| 32-bit build on x64 | A small ZIP succeeded under WOW64, yet `collect-test` missed all 62 event logs, 54 system registry files and 80 native task files seen by the x64 build. Enumeration reported no errors. Windows can [redirect access to `System32`](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector). `check-support` and live discovery now warn about this. Process scanning and VSS explicitly refused the emulated build. |
| Default collection over SFTP | The Linux receiver verified the delivery, and all 1,143 restored files and streams matched their SHA-256 hashes, including 51 read through raw NTFS. The HTML report worked offline. The collection still returned `Partial`. Inventory and the live WMI query failed, and Windows denied alternate stream enumeration on `Syscache.hve` and its two transaction logs. All three primary data streams were collected. |
| Persistence | `hunt-persistence` found both a registry Run entry and a scheduled task. The live WMI helper could not start under WinRM. Repeating the hunt with `--no-wmi-query` kept both findings and used the on-disk repository. This skips the live check. Consult `PersistenceCoverage.csv` for the scope of each check. |
| Image export on the receiver | For one smaller SFTP transfer, `verify-delivery` on Linux created both VHDX and E01. The logical disk hashes and all 54 Prefetch file hashes matched on independent readback. These images contain the selected triage files in a generated filesystem. |
| Disk artifacts over SFTP | With the ten artifact families in the example below, `collect` returned 0. We verified all 343 files and streams by SHA-256 after restoring them on Linux. They included 36 raw NTFS reads. All 62 event logs parsed successfully. |
| File selection | An integrated `--scan-files` run collected a matching file outside the selected catalog paths. We verified the saved bytes against the scan hash. In a separate run `--unsigned-pe` and `--high-entropy` reported different candidates. Check `DiscoveryIssues.csv` for size and collection limits. |
| Historical snapshots | `list-vss -a` listed an existing snapshot. `collect --vss-snapshots newest` retrieved 125 live files and 107 historical files from event logs and Prefetch. All 232 hashes verified. Of the 107 paths common to both, 26 had different contents. Use this option for snapshots. Passing the raw `GLOBALROOT` device to `-d` failed the volume identity check on this host. We did not create a new snapshot. |
| Separate YARA passes | For a separate test we manually grouped the 11,873 Full definitions into four local rule files, keeping dependent rules together. All four file scans completed. Each process pass scanned 49–50 processes and could not read two system processes. On 117 saved files the combined matches agreed with the original Full pack run on Linux. Kumade does not split packs automatically. Live data can change between passes. |
| IIS | `sigma-scan` processed 122 requests from five public test logs. All 89 matches had the same file, line, rule ID, title and severity as on Linux. These inputs were test logs supplied explicitly, separate from the host’s own records. |
| Local image output | Windows 7 lacks the required Windows 8 storage APIs for VHDX and E01 creation. Use a directory, ZIP or remote delivery. |

[Windows 7 allows a process to belong to only one job](https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-assignprocesstojobobject). A remote session may already own the job. This can prevent Kumade from starting an isolated helper, even for an administrator. Review each dataset and its coverage before drawing conclusions from missing results.

For an elevated collection on a host with PowerShell 2.0, use `-L` to skip live inventory. Here `E:` is a separate evidence drive. Use a new destination for each run. The file scan below skips files larger than 24 MiB. Raise that test limit if resources allow.

The following example reproduces the disk selection with a local ZIP. We used a Linux SFTP receiver in the network test. `-L` skips live inventory. `-P` skips the integrated persistence hunt and the extra files it would collect. It does not disable process or file YARA scans that you explicitly request. The standalone hunt below still checks disk artifacts, but `--no-wmi-query` leaves live WMI subscriptions unchecked.

```powershell
.\kumade.exe check-support
.\kumade.exe collect -w -L -P -T 1 --zip E:\Evidence\Triage.zip -H E:\Evidence\Summary.html `
  -a windows.ntfs.mft -a windows.ntfs.usn -a windows.ntfs.logfile `
  -a windows.eventlogs -a windows.prefetch -a windows.tasks `
  -a windows.registry.system -a windows.registry.profiles -a windows.wmi -a windows.staging
.\kumade.exe hunt-persistence -T 1 --no-wmi-query -o E:\Evidence\Persistence
.\kumade.exe scan-processes -T 1 -r E:\Rules\core.zip -o E:\Evidence\Processes
.\kumade.exe scan-files -T 1 -r E:\Rules\core.zip -D C: --max-file-mib 24 -o E:\Evidence\Files
```

## S3 delivery and recovery

The Linux and Windows CI jobs run the collector and AWS SDK against a local
HTTP test server. The server can store an object and then drop its acknowledgement,
which exercises a failure that is hard to reproduce on demand.

| Mode | What the tests check |
|---|---|
| Direct | Multipart uploads, lost replies and independent readback |
| Fully staged | Restarting from the retained workspace and restoring the staged evidence |
| Hybrid | Retrying an unconfirmed chunk, retaining a partially read file and recovering completed disk files after interruption |

These tests use synthetic evidence and a loopback endpoint. Check bucket policy,
STS permissions and retention in your own AWS environment before deployment.
See the [S3 setup and verification guide](S3.md).

## VHDX metadata round trips (19 November 2026)

The new `scripts/test_vhdx.ps1` creates synthetic NTFS files and validates a full
container round trip with independent Windows/.NET queries:

- Five payloads, including two native alternate streams and a 64 MiB sparse file.
- Six metadata records for files and their containing directories.
- All four NTFS basic timestamps at 100 ns precision, owner/group, protected and
  inherited ACL state, audit SACL, extended attributes and file attributes.
- Independent SHA-256 matches, native sparse allocation, refusal to overwrite an
  existing image, clean detach and read-only verification.
- An unchanged image SHA-256 after the complete read-only inspection.

The round trip passed with Windows x86 and x64 collectors on Windows CI and
with the ARM64 package on Windows 11 ARM64. The tests preserve observed source
access times; OS source reads can update access times before metadata capture.

A separate Windows 11 ARM64 live test collected the locked SYSTEM hive into a
VHDX through `RawNTFS`: **14,942,208 bytes**, five file/directory metadata records,
zero metadata errors, independent stored-payload hash agreement and successful
`kumade verify`. Live payloads and their metadata remain outside this repository.

On that Windows 11 VM, reading a read-only mount updated NTFS's cached access
times. Its image SHA-256 remained unchanged; remounting showed the saved times
again. The test therefore checks persisted timestamps before data reads and
compares the image hash after inspection, instead of treating cached values as
on-disk evidence modification.

Additional regression checks cover CLI conflicts, capacity arithmetic/overflow,
physical host reserves, extra sealed metadata inventories, native stream path
validation, file-generation identity checks, sparse raw-reader context and
existing/dangling-link image destinations. Existing directory acquisition and
verification tests continue to pass.

## Live Windows Server 2025 runs (19 November 2026)

Elevated live runs on a Windows Server 2025 system with two NTFS volumes
(`C:` 160 GB, `D:` 80 GB) checked the container path against the NTFS metafile
artifacts and `windows.registry.system`, with directory mode as the control.

Before the fixes in this branch, the metafile selection reported 6 discovery
errors and 19 metadata errors on 192 verified payloads: Win32 cannot open
`$MFT`, `$LogFile`, `$Boot`, `$Bitmap`, `$Secure` or `$Extend\$UsnJrnl` by
name, the registry hives carry the kernel-only `$KERNEL.CFDONOTCONVERT`
extended attribute, and the data volume root's non-auto-inherited DACL came
back protected. A 1 GiB container was filled by the 1,400,373,248-byte
`C:\$MFT` because no reserve applied inside the image, leaving 4,358,144 bytes.

After the fixes:

- Metafiles (`windows.ntfs.*`, both volumes): 12 collected, 2 legitimately
  absent, 0 discovery errors, 0 metadata errors,
  collection complete (exit 0). The 13 `RawBasic` rows had
  their destination creation/write FILETIMEs and attributes confirmed
  independently with .NET; `kumade verify` checked 14 payloads. Raw sizing
  reported 4.7 GiB (allocated clusters of `$MFT` and `$UsnJrnl:$J`), the
  automatic capacity was 7 GiB and the image used 1.5 GiB on the host.
- `windows.registry.system` plus `windows.ntfs.volume`: 0 metadata errors. The
  five hives with the kernel extended attribute and the `D:` root were
  `Restored` with notes; the remaining partial/failed records are the same
  reparse-point and changed-during-read cases that directory mode reports.
- `--vhdx-size-gib 1` for the metafiles is refused before the image is created,
  because the raw sizes exceed that capacity.

The branch's `scripts/test_vhdx.ps1` round trip passed on the same system with
the fixed tree.

Tested Windows versions for the container path: Windows Server 2025 (live and
CI), Windows Server 2022 (CI) and Windows 11 ARM64. Windows 10 builds before
1703 and Windows Server 2016 have not been exercised; the security capture falls
back to the information mask those kernels understand, but the fallback itself
is untested.

The following sections record the v0.1.0 validation.

## Automated checks

- `cargo fmt --check`: passed.
- Local Linux `cargo test --all-targets`: 57 tests passed (49 core, 4 CLI,
  4 unit tests). Windows excludes three Unix-only symlink tests.
- Native Linux ARM64 and Windows x64 Clippy checks with `-D warnings`: passed.
- Release builds: Linux ARM64 and Windows x64 (MinGW cross-build).
- Windows executable imports were inspected: only Windows system libraries are
  required. This is an import-table check, not a Windows runtime test.

The release workflow builds Windows x86 (32-bit), x64 and ARM64 packages with Rust 1.100.0
and the locked dependency versions. CI includes native Windows x64, x86 through WOW64, and Ubuntu OpenSSH/SFTP
receiver tests. The release workflow also builds static musl Linux x64 and ARM64
packages on native runners. It runs the test suite there, rejects any dynamic
loader or shared-library dependency and collects a synthetic offline volume with
`scripts/test_offline_collection.py`. CI builds both musl targets and runs the
same static and offline checks. The macOS release jobs test the Apple Silicon and Intel binaries on matching hardware, including offline collection and an end-to-end SFTP transfer with readback. The libewf-based E01 oracle (`KUMADE_EWFVERIFY`, see
[E01 output](e01-output.md)) remains a local check. Windows ARM64 is cross-built. Windows MSVC
packages statically link the C runtime. Windows x86 tests run on the x64 Windows
runner through WOW64; this does not qualify live acquisition on a native 32-bit
Windows installation. Use the x64 package for live collection on x64 Windows.

Each platform publishes a standalone executable and a ZIP holding only that
executable. License notices are a separate `LICENSES.txt` release asset. The
packaging check verifies the ZIP's single member and its byte equality with
the standalone download. Checksums cover both formats and the license notices.

Release preparation caught and fixed a musl `renameat2` link failure, added
macOS descriptor-based source-path validation, and stopped treating zero NTFS
timestamps as real observations at the Windows epoch. Regression checks cover
exclusive commits, unset timestamps and real 100 ns timestamp precision.

The tests cover synthetic resident, nonresident and sparse NTFS data, bounded
copying, source-change handling, matching/pruning, path safety, destination
collisions, partial acquisition, manifest accounting and tamper rejection.
Fixture provenance and license notices are in `tests/fixtures/`.

## Six-host directory evidence test

The embedded 43-family catalogue was used to plan collection from six existing
Windows volume-directory exports. The full plans discovered **3,174 files,
5,209,459,592 bytes**. Planning reported no directory enumeration issues.

A focused acquisition then selected `windows.prefetch`, `windows.srum`,
`windows.recent` and `windows.amcache`. This avoids unnecessarily duplicating
all multi-gigabyte event-log payloads while exercising real artifact paths,
recovery companions, multiple profiles and both directory and file outputs.

| Host | Full-plan files | Focused payloads | Copied bytes | Independent SHA-256 matches |
|---|---:|---:|---:|---:|
| OSAKA | 474 | 15 | 1,580,595 | 15 |
| KOFU | 454 | 15 | 1,633,843 | 15 |
| HIROSHIMA | 404 | 15 | 1,752,611 | 15 |
| SHIRAKAWA | 486 | 15 | 2,503,219 | 15 |
| SAKAI | 460 | 15 | 1,977,891 | 15 |
| AZUCHI | 896 | 269 | 13,147,464 | 269 |
| **Total** | **3,174** | **344** | **22,595,623** | **344** |

Each run completed the selected collection.
`kumade verify` passed for all six runs. An independent Python standard-library
SHA-256 calculation also matched each original source file to its stored copy
and manifest hash. Private payloads, manifests, absolute evidence paths and
validation scripts remain outside this repository.

These checks establish discovery and byte-preserving copying for the tested
inputs. They do not establish complete coverage of every Windows artifact,
structural validity of the artifacts, an atomic snapshot, live locked-file
correctness, or performance on an active Windows endpoint. NTFS raw acquisition
was tested with the redistributable synthetic image, not a live Windows volume.

## Outstanding qualification

The initial validation could not reach the Windows VM. The targeted live tests
above now cover several of those gaps. Broader controlled-system testing remains
necessary before production use: privilege
adjustment, device geometry, locked hives/event logs, access-denied directories,
long names, destination ACLs and FAT/exFAT behavior all need live qualification.
The v0.1.0 tests predate support for RAM and VSS acquisition. Kumade v1.0.0
supports external DumpIt, paired pagefiles, owned VSS and SFTP delivery.
See the feature guides and [later benchmark conditions](benchmarks/index.md).
Run `python scripts/test_s3_hybrid.py --binary target/debug/kumade` for the hybrid end-to-end test. It starts the executable without an S3 mode flag, checks workspace placement and rejection of staging inside an evidence tree, and tests staging footprint, interrupted transfers, a killed collector, restore after removal of the source, and NTFS alternate streams on Windows. It also drops chunk acknowledgements, denies a write and shortens an open source file, then checks the restored partial bytes and digest. The phase suite also recovers synthetic RAM, pagefiles and process tables from a hybrid workspace.

Direct S3 delivery tests exercise multipart part replay, lost acknowledgements at each publication stage, aborted uploads, conflicting objects, invalid checksums, recovery after a lost final response, and verified restore with synthetic evidence. Run `python scripts/test_s3.py --binary target/debug/kumade` (append `.exe` on Windows). Broader platform qualification is still required.

Rust also reports a future-compatibility warning for transitive dependency
`binrw 0.11.3` through `ntfs 0.4`; current checks and builds succeed.

## High-entropy binary collection

`tests/entropy.rs` checks exact histograms and SHA-256, PE32/PE32+, resource-only
negative controls, minimum-region size, malformed/truncated offsets and headers,
optional caps, deterministic selection, catalogue deduplication, exclusions,
symlinks, raw resident/nonresident/sparse stream inspection, backward-compatible
plans, copy/seal verification and same-size analysis/acquisition changes, the
extension sets (`standard`, `broad`, `comprehensive`, `--entropy-extension`,
`--entropy-all-files`), non-image
and malformed PE handling, a managed assembly whose CLR resources are left out of
the section measurement, and `collect-test` mode writing the report files beside a
`Plan.json` that carries no per-file rows. CLI
tests reject invalid thresholds, missing opt-in and overflowing limits. Unit
tests also exercise the raw inspection fallback without extracting a file;
Windows-only tests compare locked-file PE analysis with native reads, explicitly
force an I/O-failure fallback against that real file, and ensure
ADS do not inherit the unnamed-stream digest. The existing Windows x86/x64 CI
runs these tests and still performs its native NTFS VHDX round trips.

A local independent smoke test compiled an inert Windows x64 PE with clang/lld,
packed a second copy with UPX 4.2.4, and renamed that copy `.dat`. The default
7.2 executable-section criterion selected only the packed copy (section entropy
7.588684); the original had high-entropy non-executable data (7.954131) but no
eligible high-entropy executable section. Normal directory collection and
`verify` confirmed matching analysis/copy hashes and sealed reports. Neither
program was executed. This is functional validation, not a malware-detection
accuracy benchmark.


## Collection wizard

Wizard regressions cover actual piped CLI prompts, displayed byte totals versus
the acquired manifest, safe defaults, paging opt-in, EOF/cancellation without
output, unattended operation, invalid-answer reprompting, raw/unknown estimates,
overlap deduplication, an empty selection and explicit artifact restrictions.
Embedded process-scan failure is retained, sealed and verified as partial;
modifying its diagnostic file fails verification. Windows CI also runs its
existing VSS, x86/x64 and native container regressions with `--no-wizard`.


## Volatility ordering

Tests shuffle planned files and check actual manifest ordering/timestamps with
multiple workers, first-position RAM request failure, native base/ADS priority
promotion, volatile-provider classes, independent retained-stage verification,
deferred entropy after core payloads, collected-copy analysis after live-source
deletion, and same-drive output exclusions. Windows tests check fast process
state before hot disk files and HostInfo afterward, plus expansion of a newly
owned dynamic VHDX with payload hash preservation.

Run `python scripts/test_s3_phases.py --binary target/debug/kumade` to exercise phase verification and restart recovery. It uses synthetic RAM, pagefile, live inventory and disk evidence.
