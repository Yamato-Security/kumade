# Windows 11 results { #windows-11-results }

We ran **63 live collections** on one Windows 11 Pro ARM64 VM. Kumade marked **33 complete** and **30 partial**. The separate [storage checks](#verification) passed for 62 runs and failed for 1. We kept partial runs in the timing results so you can see what was missed.

**2026-12-15** · 4 vCPUs · 4 GiB RAM · NTFS (60.6 GiB used) · Kumade [`4158bae`](https://github.com/Yamato-Security/kumade/commit/4158bae06588e29a751343cee34131aaa2fa1e78) (built after the v1.0.0 tag)

[Summary CSV](Windows-11-Summary.csv) · [Individual runs CSV](Windows-11-Runs.csv) · [Scan counts CSV](Windows-11-Scans.csv) · [Test environment JSON](Windows-11-Environment.json) · [File scan CSV](Windows-11-FileScans.csv)

For CPU and memory measurements on a separate 32 GiB VM, see the [background collection benchmark](background-collection.md).

Each row shows a single measurement or the median of repeated runs. Changes are relative to the median of the default `C:` runs. **Length** sums file lengths. **On disk** measures the space allocated to those files. Times and sizes are rounded after calculating each difference. **Complete / runs** shows how many collections finished with exit code `0`. Check the [coverage notes](#verification) for exit code `3`.

## Default collection and persistence { #default-collection }

| Configuration | Time | Time change | Length (GiB) | On disk (GiB) | Disk change (GiB) | Complete / runs |
|---|---:|---:|---:|---:|---:|---:|
| Default on C | 1m 06s | 0s | 7.60 | 5.10 | 0.00 | 7/7 |
| Skip live inventory | 52s | −14s | 7.55 | 5.07 | −0.03 | 2/2 |
| Skip persistence hunting | 59s | −7s | 7.47 | 4.98 | −0.12 | 2/2 |
| Skip live inventory and persistence | 37s | −29s | 7.49 | 5.00 | −0.10 | 2/2 |
| Persistence files at Medium or higher | 1m 16s | +10s | 7.55 | 5.07 | −0.03 | 2/2 |
| Live inventory in JSONL | 1m 05s | −1s | 7.61 | 5.09 | −0.01 | 1/2 |
| One copy worker | 2m 05s | +59s | 7.59 | 5.07 | −0.02 | 2/2 |
| Two copy workers | 1m 16s | +10s | 7.85 | 5.10 | +0.01 | 2/2 |
| Eight copy workers | 1m 00s | −6s | 7.84 | 5.10 | +0.01 | 2/2 |

**Copy workers.** On this four-vCPU VM, one worker took 2m 05s, two took 1m 16s, the default four took 1m 06s and eight took 1m 00s. These are whole-collection times. The `-T` setting limits acquisition workers. Live inventory uses at most two of them, so increasing the limit does not speed up every stage.

The default includes live response and a persistence hunt. The hunt selected 33 extra paths (68.3 MiB). Disabling it with `-P` also removes the hunt results. Disabling `live-info` with `-L` gives up volatile evidence such as running processes and active connections.

A complete collection can still have blind spots. The default persistence report marked 124 checks complete, 4 partial and 5 without collected inputs. It raised 40 alerts. These are leads for review. The [scan counts](Windows-11-Scans.csv) separate the overall hunt status from the outcome of each check.

**Why can the counts differ?** In run `a3-default`, 36 of the 50 [catalog definitions](../collection/catalogue.md#checklist-coverage) in that build yielded files. Fourteen returned no matching files in that run, including definitions for IIS and domain controller data. The persistence hunt added a separate `windows.persistence.files` row to `Coverage.csv`. That explains the 51 report rows. At the time, the comparison counted 54 targeted artifact types. The 59 live inventory datasets are counted separately.

## Unsigned executables { #unsigned-executables }

| Configuration | Time | Time change | Length (GiB) | On disk (GiB) | Disk change (GiB) | Complete / runs |
|---|---:|---:|---:|---:|---:|---:|
| Default on C | 1m 06s | 0s | 7.60 | 5.10 | 0.00 | 7/7 |
| Unsigned EXEs | 1m 33s | +27s | 9.49 | 7.24 | +2.14 | 1/1 |
| Unsigned EXEs under Users | 1m 17s | +11s | 8.89 | 6.59 | +1.49 | 1/1 |
| Unsigned EXEs in Windows Temp and Public | 1m 06s | 0s | 7.62 | 5.09 | −0.01 | 2/2 |
| High entropy | 3m 20s | +2m 14s | 7.53 | 5.22 | +0.12 | 1/1 |
| Both EXE and entropy checks | 3m 30s | +2m 24s | 9.89 | 7.53 | +2.44 | 1/1 |

The signature check separates unsigned candidates from files whose signatures need review. It counts paths, so two copies can have the same hash. The **Added** column excludes files already selected.

| Scope | Inspected | Candidates | Review | Already selected | Added | Added bytes | Distinct hashes |
|---|---:|---:|---:|---:|---:|---:|---:|
| Unsigned EXEs | 6,293 | 606 | 0 | 39 | 567 | 2.24 GiB | 153 |
| Unsigned EXEs under Users | 597 | 522 | 0 | 1 | 521 | 1.53 GiB | 93 |
| Unsigned EXEs in Windows Temp and Public | 1 | 0 | 0 | 0 | 0 | 0 B | 0 |
| Both EXE and entropy checks | 6,293 | 606 | 0 | 39 | 567 | 2.24 GiB | 153 |

Use `UnsignedPESummary.json` for additional bytes. A change in total output size also includes log growth, sparse allocation and other live changes. In `UnsignedPE.csv`, group by `SHA256` and check `AlreadyPlanned`. A true `HashMatchesAnalysis` means the bytes read for acquisition matched the scan. Check the manifest status and verify that the saved file is still readable. This VM had developer tools and multiple copies of executables. Neither a missing signature nor high entropy proves that a file is malicious.

To limit storage, try one of these [signature scan scopes](../commands/collect.md#collect-unsigned-exe-files) on a fresh destination. Narrowing the search can miss files elsewhere.

```powershell
.\kumade.exe collect -w -D C: -u -o E:\Evidence
.\kumade.exe collect -w -D C: -u --unsigned-pe-pattern 'Users/**/*.exe' -o E:\Evidence
.\kumade.exe collect -w -D C: -u --unsigned-pe-pattern 'Windows/Temp/**/*.exe' --unsigned-pe-pattern 'Users/Public/**/*.exe' -o E:\Evidence
```

The entropy scan (`-e`) inspected 35,286 PE files at the default threshold of 7.2 bits per byte in executable sections. It selected 39 additional files (134.7 MiB). It also examines DLLs and other PE extensions. The signature scan (`-u`) is restricted to executables ending in `.exe`.

## YARA process and file scans { #yara-scans }

| Configuration | Time | Time change | Length (GiB) | On disk (GiB) | Disk change (GiB) | Complete / runs |
|---|---:|---:|---:|---:|---:|---:|
| Default on C | 1m 06s | 0s | 7.60 | 5.10 | 0.00 | 7/7 |
| YARA processes, Core | 1m 37s | +31s | 7.57 | 5.07 | −0.03 | 0/2 |
| YARA processes, Extended | 1m 43s | +37s | 7.57 | 5.08 | −0.02 | 0/2 |
| YARA processes, Full | 2m 05s | +59s | 7.62 | 5.08 | −0.02 | 0/2 |

The [process scan](../commands/scan-processes.md) (`-p`) reads running processes. These rows use the same YARA Forge release, dated 13 December 2026. We loaded local ZIPs with two scan workers. Each count is the range observed across repetitions.

| Pack | Rules | Warnings | Processes | Scanned | Incomplete | Skipped | Matches |
|---|---:|---:|---:|---:|---:|---:|---:|
| Core | 5,089 | 18 | 152–155 | 133–135 | 18–19 | 1 | 0 |
| Extended | 10,868 | 130 | 154–157 | 133–135 | 20–21 | 1 | 0 |
| Full | 11,873 | 135 | 153–156 | 132–134 | 20–21 | 1 | 1–2 |

Warnings came from the rule compiler. A process can exit during the scan, and Windows can deny access to its memory. Read `YaraScan/YaraProcesses.csv` for individual outcomes. Zero matches cannot rule out compromise, especially when reads were incomplete. The Full pack produced one or two matches per process scan here. A match identifies content in memory. It cannot establish that the process executed that content.

### File scanning in the drivers directory { #file-scan }

We ran [`scan-files`](../commands/scan-files.md) separately 9 times on a fixed Windows directory. Each scan read the same **460 files (97.2 MiB)**, confirmed by matching relative paths, lengths and SHA-256 hashes across runs. These timings include rule compilation and report creation. No matched files were copied. A full drive contains a different mix of files, so these times apply only to this directory.

| Pack | Runs | Rules | Time | Range | Peak memory (MiB) | Matched files | Matches |
|---|---:|---:|---:|---:|---:|---:|---:|
| Core | 3 | 5,089 | 0.93s | 0.93s–1.13s | 114 | 0 | 0 |
| Extended | 3 | 10,868 | 2.28s | 2.28s–2.49s | 188 | 0 | 0 |
| Full | 3 | 11,873 | 2.54s | 2.54s–2.56s | 214 | 0 | 0 |

```powershell
.\kumade.exe scan-files -d C:\Windows\System32\drivers -r E:\Rules\core.zip -o E:\Reports\Drivers-Core
```

Use a new output directory for each run. The [file scan CSV](Windows-11-FileScans.csv) includes exclusions, size limits and incomplete reads. These scans are outside the collection totals.

## RAM and shadow copies { #ram-and-shadow-copies }

| Configuration | Time | Time change | Length (GiB) | On disk (GiB) | Disk change (GiB) | Complete / runs |
|---|---:|---:|---:|---:|---:|---:|
| Default on C | 1m 06s | 0s | 7.60 | 5.10 | 0.00 | 7/7 |
| RAM without paired paging files | 2m 03s | +56s | 11.55 | 9.06 | +3.97 | 1/2 |
| RAM with paging files | 2m 27s | +1m 21s | 12.72 | 10.21 | +5.11 | 2/2 |
| Compressed RAM with paging files | 2m 11s | +1m 04s | 9.87 | 7.37 | +2.28 | 2/2 |
| New VSS snapshot | 1m 36s | +30s | 7.54 | 5.05 | −0.05 | 0/2 |
| New VSS without swap or hibernation | 1m 33s | +27s | 7.61 | 5.07 | −0.03 | 0/2 |
| RAM, paging files and VSS | 2m 39s | +1m 33s | 12.78 | 10.20 | +5.10 | 0/2 |

With `-m`, the [memory provider](../memory-acquisition.md) produced a 3.99 GiB dump. Kumade also acquired `pagefile.sys` (1.12 GiB) and `swapfile.sys` (16.0 MiB) alongside RAM. The RAM-only row disables both paired reads. Ordinary disk artifact settings still apply. The `-M` dump requires conversion [before analysis](../memory-acquisition.md#compressed-ram-dumps).

**Compression saved 2.84 GiB** on disk compared with uncompressed RAM and the same paired files. Both configurations finished twice. Their time ranges overlap, so these measurements do not establish a consistent speed advantage.

With `-S`, Windows created a new temporary snapshot. When `-S` was the only extra option, VSS omitted `swapfile.sys`. The snapshot-only runs also reported 10–11 metadata changes. Review the manifest even when the stored bytes pass verification. These tests cover newly created snapshots only. We did not benchmark historical snapshots (`--vss-snapshots`).

### Same-volume writes and snapshot history { #snapshot-history }

**Use a separate drive for output and staging.** The VM started with no shadow copies. Windows created one between test runs. During `c1-e01` the count fell from one to zero. The System log recorded `Volsnap` event `33`, which reported that Windows had deleted the oldest copy to stay within the shadow storage limit. The limit was 5.09 GiB even though the drive had over 180 GiB free.

This run did not request a new snapshot. Repeated writes to the source drive likely contributed to storage pressure, but the event does not identify which writes filled the quota. Check `ShadowCopiesBefore` and `ShadowCopiesAfter` in the [runs CSV](Windows-11-Runs.csv). Microsoft explains [how VSS tracks changed blocks and removes older copies](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service).

## Output formats and combinations { #output-formats }

| Configuration | Time | Time change | Length (GiB) | On disk (GiB) | Disk change (GiB) | Complete / runs |
|---|---:|---:|---:|---:|---:|---:|
| Default on C | 1m 06s | 0s | 7.60 | 5.10 | 0.00 | 7/7 |
| ZIP | 2m 57s | +1m 51s | 2.17 | 2.17 | −2.93 | 0/2 |
| VHDX | 1m 31s | +25s | 5.25 | 5.25 | +0.15 | 0/2 |
| E01 | 3m 02s | +1m 55s | 2.31 | 2.31 | −2.79 | 0/4 |
| VHDX with RAM and VSS | 3m 07s | +2m 01s | 9.59 | 9.59 | +4.49 | 0/2 |
| VHDX, RAM, VSS, entropy, unsigned EXEs and process YARA Full | 12m 22s | +11m 16s | 11.76 | 11.76 | +6.67 | 0/1 |

The [ZIP](../output/zip.md), VHDX and E01 rows each package a **triage collection**. Their size does not predict the cost of imaging an entire partition with `forensic-copy`. The combined VHDX test used RAM capture, a new snapshot, entropy and unsigned EXE checks, and the Full YARA pack for process memory. [One file could not be retained](#verification).

## SFTP delivery { #remote-transfer }

| SFTP configuration | Sender | Readback | Verified total | Receiver disk (GiB) | Complete / runs |
|---|---:|---:|---:|---:|---:|
| SFTP with defaults | 2m 51s | 12s | 3m 03s | 2.60 | 0/2 |
| SFTP without persistence hunting | 2m 46s | 12s | 2m 58s | 2.56 | 0/1 |
| SFTP with RAM and VSS | 3m 56s | 20s | 4m 07s | 5.12 | 0/2 |

The Windows collector sent evidence to a [Linux ARM64 receiver](../SFTP-Receiver.md) on a private virtual LAN. Sender time includes reading, compression and upload. The receiver reads its files back and checks payload hashes. **Verified total** measures wall time from starting collection to the later of sender exit and verified receipt. Receiver readback can overlap the last part of the sender run, so do not add the two columns. Receiver disk usage includes compressed objects and delivery records. The collector still needs staging space for RAM. With RAM and VSS, its free disk space dropped by up to 6.14 GiB.

## CPU, memory and free space { #resources }

**CPU** is median processor time across all collector threads. It can exceed wall time. **Peak memory** is the highest collector working set observed. **Free space used** is the largest observed drop in free space on the Windows volume during a run. It includes other Windows writes and temporary files. Leave room for both the collection and staging.

| Configuration | Time range | CPU | Peak memory (MiB) | Free space used (GiB) |
|---|---:|---:|---:|---:|
| Default on C | 1m 03s–1m 08s | 49s | 513 | 5.22 |
| Skip live inventory | 49s–55s | 58s | 462 | 5.09 |
| Skip persistence hunting | 56s–1m 02s | 43s | 55 | 5.03 |
| Skip live inventory and persistence | 35s–40s | 41s | 55 | 5.03 |
| Persistence files at Medium or higher | 1m 05s–1m 27s | 1m 01s | 514 | 5.09 |
| Live inventory in JSONL | 1m 05s–1m 06s | 49s | 477 | 5.10 |
| One copy worker | 1m 56s–2m 14s | 51s | 469 | 5.10 |
| Two copy workers | 1m 13s–1m 19s | 48s | 491 | 5.11 |
| Eight copy workers | 59s–1m 02s | 50s | 533 | 5.11 |
| Unsigned EXEs | 1m 33s | 1m 25s | 469 | 6.82 |
| Unsigned EXEs under Users | 1m 17s | 1m 07s | 449 | 6.59 |
| Unsigned EXEs in Windows Temp and Public | 1m 04s–1m 08s | 48s | 515 | 5.10 |
| High entropy | 3m 20s | 5m 49s | 473 | 5.23 |
| Both EXE and entropy checks | 3m 30s | 6m 15s | 481 | 7.53 |
| YARA processes, Core | 1m 37s | 1m 40s | 506 | 5.11 |
| YARA processes, Extended | 1m 42s–1m 45s | 2m 03s | 464 | 5.09 |
| YARA processes, Full | 1m 48s–2m 22s | 2m 37s | 496 | 5.10 |
| RAM without paired paging files | 2m 02s–2m 03s | 1m 33s | 513 | 9.08 |
| RAM with paging files | 2m 11s–2m 43s | 2m 01s | 516 | 10.24 |
| Compressed RAM with paging files | 2m 05s–2m 16s | 1m 38s | 509 | 7.53 |
| New VSS snapshot | 1m 33s–1m 40s | 51s | 509 | 5.58 |
| New VSS without swap or hibernation | 1m 33s | 48s | 514 | 5.63 |
| RAM, paging files and VSS | 2m 37s–2m 42s | 1m 46s | 499 | 10.76 |
| ZIP | 2m 49s–3m 06s | 2m 07s | 523 | 2.37 |
| VHDX | 1m 25s–1m 37s | 58s | 527 | 5.41 |
| E01 | 3m 00s–3m 54s | 3m 14s | 526 | 7.77 |
| VHDX with RAM and VSS | 3m 07s | 1m 56s | 540 | 14.98 |
| VHDX, RAM, VSS, entropy, unsigned EXEs and process YARA Full | 12m 22s | 9m 13s | 448 | 17.22 |
| SFTP with defaults | 2m 35s–3m 07s | 1m 10s | 506 | 0.70 |
| SFTP without persistence hunting | 2m 46s | 59s | 69 | 0.70 |
| SFTP with RAM and VSS | 3m 47s–4m 05s | 2m 24s | 526 | 6.14 |
| Plan only | 1s | 1s | 41 | 0.00 |
| Plan with EXE checks | 26s | 25s | 62 | 0.01 |

## Coverage and verification { #verification }

**One VHDX failed the built-in check.** During the `-m -S -e -u -p` run with Full rules, Microsoft Defender quarantined a collected executable. Kumade marked that file as failed and returned `3`. On the read-only remount, `verify` returned `2` because a listed path no longer existed. An independent check matched the lengths and SHA-256 hashes of all 7,507 remaining payloads. We retained the failed check in the results. Kumade also reported 62 metadata errors, including differences when reading back security descriptors. Keep endpoint protection enabled and review security-product logs alongside the manifest.

**Coverage** describes what Kumade could collect. **Integrity** describes what was successfully stored. Read `Summary.json`, `DiscoveryIssues.csv` and the per-file manifest to understand a partial collection. A verified hash alone says nothing about records that were missed or the contents of changing files.

| Configuration | Partial runs | Discovery errors | Partial files | Failed files | Metadata errors | Storage check failures |
|---|---:|---:|---:|---:|---:|---:|
| Live inventory in JSONL | 1/2 | 0 | 0 | 0–1 | 0 | 0 |
| YARA processes, Core | 2/2 | 0 | 0 | 0 | 0 | 0 |
| YARA processes, Extended | 2/2 | 0 | 0 | 0–7 | 0 | 0 |
| YARA processes, Full | 2/2 | 0 | 0 | 0 | 0 | 0 |
| RAM without paired paging files | 1/2 | 0 | 0 | 0–1 | 0 | 0 |
| New VSS snapshot | 2/2 | 0 | 10–11 | 1 | 0 | 0 |
| New VSS without swap or hibernation | 2/2 | 0 | 11–12 | 0 | 0 | 0 |
| RAM, paging files and VSS | 2/2 | 0 | 8–12 | 0 | 0 | 0 |
| ZIP | 2/2 | 4 | 0 | 0 | 0 | 0 |
| VHDX | 2/2 | 4 | 0 | 0 | 0 | 0 |
| E01 | 4/4 | 4–5 | 0 | 0 | 0 | 0 |
| VHDX with RAM and VSS | 2/2 | 2 | 16–25 | 0 | 0 | 0 |
| VHDX, RAM, VSS, entropy, unsigned EXEs and process YARA Full | 1/1 | 2 | 14 | 1 | 62 | 1 |
| SFTP with defaults | 2/2 | 4 | 0 | 0 | 0 | 0 |
| SFTP without persistence hunting | 1/1 | 2 | 0 | 0 | 0 | 0 |
| SFTP with RAM and VSS | 2/2 | 2 | 8–10 | 0 | 0 | 0 |

**One E01 run lacked persistence results.** During `b1-e01`, Windows reported a sharing violation on the hunt's working directory. Kumade reported zero checks and no persistence files added. The run took 3m 03s and remains in the table. The E01 segment hashes matched and an independent read of the collection summary matched the sidecar report. The verified archive still lacks that evidence. Filter `PersistenceHuntFailed` in the scan counts before comparing runs.

The two additional E01 runs each took **3m 00s** to the nearest second. Both completed the hunt and selected 33 extra files. The timing table includes all four E01 runs.

**Why four discovery errors?** In both default SFTP runs, two paths produced two reports each. Windows denied enumeration of alternate data streams on a Defender cache file, and held `swapfile.sys` open. Kumade inventoried streams during planning and repeated the check after persistence hunting. In a control run with `-P`, each path appeared only once. The two underlying access problems remained. We also saw these four entries in the ZIP, VHDX and E01 repeats. In the E01 repeat the hunt failure was a fifth entry. Both SFTP runs with RAM and VSS reported the Defender cache problem twice. All five SFTP transfers passed receiver verification. Group `DiscoveryIssues.csv` by source, path and reason. The run data includes `DistinctDiscoveryProblems` where we could check every row.

Some live collections reported missing Windows Update trace or SRUM transaction logs between discovery and copying. In one run with only RAM capture added, the collector could no longer find a Windows Update log at copy time. Its RAM file passed verification. Check `MissingNTFSObjectsReported` and `VSSExcludedFiles` in the run data for these different causes. A file count of zero in the failure columns can accompany a partial process scan.

Verification depended on the format.

- **Directory and VHDX** — Ran `verify` on the saved collection. Mounted VHDX read-only for this check.
- **ZIP** — Read the archive again and compared payload lengths and SHA-256 hashes with the manifest.
- **E01** — Checked Kumade's verified E01 report and independently matched the size and SHA-256 of every segment.
- **SFTP** — Checked the delivery hash reported by the sender against the verified receiver receipt and delivery descriptor. The receiver re-read the objects and checked their payload hashes.
- **RAM** — Checked the acquisition result and verification status of each requested companion file. Live reads can change while collection is in progress.

## Reproduce the comparisons { #reproduce-the-comparisons }

Start an elevated terminal with the native Windows build. These examples write to a separate destination. Replace the paths and the local rule ZIP names with your own. Add one row of options at a time to the default command.

```powershell
.\kumade.exe collect-test -w -D C: -o E:\Plans
.\kumade.exe collect -w -D C: -o E:\Evidence
.\kumade.exe collect -w -D C: -m --dumpit E:\Tools\DumpIt -S -x E:\Evidence
```

For ZIP, VHDX and E01, **replace** the output switch `-o` with `-z`, `-x` or `-E`. The memory runs specify `--dumpit`. For the network rows, use the [SFTP settings](../SFTP.md) in place of local output. Empty cells in the CSV files indicate that a measurement was unavailable or did not apply.

| Configuration | Arguments | CSV identifier |
|---|---|---|
| Default on C | — | `default` |
| Skip live inventory | `-L` | `no-live` |
| Skip persistence hunting | `-P` | `no-persistence` |
| Skip live inventory and persistence | `-L -P` | `standard-disk` |
| Persistence files at Medium or higher | `--persistence-min-severity medium` | `medium` |
| Live inventory in JSONL | `--live-info-format jsonl` | `jsonl` |
| One copy worker | `-T 1` | `single` |
| Two copy workers | `-T 2` | `two` |
| Eight copy workers | `-T 8` | `eight` |
| Unsigned EXEs | `-u` | `unsigned` |
| Unsigned EXEs under Users | `-u --unsigned-pe-pattern 'Users/**/*.exe'` | `unsigned-users` |
| Unsigned EXEs in Windows Temp and Public | `-u --unsigned-pe-pattern 'Windows/Temp/**/*.exe' --unsigned-pe-pattern 'Users/Public/**/*.exe'` | `unsigned-hot` |
| High entropy | `-e` | `entropy` |
| Both EXE and entropy checks | `-u -e` | `unsigned-entropy` |
| YARA processes, Core | `-p -r core.zip` | `process-core` |
| YARA processes, Extended | `-p -r extended.zip` | `process-extended` |
| YARA processes, Full | `-p -r full.zip` | `process-full` |
| RAM without paired paging files | `-m --no-memory-pagefile --no-memory-swapfile` | `ram-only` |
| RAM with paging files | `-m` | `ram` |
| Compressed RAM with paging files | `-m -M` | `compressed-ram` |
| New VSS snapshot | `-S` | `snapshot` |
| New VSS without swap or hibernation | `-S --no-swapfile --no-hibernation` | `snapshot-nopaging` |
| RAM, paging files and VSS | `-m -S` | `vss-paired` |
| ZIP | `-z` | `zip` |
| VHDX | `-x` | `vhdx` |
| E01 | `-E` | `e01` |
| VHDX with RAM and VSS | `-m -S -x` | `traditional` |
| VHDX, RAM, VSS, entropy, unsigned EXEs and process YARA Full | `-m -S -e -u -p -r full.zip -x` | `combined` |
| SFTP with defaults | — | `sftp-default` |
| SFTP without persistence hunting | `-P` | `sftp-no-persistence` |
| SFTP with RAM and VSS | `-m -S` | `sftp-traditional` |

## Measurement method { #measurement-method }

We started with a planning pass and a warm-up collection. The tables exclude both. We then ran one collection at a time without rebooting, clearing the disk cache or changing the rule packs. The 7 default runs took 1m 03s–1m 08s. Counts in the scan tables are observed ranges. A single run can vary substantially with disk activity and cache state. For repeated runs we report median times and sizes unless marked as ranges or maxima. For two runs, the median is the mean of the two observations.

After [Defender intervened](#verification), we did not repeat the whole-drive unsigned EXE or entropy scans. Each of those rows is one observation. The separate YARA file tests covered only the drivers directory.

The timer covered collector launch through process exit, including normal verification and packaging. Additional checks and cleanup ran outside that interval. Windows samples were taken every 400 ms and receiver samples every 200 ms. The collector metrics exclude child processes such as DumpIt. A short peak can fall between samples.

The lab used `-X` with local output on the system drive. This changes the source, including the NTFS journal. We checked each result and removed the test output before the next run. The one failed verification is documented above. Use separate storage for real incidents. Sparse NTFS files can have large logical lengths. The allocation figures sum file allocations and exclude directory overhead. Plan space for [staging and verification](../memory-acquisition.md#staging-containers-and-remote-delivery).

We also ran 3 [previews](../commands/collect-test.md). Creating the plan alone took **1s** on this VM. With `-u` it took **26s**. The signature preview read executables and checked catalogs without copying the candidates. These runs are excluded from the 63 collections.

The first `collect-test -u` estimated 568 additional paths. In the first `collect -u` run, 567 paths were added. Both found 606 candidates. The plan already covered 38 of them during preview and 39 during collection. A preview is an estimate on a live system.
