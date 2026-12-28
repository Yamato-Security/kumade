# Benchmarks { #benchmarks }

**[Background collection on Windows 11](background-collection.md)** · In a separate test on 28 December 2026, the updated `-b` reduced average CPU across the VM from **54.7% to 36.8%**. Collection took **1m 32s** instead of **56s**. [Explore the interactive report](windows-11-priority.html){ target="_blank" rel="noopener" }.

## Collection options and output size { #what-was-measured }

**2026-12-15** · Windows 11 Pro ARM64 · 4 vCPUs · 4 GiB RAM · Kumade [`4158bae`](https://github.com/Yamato-Security/kumade/commit/4158bae06588e29a751343cee34131aaa2fa1e78)

The median of 7 default collections on `C:` was **1m 06s**. The files totaled **7.60 GiB** and used **5.10 GiB on NTFS**. Sparse files account for much of the difference.

The collection with EXE signature checks (`-u`) took **1m 33s**. The scan selected **567 extra files** (2.24 GiB) after removing paths already in the plan. [See how a narrower scan changes the result](windows-11.md#unsigned-executables).

We ran **63 collections**. Each row shows a single measurement or the median of repeated runs. The last column shows complete runs divided by total runs. Storage checks passed for 62. Read about the [verification exception](windows-11.md#verification) before comparing formats.

<div class="km-bench" markdown>

| Configuration | Time | On disk (GiB) | Complete / runs |
|---|---:|---:|---:|
| [Default on C](windows-11.md#default-collection) | 1m 06s<span class="km-bar" aria-hidden="true" style="--width: 28.1%"></span> | 5.10<span class="km-bar" aria-hidden="true" style="--width: 49.9%"></span> | 7/7 |
| [Skip live inventory and persistence](windows-11.md#default-collection) | 37s<span class="km-bar" aria-hidden="true" style="--width: 15.8%"></span> | 5.00<span class="km-bar" aria-hidden="true" style="--width: 49.0%"></span> | 2/2 |
| [Unsigned EXEs](windows-11.md#unsigned-executables) | 1m 33s<span class="km-bar" aria-hidden="true" style="--width: 39.6%"></span> | 7.24<span class="km-bar" aria-hidden="true" style="--width: 70.9%"></span> | 1/1 |
| [Unsigned EXEs under Users](windows-11.md#unsigned-executables) | 1m 17s<span class="km-bar" aria-hidden="true" style="--width: 32.7%"></span> | 6.59<span class="km-bar" aria-hidden="true" style="--width: 64.6%"></span> | 1/1 |
| [High entropy](windows-11.md#unsigned-executables) | 3m 20s<span class="km-bar" aria-hidden="true" style="--width: 85.0%"></span> | 5.22<span class="km-bar" aria-hidden="true" style="--width: 51.1%"></span> | 1/1 |
| [Both EXE and entropy checks](windows-11.md#unsigned-executables) | 3m 30s<span class="km-bar" aria-hidden="true" style="--width: 89.1%"></span> | 7.53<span class="km-bar" aria-hidden="true" style="--width: 73.8%"></span> | 1/1 |
| [YARA processes, Core](windows-11.md#yara-scans) | 1m 37s<span class="km-bar" aria-hidden="true" style="--width: 41.1%"></span> | 5.07<span class="km-bar" aria-hidden="true" style="--width: 49.6%"></span> | 0/2 |
| [RAM with paging files](windows-11.md#ram-and-shadow-copies) | 2m 27s<span class="km-bar" aria-hidden="true" style="--width: 62.4%"></span> | 10.21<span class="km-bar" aria-hidden="true" style="--width: 100.0%"></span> | 2/2 |
| [Compressed RAM with paging files](windows-11.md#ram-and-shadow-copies) | 2m 11s<span class="km-bar" aria-hidden="true" style="--width: 55.4%"></span> | 7.37<span class="km-bar" aria-hidden="true" style="--width: 72.2%"></span> | 2/2 |
| [New VSS snapshot](windows-11.md#ram-and-shadow-copies) | 1m 36s<span class="km-bar" aria-hidden="true" style="--width: 40.9%"></span> | 5.05<span class="km-bar" aria-hidden="true" style="--width: 49.4%"></span> | 0/2 |
| [VHDX](windows-11.md#output-formats) | 1m 31s<span class="km-bar" aria-hidden="true" style="--width: 38.6%"></span> | 5.25<span class="km-bar" aria-hidden="true" style="--width: 51.4%"></span> | 0/2 |
| [ZIP](windows-11.md#output-formats) | 2m 57s<span class="km-bar" aria-hidden="true" style="--width: 75.3%"></span> | 2.17<span class="km-bar" aria-hidden="true" style="--width: 21.2%"></span> | 0/2 |
| [E01](windows-11.md#output-formats) | 3m 02s<span class="km-bar" aria-hidden="true" style="--width: 77.1%"></span> | 2.31<span class="km-bar" aria-hidden="true" style="--width: 22.6%"></span> | 0/4 |
| [SFTP with defaults](windows-11.md#remote-transfer) | 2m 51s<span class="km-bar" aria-hidden="true" style="--width: 72.5%"></span> | 2.60<span class="km-bar" aria-hidden="true" style="--width: 25.5%"></span> | 0/2 |
| [SFTP with RAM and VSS](windows-11.md#remote-transfer) | 3m 56s<span class="km-bar" aria-hidden="true" style="--width: 100.0%"></span> | 5.12<span class="km-bar" aria-hidden="true" style="--width: 50.2%"></span> | 0/2 |

</div>

Each bar starts at zero and uses the largest value in its column as the maximum. Select a configuration to see what the run covered. For SFTP, time ends at sender exit and disk usage is measured on the receiver. Use [verified delivery times](windows-11.md#remote-transfer) for end-to-end planning.

**[All configurations, command options, coverage gaps and resource use](windows-11.md)**

## Download the measurements { #download-the-measurements }

[Summary CSV](Windows-11-Summary.csv) · [Individual runs CSV](Windows-11-Runs.csv) · [Scan counts CSV](Windows-11-Scans.csv) · [Test environment JSON](Windows-11-Environment.json) · [File scan CSV](Windows-11-FileScans.csv)

## How to interpret the numbers { #how-to-interpret-the-numbers }

- These tests used one warm development VM. Application mix, background writes, security software, disk speed and available RAM all affect the results.
- The output and temporary files shared the system volume in this lab. Use separate storage in an investigation. [Plan space for temporary files](windows-11.md#resources) as well as the final result.
- Combined scans can select overlapping paths. Use measured combinations instead of adding the individual scan times or sizes.
- Only Kumade was timed. The [collector comparison](../tool-comparison.md) covers feature support.

## How much longer does low priority take? { #background-acquisition }

On the [Windows x64 runner](https://github.com/Yamato-Security/kumade/actions/runs/52198938067/job/161415995888), collecting 512 MiB with `-b` took **22.718 s** at the median, compared with **5.587 s** at normal priority with four workers. The two-worker control took 5.784 s, so most of the added time on this host came from the change in scheduling. For quiet, unattended collection at the original priority, use `-w -q` and capture stdout for any remote receipts.

Use [low priority](../collection-wizard.md#low-priority) when the server needs to stay responsive and the collection can wait. For time-sensitive evidence, weigh that delay against the risk of missing changes on the live system.

These measurements are separate from the Windows 11 tests above. A normal two-worker run isolates the effect of reducing concurrency. The last column shows the change in median time relative to four workers on the same host.

| Test host | Normal, 4 workers | Normal, 2 workers | Low priority, 2 workers | Change |
|---|---:|---:|---:|---:|
| Windows Server 2025 x64, 4 logical CPUs | 5.587 s | 5.784 s | 22.718 s | +306.6% |
| Linux ARM64 VM, 8 logical CPUs | 0.255 s | 0.419 s | 0.436 s | +71.2% |

With both Kumade and a competing CPU-bound task pinned to one Linux vCPU, a separate 128 MiB test took 0.499 s with four normal workers, 0.588 s with two normal workers and 1.059 s with `-b`. The competing task's median CPU share rose from 68% to 73% to 84%, respectively. Storage, competing work and the host scheduler can all change these results.

**Method.** On 28 December 2026 we timed offline directory collection of 256 synthetic files of 2 MiB each on the same temporary volume. Each mode ran once to warm the cache, then six times in balanced order. The timer included collection and sealing. After each run, the script compared every file hash to the source and ran `verify` separately. [Download the 36 timed runs](Acquisition-Priority.csv).

To repeat the 512 MiB test on a test machine, allow at least 1,088 MiB of temporary space in addition to the build. From the repository root, run these commands on Windows. On Linux, omit the `.exe` suffix.

```powershell
cargo build --locked --release --bin kumade
python scripts/benchmark_priority.py --binary target/release/kumade.exe
```

[Validation history](../testing.md)
