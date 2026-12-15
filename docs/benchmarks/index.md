# Benchmarks { #benchmarks }

**2026-12-15** · Windows 11 Pro ARM64 · 4 vCPUs · 4 GiB RAM · Kumade [`4158bae`](https://github.com/Yamato-Security/kumade/commit/4158bae06588e29a751343cee34131aaa2fa1e78)

The median of 7 default collections on `C:` was **1m 06s**. The files totaled **7.60 GiB** and used **5.10 GiB on NTFS**. Sparse files account for much of the difference.

The collection with EXE signature checks (`-u`) took **1m 33s**. The scan selected **567 extra files** (2.24 GiB) after removing paths already in the plan. [See how a narrower scan changes the result](windows-11.md#unsigned-executables).

## What was measured { #what-was-measured }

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

[Validation history](../testing.md)
