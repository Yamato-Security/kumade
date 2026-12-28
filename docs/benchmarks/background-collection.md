# Background collection on Windows 11 { #background-collection }

**Average CPU use across the VM fell from 54.7% to 36.8%.** With the updated `collect -b`, gathering about 4.2 GiB took **37 seconds longer**. All 51 timed collections passed `kumade verify`.

[Open the interactive report](windows-11-priority.html){ .md-button .md-button--primary target="_blank" rel="noopener" }
[Download HTML](windows-11-priority.html){ .md-button download="Kumade-Windows-11-Priority.html" }
{: .km-cta }

[Summary CSV](Windows-11-Priority-Summary.csv){ download="Windows-11-Priority-Summary.csv" } · [All trials CSV](Windows-11-Priority-Runs.csv){ download="Windows-11-Priority-Runs.csv" }

The interactive report works offline with JavaScript enabled. Switch between CPU, resident memory and private commit to see when each collection put the most pressure on Windows.

## Same command, two builds { #same-command }

On 28 December 2026 we ran `collect -b` three times per build on a Windows 11 Pro ARM64 VM with 4 vCPUs and 32 GiB of RAM. In [`44fb5a3`](https://github.com/Yamato-Security/kumade/commit/44fb5a34ba74c27024dc685ae7532bb7a4a2722e), `-b` skipped prompts and routine output. [`1f15edf`](https://github.com/Yamato-Security/kumade/commit/1f15edf2399ac47f4ee99b17d8eb35238d6e66c1) also requested background scheduling and capped acquisition at two workers. Each column shows medians.

| Measurement | Original, 4 workers | Background, 2 workers |
|---|---:|---:|
| Collection time | 55.51 s | 92.37 s |
| Average CPU, entire VM | 54.7% | 36.8% |
| Peak CPU, entire VM, approximately 1 s | 100.0% | 83.5% |
| Average CPU, Kumade | 12.6% | 8.6% |
| Total CPU time, Kumade | 27.72 s | 31.64 s |
| Peak resident memory, Kumade | 431.7 MiB | 32.0 MiB |
| Peak private commit, Kumade | 421.1 MiB | 392.1 MiB |

Kumade’s average CPU usage fell, but it consumed **14% more CPU time** over the longer run. Windows kept fewer of Kumade’s pages in physical RAM. The memory Windows committed to the process fell by only **6.9%**. Plan memory capacity for your own system. The 32 MiB working set reflects this VM’s scheduling behavior.

!!! note "Scheduling in the tested build"
    In `1f15edf`, Windows lowered I/O and memory page priorities. Entering background mode reset the CPU priority class to `Normal`, although `Run.json` recorded `BelowNormal`. The report includes a separate test of the call order. These measurements include that behavior. Later builds enter background mode first, then set `BelowNormal` (or keep an inherited `Idle`). `Run.json` records the class that is in effect.

## Choosing a mode { #choosing-a-mode }

We also tested three settings on the **same build** (`1f15edf`). Each used the default live artifact selection. The table shows medians from three runs per setting.

| Options for `collect` | Workers | Average VM CPU | Collection time |
|---|---:|---:|---:|
| `-w -q` | 4 | 55.4%<span class="km-bar" aria-hidden="true" style="--width: 55.4%"></span> | 59s |
| `-w -q -T 2` | 2 | 50.0%<span class="km-bar" aria-hidden="true" style="--width: 50.0%"></span> | 1m 02s |
| `-b` | 2 | 37.0%<span class="km-bar" aria-hidden="true" style="--width: 37.0%"></span> | 1m 31s |

For time-sensitive evidence, `-w -q` finished fastest. Limiting workers with `-T 2` reduced peak VM CPU from 100% to 87% and added about three seconds. When keeping other applications responsive matters more, use `-b` for unattended collection. Choose [`--low-priority`](../collection-wizard.md#low-priority) to keep progress visible.

### How much CPU remained for other work? { #competing-work }

In a separate test, three normal-priority threads ran calculations while Kumade collected 256 synthetic files totaling 512 MiB. We measured how much work those threads completed per second relative to running alone.

| Collection mode | Other workload throughput | Collection time |
|---|---:|---:|
| Normal, 4 workers | 12.5%<span class="km-bar" aria-hidden="true" style="--width: 12.5%"></span> | 1.01 s |
| Normal, 2 workers | 60.8%<span class="km-bar" aria-hidden="true" style="--width: 60.8%"></span> | 1.79 s |
| Background, 2 workers | 92.9%<span class="km-bar" aria-hidden="true" style="--width: 92.9%"></span> | 6.64 s |

The other workload kept almost all of its usual throughput during background collection, but shared the VM with Kumade for longer. Application performance depends on the workload and storage.

## Test scope and data { #test-scope }

- **Live collection.** Both builds collected to a local NTFS directory with live inventory and persistence hunting enabled. We left RAM imaging, VSS, YARA, compression and network transfer off. The lab used `-X` on a single disk. Use separate output storage for an investigation.
- **Timing.** We timed launch through exit, then verified the output separately. The fixed-file tests also compared every SHA-256 hash with its source. Live files changed slightly between runs.
- **CSV groups.** `compare` covers the six before-and-after runs. `live` covers nine runs on the same build. `fixed` and `busy` cover 18 runs each with identical files, without and with competing CPU work. The trials CSV also includes six `BASE` controls with no collector.
- **CSV units.** `N4` and `N2` use normal priority with four and two workers. `B2` uses two background workers. `HostCPU` is the Windows VM average, with all four vCPUs together equal to 100%. `WSpeak` and `PrivatePeak` are in MiB.
- **Environment.** Both binaries used the same ARM64 LLVM-MinGW toolchain. The [earlier Windows 11 tests](windows-11.md) used a 4 GiB VM and a different build. See the [Windows Server and Linux benchmarks](index.md#background-acquisition) for fixed-file measurements on other systems.
