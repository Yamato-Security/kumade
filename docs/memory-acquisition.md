# Physical RAM acquisition with DumpIt

Use `collect --memory` (`-m`) on an elevated **live Windows** machine to acquire
RAM before live-response queries, VSS creation, container setup and disk acquisition.
It is off by default. The wizard also offers RAM capture, showing the approximate
physical RAM size. Planning and wizard size estimation read metadata before capture;
this is not an atomic machine snapshot.

Default disk collection includes the existing `hiberfil.sys`, `Windows/MEMORY.DMP`, and
`Windows/Minidump/` files when present. These contain earlier states and are
acquired in the disk phase even without `-m`. Artifact and volume selections still apply.
See [hibernation acquisition](hibernation-acquisition.md) for VSS exclusions.

## Supply the vendor tool separately

Obtain an authorized copy of [Magnet DumpIt](https://www.magnetforensics.com/resources/magnet-dumpit-for-windows/).
Kumade does **not** bundle, download or relicense its executable or driver. Comply
with the vendor's license. Supported toolkit layout:

```text
Comae-Toolkit/
  ARM64/DumpIt.exe
  x64/DumpIt.exe
  x86/DumpIt.exe
```

Pass that directory with `--dumpit`, or place the same three architecture
directories in `tools/DumpIt/` beside `kumade.exe`. An explicit executable path
also works. Kumade selects and checks the **native Windows** architecture, not the
architecture of an emulated collector. It never searches the current directory or PATH.

The initial trusted hashes are the supplied 2023-01-17 release:

| Architecture | DumpIt.exe SHA-256 |
|---|---|
| ARM64 | `13bca00d0042748780b761fb93768754dfd96f48944e6cec75618cad93b3b5d5` |
| x64 | `6a484c1db7718949c7027abde97e164c7e7e4e4214e3e29fe48ac4364c0cd23c` |
| x86 | `f4f353821178bdaf3e29b49db6e6d80c543081ac7a4312e5fdb5583b96815839` |

For another release, independently verify its authenticity and SHA-256, then
pass `--dumpit-sha256 <64-hex-characters>` together with `--dumpit`. Do not use a
hash from an untrusted copy as evidence of that copy's authenticity. Kumade holds
the checked executable open without write/delete sharing while it runs.

```powershell
.\kumade.exe collect -o E:\Evidence --memory --dumpit E:\Tools\Comae-Toolkit --no-wizard
```

With `-m`, DumpIt writes the live RAM image. Once it starts producing payload,
Kumade starts separate workers for active paging files and for `swapfile.sys` on the running
Windows volume. This includes active pagefiles on other volumes and at custom paths.
The swap worker uses the system volume even when Windows omits the swapfile from its active-pagefile list.
A single large pagefile cannot delay the start of the swapfile read.
Read intervals may overlap without matching exactly. Windows can change bytes during any of these reads.

| RAM acquisition options | Companion files |
|---|---|
| `-m` | Active pagefiles and the Windows swapfile, when present |
| `-m --no-memory-pagefile` | Swapfile only |
| `-m --no-memory-swapfile` | Active pagefiles only |
| `-m --no-memory-pagefile --no-memory-swapfile` | Neither |

Active pagefiles are captured alongside DumpIt with `-m`. Either `--no-memory-pagefile` or its alias `--no-pagefile` skips them. The disk plan includes `swapfile.sys` by default. Use `--no-memory-swapfile` to skip its RAM-phase copy, or `--no-swapfile` to skip both phases.
Kumade deduplicates a paired payload against the same live disk source. Historical snapshots are separate sources.
Offline `--source` requests never acquire the analyst computer's RAM.

## Output, verification and failures

The owned collection contains:

- `Memory/Memory.dmp`: uncompressed Microsoft full-memory dump, including retained
  partial bytes if the tool failed after creating the file. Check the manifest status.
  With `--memory-compress`, this is `Memory/Memory.zdmp` instead (see
  [compressed RAM dumps](#compressed-ram-dumps)).
- `Memory/Swapfile.sys`: the Windows OS-volume swapfile when present and enabled.
- `Memory/Pagefile0.sys`, `Pagefile1.sys`, …: active pagefiles, when present.
  `Memory/Pagefiles.json` covers both kinds of companion and records each original source path, read time bounds,
  size, status and SHA-256. Numbering is acquisition order, **not a verified Windows
  pagefile index**. Discovery/copy failures are explicit failed manifest records;
  an absent swapfile has a `NotPresent` entry.
- `Memory/Acquisition.json`: UTC start/end, provider hash, exit code when available,
  dump-layout check, acquisition record and limitations.
- `Memory/DumpIt-stdout.txt` and `DumpIt-stderr.txt`: provider diagnostics, up to
  256 KiB per stream. Output beyond that limit is drained and discarded.
- First `Manifest.jsonl` / `Manifest.csv` row: `windows.memory`, with captured bytes,
  SHA-256, status, path and acquisition time bounds. `Coverage.csv` reflects that result.

Kumade requests `/QUIET /TYPE DMP /NOCOMPRESS /NOLYTICS /NOJSON /OUTPUT <file>`,
or `/COMPRESS` instead of `/NOCOMPRESS` with `--memory-compress`. Without either
flag, DumpIt would compress on machines with more than 32 GB of RAM, so Kumade
always passes one. Usage analytics and vendor JSON sidecars are disabled. A successful task requires
exit success, a native-architecture full-dump header, ordered nonoverlapping
physical-memory runs, matching declared page counts, matching required/file
lengths and stored-byte SHA-256 verification. These structural checks do not prove
that every live page is coherent, accessible or usable by a particular memory analyzer.

The default deadline is 1,800 seconds; change it with `--memory-timeout <seconds>`.
Kumade monitors destination free space during capture and terminates its owned
process job on timeout/reserve exhaustion. A system call or driver operation can
still stall; stopping a provider does not guarantee immediate kernel cancellation
or driver unload. Nonzero provider NtStatus and failed/truncated/unsupported dumps remain **Failed**;
reported inaccessible pages make the task **Partial**, with partial
bytes and diagnostics retained when available; other selected evidence still runs.
No fake successful memory image is created.

Driver loading changes the live machine and can be refused by Windows security,
architecture/version restrictions or a security product. Kumade does not disable
these controls or reboot the machine. Secure the destination: RAM can contain
passwords, session tokens and other sensitive data.

## Compressed RAM dumps

Add `--memory-compress` to `-m`, or answer yes to `Compress RAM dump?` in the
wizard, to save RAM as DumpIt's compressed `Memory/Memory.zdmp`. DumpIt compresses
64 KiB to 2 MiB blocks with the Windows LZNT1 algorithm and keeps a block
uncompressed when compression would not make it smaller. Unused and repetitive
memory compresses well, so the file is usually much smaller than RAM, and DumpIt
can finish sooner when the destination is slow. Space checks still budget the
full RAM size, because the compressed size is not known in advance. The progress
display shows the bytes written instead of a percentage.

During validation, Kumade calculates the stored and decompressed SHA-256 hashes in the same pass. It checks the header and the
CRC-32 of every block, decompresses each block with the same Windows function that
Comae Z2Dmp uses, and applies the full-dump checks above to the decompressed data.
Any failure makes the task **Failed**, and the stored bytes are kept. The manifest
SHA-256 covers the `.zdmp` file as stored. `Acquisition.json` records
`"Compressed": true` and a `Compression` object with the block size, the number of
blocks, the decompressed size and `DecompressedSHA256`.

Most memory analyzers, including Volatility and MemProcFS, cannot read `.zdmp`
files. Convert the file on Windows with `Z2Dmp.exe`, which comes in the same Comae
Toolkit as DumpIt, then compare the result with `DecompressedSHA256`. Z2Dmp
requires the output name to end in `.dmp`.

```powershell
E:\Tools\Comae-Toolkit\x64\Z2Dmp.exe Memory\Memory.zdmp E:\Analysis\Memory.dmp
(Get-FileHash E:\Analysis\Memory.dmp -Algorithm SHA256).Hash -eq '<DecompressedSHA256>'
```

## Staging, containers and remote delivery

DumpIt requires a seekable output file. Kumade creates a protected
`.kumade-volatile-<UUID>` staging directory beside the chosen output, or beneath
`--memory-staging-dir <DIR>`. RAM is sealed there before any live providers run.
Use external storage where possible; do not choose the source disk simply for
convenience. The initial budget is physical RAM plus active pagefile sizes, 64 MiB headroom and
`--reserve-mib`; runtime reserve checks still apply.

Directory output attempts a same-volume hard link into `Memory/Memory.dmp` (or
`Memory/Memory.zdmp`) to avoid a second RAM-sized allocation. Its capacity check reserves metadata and
remaining disk artifacts without requiring another dump-sized allocation. If the
link fails (for example across volumes or on a filesystem without hard links),
Kumade checks the full additional copy size plus the reserve before creating
the destination dump, then performs a bounded, hash-checked copy. VHDX/E01 output copies RAM into its NTFS container;
RAM contributes to capacity, largest-file and E01 staging estimates. The early
copy remains until the collection is sealed, VSS cleanup has completed and the
container is finalized/verified. Failures retain it and print its location.

SFTP plus live `--memory` **requires** an explicit `--memory-staging-dir` so a
multi-GiB local write cannot happen silently in metadata-only staging. For example,
add `--memory --dumpit E:\Tools\Comae-Toolkit --memory-staging-dir E:\RamStage`
to your existing pinned-host-key SFTP collection command. The staged dump is
streamed directly to SFTP (gzip unless `--sftp-no-compression`; a `.zdmp` is
already compressed and is sent as is), before VSS/disk
collection. It is not copied into the metadata staging tree. The remote manifest
points to `Early/Memory/Memory.dmp` (or `Memory.zdmp`), with status **Transferred** and `Verified=false`
until trusted server readback. The early upload is reused, not sent twice.
Publication failure retains the original stage. The final delivery descriptor is
published before successful-run staging cleanup; keep that descriptor's SHA-256
and run `verify-delivery` on the trusted server as described in [SFTP delivery](SFTP.md).

With S3 hybrid or full recovery, the protected workspace retains the RAM capture
and paired pagefiles. The analyst can check the published `memory` phase with
`verify-s3` before the entire case arrives. Direct S3 requires an explicit
`--memory-staging-dir` for live RAM. See [S3 modes and recovery](S3.md).

You can independently verify a completed retained early directory with
`kumade verify <early-directory>`. This verifies the early capture's sealed bytes
and recorded acquisition outcome, not completion of the entire collection.

## Format references

- [Microsoft: complete memory dumps](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/complete-memory-dump)
- [Volatility Foundation: crash-dump layer](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/layers/crash.py)
- [32-bit structure definitions](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/symbols/windows/crash.json)
- [64-bit structure definitions](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/symbols/windows/crash64.json)
- [Z2Dmp: compressed `.zdmp` layout](https://github.com/MagnetForensics/Z2Dmp)

The format documentation is a layout reference; no vendor executable, driver,
or third-party implementation source is included in Kumade.

## Analyze RAM with a matching pagefile

[MemProcFS](https://github.com/ufrisk/MemProcFS/wiki/_CommandLine) accepts a pagefile
with `-pagefile0 <file>`. For a machine with one active default paging file:

```text
MemProcFS -device Memory/Memory.dmp -pagefile0 Memory/Pagefile0.sys
```

MemProcFS also accepts the captured `Memory/Swapfile.sys`. Use `-pagefile1 Memory/Swapfile.sys` only if the source Windows system assigned it index 1.

Use the original paths in `Pagefiles.json` to identify collected inputs. For
multiple active files, verify their Windows paging-file indexes before supplying
`-pagefile1`, etc.; do not infer those indexes just from filenames or drive order.
Use the same RAM dump and analyzer settings for an A/B comparison with the pagefile
argument omitted. A pagefile can restore paged-out process memory that RAM alone
cannot provide. It may add no processes or alerts, and it is not guaranteed to
improve every image. An unrelated or stale pagefile can yield misleading data.
