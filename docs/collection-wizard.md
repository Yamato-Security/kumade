# Collection wizard

A collection needs an output: `-o DIR`, or `--zip`, `--vhdx`, `--e01`, `--sftp` or `--s3`.
Once an output is given, `collect` runs the wizard. It asks which evidence and
optional features to use, shows estimated logical transfer sizes, and confirms
before snapshots, entropy analysis, process scanning or evidence output.
`collect` on its own shows help. `collect-test` remains a noninteractive planning command.
To save the answers in a Windows shortcut that collects without questions, use
[`custom-collector`](commands/custom-collector.md).

```powershell
# The wizard:
.\kumade.exe collect -o E:\Evidence

# Scripted collection: the defaults and explicit command-line options, without the wizard:
.\kumade.exe collect -w -o E:\Evidence
.\kumade.exe collect -w --vhdx E:\Evidence

# Optional process scan. The standard binary defaults to Core, bundled binaries to their embedded pack:
.\kumade.exe collect --no-wizard --scan-processes -o E:\Evidence
.\kumade.exe collect --no-wizard --scan-processes --yara-ruleset extended -o E:\Evidence
.\kumade.exe collect --no-wizard --scan-processes --yara-rules .\local.yar -o E:\Evidence
```

`-w` (`--no-wizard`) skips the questions. Unspecified features keep their defaults,
and explicit collection flags take effect. The wizard also runs when stdin is
redirected, reading the answers from it. EOF, `q`, or a declined final
confirmation exits without starting collection. Invalid yes/no and numeric
answers are reprompted. With `collect`, use `--no-wizard` or `--background` for
noninteractive SFTP authentication with `--sftp-password-stdin`.
With `-w`, Kumade prints **Collection settings** once the disk plan is ready.
RAM and volatile live inventory run first when enabled. Each selected disk category
shows the estimated bytes and number of files or streams. An enabled category
with incomplete discovery is flagged if no files could be confirmed.

| Status | Meaning |
|---|---|
| **Enabled** (green) | The feature is on or the category has planned evidence. |
| **Disabled** (red) | The effective settings or artifact selection turned it off. |
| **Skipped** (orange) | The selection has no matching files or snapshots, or the requested live feature is unavailable on offline input. |

These are plan estimates. The results summary reports acquisition outcomes. Use
`-q` with `-w` to suppress routine output.

**Choosing a scope.** Questions under the same topic are independent. For example, in **Web Browsers** you can keep history without collecting full profiles. Enter `?` for the matching IDs, options and handling guidance. Kumade still reads files in order of volatility.

For automation, use `--no-wizard` with explicit options. The new questions change the order and number of prompts. Replaying an older list of answers could select unintended data.

### Running from a script

Use `-b` (`--background`) with `collect`, `collect-test`, `forensic-copy`, `hunt-persistence`, `live-info`, `scan-files` or `scan-processes` to skip prompts and leave stdout empty. The command waits for collection
to finish. Errors and remote verification receipts go to stderr. For SFTP, pipe the
temporary password with `--sftp-password-stdin`.

If a progress viewer closes during collection, Kumade continues copying and
sealing evidence. Save stderr as well as stdout. If stdout becomes unavailable,
Kumade sends remote verification receipts to stderr. Keep the receiver console
open until you have recorded its temporary credentials.

```powershell
.\kumade.exe collect -b -o E:\Evidence 2> collection-stderr.txt
$LASTEXITCODE
```

For `collect`, exit code `0` means complete, `3` means partial and `2` means an error.

If you pipe answers into the live Windows wizard, remove the old answer to
`Full partition imaging?`. The wizard now starts with RAM capture. When RAM
capture is unavailable, the first input goes to the live system inventory question.
When you enable RAM capture, the next question is `Compress RAM dump?`, so add an answer for it.
On supported Windows hosts, provide separate answers for creating a new snapshot and reading existing snapshots.

### Case information { #case-information }

After choosing the number of workers, answer **Yes** to **Add case information?** to record who collected the evidence and why. The default is **No**. Enter a case ID, the examiner's name and one note per line. Press Enter to skip a field or finish the notes. The wizard keeps any ID and name you supplied on the command line and appends new notes after existing ones.

```powershell
.\kumade.exe collect -w -o E:\Evidence --case IR-042 --examiner "A. Sato" `
  --note "Laptop 7, reception desk" --note "Collected before restart"
```

All three fields are optional. Use up to 256 UTF-8 bytes each for `--case` and `--examiner`. Repeat `--note` up to 32 times, with up to 4,096 UTF-8 bytes per note. Use single lines without control characters. For sensitive details, prefer the wizard. Command-line arguments can appear in shell history, process inventory and event logs.

To add the case ID to a generated local folder or archive name, answer **Yes** to the naming question or pass `--case-in-name` with `--case`. For example, `HOST01_2026-12-29_09-00-00_IR-042` uses the UTC start time. Kumade encodes unsafe filename characters and limits the combined name to 220 UTF-8 bytes before adding extensions. Explicit archive filenames stay as given. The ID is visible in the name even for an encrypted ZIP. SFTP and S3 keep their existing names.

[`custom-collector`](commands/custom-collector.md) asks the same questions and saves the answers in the shortcut. See [verification](output/verification.md#case-records) for the stored fields. For scripted collection, use `-w` or `-b` instead of replaying a fixed sequence of answers.

### Low priority { #low-priority }

On a busy server, answer **Yes** to **Low priority** just before choosing the worker count. The setting applies when you confirm collection. To include discovery and the size estimate, specify `--low-priority` on the command line. This fixes the choice before the wizard opens. The custom collector offers the same option for the target computer.

For scripted wizard answers, insert an answer for **Low priority** immediately before the worker count. Skip that extra answer when passing `--low-priority`.

```powershell
# Keep the wizard and progress display
.\kumade.exe collect --low-priority -o E:\Evidence

# No prompts, progress visible, only one acquisition worker
.\kumade.exe collect -w --low-priority -T 1 -o E:\Evidence

# No prompts or stdout, up to two acquisition workers
.\kumade.exe collect -b -o E:\Evidence 2> collection-stderr.txt
```

Only `collect` and `collect-test` change scheduling with `-b`. For unattended collection at the original priority, use `-w -q`. This suppresses routine output but remote verification receipts can still go to stdout. All modes wait for completion.

Kumade caps acquisition at two workers, even with `-T 8`. A request for one stays at one. The limit applies to acquisition pools. It does not limit total process threads, external tools, CPU percentage or disk bandwidth.

- **Windows** requests [below-normal CPU priority and process background mode](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setpriorityclass) to reduce CPU, I/O and memory contention.
- **Linux** requests [nice 10](https://man7.org/linux/man-pages/man2/setpriority.2.html) and [best-effort I/O level 7](https://man7.org/linux/man-pages/man1/ionice.1.html). Existing lower priorities are preserved. The disk scheduler determines how much the I/O hint helps.
- **macOS** requests nice 10 and [throttled disk I/O](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/setiopolicy_np.3.html).

In `Kumade/Run.json`, check `LowPriorityRequested`, `AcquisitionWorkers` and `PriorityAdjustments`. The latter records the accepted CPU and I/O policies and any warnings. If the OS refuses an adjustment, Kumade also warns on stderr and continues with the worker cap. The selection, hashing and verification steps stay the same. Longer collection times can increase the window for live files to change.

[Compare collection times on Windows and Linux](benchmarks/index.md#background-acquisition) · [See CPU and memory use during Windows 11 collection](benchmarks/background-collection.md)

## Defaults

Open the [collection policy table](collection/policy.md) for the selectors in each wizard group. `-A` starts with every compatible catalogue definition selected. File and process YARA scans each have a separate yes/no question and bundle choice. Use `-Y` to skip the file-scan question.

The rows follow the order in which Kumade acquires the evidence. The swapfile,
hibernation file and existing dumps are copied together in the last disk group.
See [acquisition order](acquisition-order.md) for every step.

| Feature | Default |
|---|---|
| New physical RAM capture | Off; `--memory` requires a separately supplied DumpIt toolkit |
| [Compressed RAM dump](memory-acquisition.md#compressed-ram-dumps) (`Memory.zdmp`) | Off. Asked after RAM capture is enabled. Enable with `--memory-compress`. |
| Paging files and swapfile paired with new RAM | Both on with `-m`. Skip each independently with `--no-memory-pagefile` or `--no-memory-swapfile`. |
| Live inventory | On for live collection, with at most two query workers. The fast queries run right after RAM; the slower ones run after the hot disk artifacts. |
| New VSS snapshot | Off. Enable with `--create-vss-snapshot`. |
| Existing VSS snapshots | Off. Use `--vss-snapshots newest` for the newest snapshot per selected volume, or `--vss-snapshots all` for all of them. |
| Native/raw locked-file reads | Enabled where supported; not an optional integrity shortcut |
| Low priority | Off. Enable in the wizard or with `--low-priority`. Also enabled by `-b`. |
| Acquisition workers | Available logical CPUs, up to four by default. `-T` accepts 1–128. Low priority caps the result at two. |
| Case information | Optional. Set it with `--case`, `--examiner`, `--note` or the wizard. |
| Live process-memory YARA | Off. Enable with `-p` or `--scan-processes`. Runs after the hot disk artifacts. Defaults to two workers and the bundled ruleset, or Core for the standard binary. |
| Disk swapfile (`swapfile.sys`) | On. Disable with `--no-swapfile`. |
| Hibernation file (`hiberfil.sys`) | On. Disable with `--no-hibernation`. |
| Existing crash dump (`Windows/MEMORY.DMP`) | On. Disable with `--no-crash-dump`. |
| Existing minidumps (`Windows/Minidump`) | On. Disable with `--no-minidumps`. |
| Developer and AI tool state | On. `windows.developer` includes `.claude`, `.codex` and shell histories. These may contain chats or credentials. |
| Remote connections and SSH files | On. `windows.ssh` can include private keys under `.ssh`. This choice also covers RDP and remote support records. |
| Cloud sync metadata | On. `windows.cloudsync` covers OneDrive and Google Drive records. |
| [Additional AI assistant data](collection/ai-assistants.md) (`windows.ai`) | Off. Enable with `--ai`. Existing developer and registry selections can still collect some of these files. |
| [Additional application activity](collection/apps.md) (`windows.apps`) | Off. Use `--apps` for logs, databases, history and settings. |
| [Application content and caches](collection/apps.md) (`windows.app-content`) | Off. Use `--app-content` to add selected content independently. Preview the size before including it. |
| [Additional communication activity](collection/comms.md) (`windows.comms`) | Off. Use `--comms` for message databases, call history, logs and sensitive Signal settings. |
| [Mailboxes, attachments, recordings and chat caches](collection/comms.md) (`windows.comms-content`) | Off. Use `--comms-content` independently. Mail, collaboration and optional browser caches can overlap. The total counts each file once. |
| Outlook and Office files in `INetCache` | On by default. Use Outlook mailboxes and opened attachments for `Content.Outlook` and File and folder opening artifacts for `Content.MSO` and `Content.Word`. These choices work independently of browser caches. |
| [Browser history and download records](collection/browsers.md) | On for common browsers. Includes Firefox bookmarks and legacy WebCache databases. |
| [Additional browser activity](collection/browsers.md) (`windows.browser-activity`) | Off. Use `--browser-activity` for more browsers, sessions, settings and extension metadata. |
| [Browser caches, site storage and extensions](collection/browsers.md) (`windows.browser-content`) | Off. Use `--browser-content`. Check the estimated size before including it. |
| [Full browser profiles](collection/browsers.md) (`windows.browser-profiles`) | Off. Use `--browser-profiles` only when authorized to collect caches, cookies and saved logins. Overlapping files count once in the total. |
| [Additional server logs, audit trails and traces](collection/servers.md) (`windows.server-logs`) | Off. Add `--server-logs`. Server role artifacts and Windows event logs remain separate choices. |
| [Server settings, web files and data stores](collection/servers.md) (`windows.server-content`) | Off. Add `--server-content` only when authorized. Check the size of database files, exports and build artifacts. |
| [Software installation, updates and activity](collection/software.md) (`windows.software`) | Off. Add `--software` for installation logs, update history, package registration and settings. |
| [Software caches, Cortana data and Android user disk](collection/software.md) (`windows.software-content`) | Off. Check the size of the user disk before adding `--software-content`. |
| [AppX package trees](collection/software.md) (`windows.appx-packages`) | Off. `--appx-packages` can include private data and large files even when other groups are off. |
| [Storage metadata, package hives and sync records](collection/storage.md) (`windows.storage`) | Off. `--storage` includes the MFT mirror. |
| [Signature catalogs and kernel live dumps](collection/storage.md) (`windows.storage-content`) | Off. `--storage-content` can include sensitive memory contents. |
| [WSL filesystems and disks](collection/storage.md) (`windows.wsl`) | Off. `--wsl` can copy an entire Linux distribution. |
| [VSS backing files](collection/storage.md) (`windows.vss-store-files`) | Off. `--vss-store-files` copies existing VSS files. It does not create a snapshot. |
| [Additional security logs, scan records and application control policies](collection/security.md) (`windows.security-logs`) | Off. Use `--security-logs` to add logs, reports, security databases and policies. |
| [Additional quarantine, suspect files and security settings](collection/security.md) (`windows.security-content`) | Off. `--security-content` may include malware or private data. The default Defender selection already includes its quarantine. |
| [Network and VPN logs, device records and traces](collection/network.md) (`windows.network-logs`) | Off. `--network-logs` adds diagnostics and device activity. |
| [Network settings, VPN profiles and scanner files](collection/network.md) (`windows.network-profiles`) | Off. `--network-profiles` can include embedded secrets. The standard Network category remains independent. |
| [Pending print jobs](collection/network.md) (`windows.print-jobs`) | Off. `--print-jobs` can include complete documents. |
| [Apple MobileSync backups](collection/network.md) (`windows.mobile-backups`) | Off. `--mobile-backups` may copy large, private device backups. |
| [Remote access logs and session databases](collection/remote.md) (`windows.remote-logs`) | Off. `--remote-logs` adds connection records, agent diagnostics and selected events. |
| [Remote access settings](collection/remote.md) (`windows.remote-profiles`) | Off. `--remote-profiles` can include saved credentials. |
| [Remote session content](collection/remote.md) (`windows.remote-content`) | Off. `--remote-content` can include recordings, chats, received files and crash dumps. |
| [Remote tool programs](collection/remote.md) (`windows.remote-binaries`) | Off. `--remote-binaries` adds selected programs, installers and scripts. Treat them as untrusted. |
| [System logs](collection/logs.md) (`windows.system-logs`) | Off. `--system-logs` adds Windows and management agent text logs. |
| [System traces](collection/logs.md) (`windows.system-traces`) | Off. `--system-traces` adds existing ETW and performance traces. |
| [WER content](collection/logs.md) (`windows.wer-content`) | Off. `--wer-content` can include private memory from crashes. |
| [Account logs](collection/accounts.md) (`windows.account-logs`) | Off. `--account-logs` adds account event channels and diagnostic logs. |
| [Account profiles](collection/accounts.md) (`windows.account-profiles`) | Off. `--account-profiles` adds selected settings, profile names and aliases. |
| [Account history](collection/accounts.md) (`windows.account-history`) | Off. `--account-history` may include queries, arguments and their output. |
| [Startup files](collection/persistence.md) (`windows.startup-files`) | Off. `--startup-files` keeps startup scripts, settings and Office projects. |
| [Startup binaries](collection/persistence.md) (`windows.startup-binaries`) | Off. `--startup-binaries` adds selected program and library paths. |
| [Driver files](collection/persistence.md) (`windows.driver-files`) | Off. `--driver-files` adds driver files from the system drivers directory. |
| [WMI backups](collection/persistence.md) (`windows.wmi-backups`) | Off. `--wmi-backups` adds numbered WMI repository backups. |
| [File activity](collection/files.md) (`windows.file-activity`) | Off. `--file-activity` adds file indexes and sync client metadata. |
| [Transfer history](collection/files.md) (`windows.transfer-history`) | Off. `--transfer-history` adds transfer client records and queues. |
| [File content](collection/files.md) (`windows.file-content`) | Off. `--file-content` can include Office drafts and screenshots. |
| [Sync content](collection/files.md) (`windows.sync-content`) | Off. `--sync-content` adds local sync folders and caches. Live Windows discovery skips placeholder folders, so the estimate can be zero. |
| [Execution traces](collection/execution.md) (`windows.execution-traces`) | Off. `--execution-traces` adds usage logs, indexes, shortcuts and scheduled job definitions. |
| [Command history](collection/execution.md) (`windows.command-history`) | Off. `--command-history` adds shell histories and Git records in selected workspaces. |
| [Command output](collection/execution.md) (`windows.command-output`) | Off. `--command-output` adds transcripts, job results and selected temporary files. |
| [Clipboard](collection/execution.md) (`windows.clipboard`) | Off. `--clipboard` adds saved records and pictures without reading the live clipboard. |
| Full Thunderbird profiles (`windows.thunderbird`) | Off. Includes saved logins. Choose Yes separately or use `-a windows.thunderbird` to collect only this family from disk. |
| DPAPI keys and saved credentials (`windows.dpapi`) | Off. Enable with `-k` or `--dpapi`. |
| Full-drive PE entropy discovery | Off. Enable with `-e` or `--high-entropy`. |
| Unsigned EXE collection | Off. Enable with [`-u` or `--unsigned-pe`](commands/collect.md#collect-unsigned-exe-files). |
| File YARA scan | Off. [`--scan-files`](commands/scan-files.md) adds matching files after catalog acquisition. |
| Persistence hunt | On. [Collects the files](commands/hunt-persistence.md#collect-the-files) that persistence entries at `LOW` or above are or start. Disable with `--no-persistence-files`. |
| SHA-256 and destination readback | Local copies are checked by the collector. Remote readback uses the SFTP receiver or `verify-s3` on the analyst workstation. |
| Destination | Defaults to directory output. Windows also offers ZIP, VHDX and E01. Select SFTP or S3 with explicit connection options. |
| [Image packaging](output/zip.md#packaging-images) | After VHDX or E01, choose whether to save one ZIP. The default is No. Yes enables the encryption question. An explicit `-Z` enables both options. A ZIP needs an NTFS destination drive. Plain VHDX and E01 output also works on exFAT. |
| [ZIP encryption](output/zip.md#post-quantum-encryption) | Off by default. For ZIP output, answer Yes and provide one post-quantum age public key or its file. An explicit `--zip-recipient` locks in that key and skips the question. |

Each disk family has its own wizard choice and estimate. With an explicit `--artifact` selection, use
`--swapfile`, `--hibernation`, `--crash-dump` or `--minidumps` to add just that family.
The legacy catalog ID `windows.paging` selects all four disk families. The legacy ID
`windows.crashdumps` selects both existing dump families. Individual exclusions take precedence.
`--no-swapfile` also disables the RAM-phase swapfile copy. Active pagefiles are captured alongside RAM with `-m`; `--no-memory-pagefile` (alias `--no-pagefile`) skips them.
See [hibernation acquisition](hibernation-acquisition.md) for VSS exclusions.

Explicit feature flags become the wizard's initial answers. `--zip`, `--vhdx`, `--e01`,
`--sftp` and `--s3` fix the output mode. With directory output on Windows,
the wizard can offer VHDX, E01 or ZIP.
An explicit `-T` value is the initial worker count and can be adjusted. Offline
sources do not offer live inventory, VSS or process-memory YARA. VSS and process scanning
are also disabled in the wizard when the binary cannot support the native host
architecture. Entropy scanning
and file collection still work offline; Windows can also package offline inputs
into a container.

### Sensitive files

The built-in catalog treats `systemprofile` as a profile. **DPAPI keys and saved credentials**
defaults to No. Answer Yes, or pass `-k` (`--dpapi`), to collect the DPAPI master keys,
saved credentials, vaults and browser keys for SYSTEM and other profiles. Choose **Process execution artifacts** to collect Windows Error Reporting
(WER) reports and minidumps. Heap dumps require the separate `--wer-content` selection.

Under **Remote Access**, `windows.remoteaccess` collects remote support logs, connection
records and selected client settings, including AnyDesk `user.conf` and RustDesk
`RustDesk_local.toml`. Adding `--remote-logs` keeps those settings. To limit disk
selection to the [remote access logs](collection/remote.md), use `-a windows.remote-logs`.
For a single product, use an ID such as `-a windows.remote-logs.anydesk`.

## Example questions

The wizard asks in the order Kumade acquires the evidence. The actual categories
and values come from the selected catalogue and source metadata. These numbers
illustrate a live Windows collection:

```text
Collection wizard:
RAM capture (4.0 GiB) cannot be enabled because DumpIt.exe was not found.
Live system inventory? (Y/n/?):
Copy from new VSS snapshot? (y/N/?):
Historical VSS snapshots? (y/N/?):
Estimating transfer sizes from file and NTFS metadata…
NTFS and file system artifacts (28.0 GiB; 12 files/streams)? (Y/n/?):
Windows event logs (2.0 GiB; 180 files/streams)? (Y/n/?):
Registry hives (310.0 MiB; 24 files/streams)? (Y/n/?):
[Accounts and Credentials] Windows Server User Access Logging (UAL) (0 B; 0 files/streams) skipped
Process-memory YARA scan? (y/N/?):
Process execution artifacts (40.0 MiB; 212 files/streams)? (Y/n/?):
[Communications] Outlook mailboxes and opened attachments (0 B; 0 files/streams) skipped
[Memory] Hibernation file only (hiberfil.sys) (4.0 GiB; 1 files/streams)? (Y/n/?):
[Memory] Disk swapfile (swapfile.sys) (256.0 MiB; 1 files/streams)? (Y/n/?):
High-entropy PE scan? (y/N/?):
Scan files with YARA and collect matches? (y/N/?):
Collect unsigned EXE candidates? (y/N/?):
Hunt persistence and collect the files it starts? (Y/n/?):
VHDX output? (y/N/?):
E01 output? (y/N/?):
ZIP output? (y/N/?): y
Encrypt ZIP with a post-quantum age public key? (y/N/?):
Low priority (up to 2 acquisition workers)? (y/N/?):
Acquisition workers [4, ?]:
Add case information? (y/N/?):
Estimated transfer: 34.6 GiB (430 files/streams)
Start collection? (Y/n/?):
```

The UAL row counts files in `Windows/System32/LogFiles/SUM`. For local users
and group memberships, see `LiveInfo/LocalUsers.csv` and
`LiveInfo/GroupMemberships.csv` when live inventory is enabled with CSV output.

Progress messages and transfer estimates are white. Field labels, section headings and questions are green. The yes/no choices `(Y/n/?):` and `(y/N/?):` are white. Skipped categories are orange, and errors are red. When a feature
cannot be enabled, for example because DumpIt is missing or the binary does not
match the native architecture, the wizard says why in red and goes on to the
next question. The wizard skips a category when discovery finds no matches and
completes successfully on the relevant sources. It keeps zero-byte files eligible
because their names, timestamps and NTFS alternate data streams can carry evidence.
If discovery is incomplete, the wizard offers the category so acquisition can retry
and report any remaining gaps. Press Enter to accept the default shown in capitals,
enter `?` for an explanation of the question, or enter `q` to cancel.

Each VSS question controls a different source of evidence. Both default to **No**.

- **Create a new snapshot** reads current disk artifacts as they were at one point in time. Kumade creates the temporary snapshot after confirmation and releases it after collection. The snapshot is crash-consistent and does not coordinate application writers.
- **Collect earlier file versions** copies matching artifacts from snapshots that already existed. The wizard defaults to all existing snapshots when you answer Yes. To narrow the scope, start with `--vss-snapshots newest`, a count per volume, or a snapshot GUID. Kumade includes the selected historical files in the transfer estimate and saves them separately, even when their contents are identical.

For both a stable current copy and a history of earlier versions, answer **Yes** to both questions.

## Size estimation

Preflight discovers catalogue matches and reads sizes from normal filesystem
metadata. For locked/raw-only NTFS candidates it can read raw NTFS metadata to
obtain logical stream lengths. It does not hash or copy every payload just to
show a prompt. Missing/unreadable sizes remain explicit unknown items; they are
never presented as known zero-byte transfers. Genuinely absent raw candidates
contribute zero bytes.

When groups overlap, `[adds …]` shows the extra bytes and file or stream count beyond earlier selections. For example, both `--software` and `--storage` can select the same boot configuration database. Kumade copies it once and records both IDs in the `ArtifactIds` field of `Manifest.jsonl`.

Category sizes may overlap because a file can match several artifact families.
A file still qualifies if any selected family matches it.
The final total counts each planned file or stream once. When you select live RAM
capture, it also includes the estimated RAM dump size and shows the disk and RAM
amounts separately. If Windows cannot report the physical memory size, the wizard
marks RAM as an unknown-size item. With compression, the RAM amount is marked
`before compression`; the compressed file is usually much smaller. Additional paired paging data and dump headers
can increase the transfer. Different source
paths, hard links, or identical file content collected from different locations
remain separate observations, consistent with normal acquisition.

These are logical input lengths, not a guarantee of physical I/O, network bytes
or output allocation. Sparse files can have very large logical sizes; VHDX/E01
headers, added ADS, live inventory and report files add overhead. Compression
and sparse allocation change physical output size. The persistence hunt and the file YARA, unsigned EXE and entropy scans run after this estimate, so the files they add are unknown. Files may change
between preflight and acquisition. Native acquisition/container capacity and
free-space checks remain authoritative.

Before live acquisition, Kumade checks the free space on the output volume or local upload workspace. The default reserve is 2 GiB (`--reserve-mib 2048`). For directory output, VHDX, E01 staging and fully staged S3, the wizard also budgets the selected files with known lengths and requested RAM when its size is known. Unattended runs check the reserve first and check the disk plan once it is available. An insufficient-space error reports the destination, required space, available space and shortfall.

ZIP size depends on compression. Kumade checks the reserve before creating its workspace and monitors compressed writes. With direct SFTP or S3 streaming, the local check covers staging. The remote service can still reject an upload due to its own capacity or quota.

## Optional process-memory scanning

`--scan-processes` also works in unattended collection. Additional flags are
`--yara-ruleset core|extended|full`, `--yara-release <TAG>`, and
`--yara-rules <FILE>` for local rules without downloading. Local rules conflict
with explicit package/release selection. The embedded scan uses two process
workers, 16 MiB chunks and a 60-second per-process deadline, matching the
standalone defaults. Use standalone `scan-processes` for additional tuning or
selected PIDs.

Results are stored under the collection's `ScanResults/YaraScan/` directory, including
inside VHDX/E01 or a ZIP archive. Its files are included in the outer integrity seal. Success,
partial coverage and failure are tracked in `Kumade/Summary.json` as
`ProcessScanStatus`; partial/failed scans make the overall collection partial.
Fatal scan setup/compilation errors retain a sealed `ScanResults/YaraScan/Failure.json`
instead of silently becoming a clean scan. `verify` checks the scan completion
marker and hashes, and checks that its incomplete count agrees with the outer
status.

Fast live inventory runs first, then hot disk artifacts, then this embedded
process scan and slower configuration inventory. Optional entropy, EXE signature and file YARA checks are
deferred until the selected artifacts have been acquired. See
[acquisition order](acquisition-order.md) for the stage boundaries and protected
early-data staging. Matching YARA rules are hunting leads, not automatic
malware verdicts. See [process-scan semantics](yara-process-scan.md).

## Partition imaging

For a bit-for-bit copy of a partition, use [`forensic-copy`](forensic-copy.md).
For example, to image `C:` to an external drive on Windows, run:

```powershell
.\kumade.exe forensic-copy -s C: -o E:\Evidence
```
