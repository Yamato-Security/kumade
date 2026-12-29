"""Refresh command reference and exact help snapshots from a matching binary."""
import argparse
import json
import re
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
PAGES = {
    'check-support': ('Check platform support and acquisition prerequisites', r'''Use this before a collection to see platform capabilities and provider limits.
Unavailable capabilities and checks that could not be completed appear in red. If a row says
`Not available (run as administrator)`, reopen the terminal as administrator and run the check again.
On Windows, Kumade checks the token privileges used by live collection, raw NTFS reads, partition imaging,
VSS, RAM capture, container output and collection uploads. VSS also needs a native-architecture build.
For RAM it validates the default DumpIt executable without launching it. A custom toolkit can be supplied
with `--dumpit` during collection. The container check looks for Windows PowerShell and its Storage module.
Destination space, driver policy, volume eligibility and remote credentials still need to be checked at collection time.
If the binary has no embedded YARA Forge rules, the value appears in red. You can supply a local ZIP or use `update-rules` to download one.

```powershell
.\kumade.exe check-support
```

Use the native package for the host architecture. See
[capabilities](../overview/capabilities.md) and [installation](../getting-started/index.md).
'''),
    'collect': ('Collect DFIR artifacts', r'''Pass `--image FILE` to open an E01 or DD file directly. See [collecting from disk images](../collection/offline.md#disk-images).

Use the [collection policy table](../collection/policy.md) to choose selectors, sensitivity tags, source OS and size limits. `-A` starts with all compatible catalogue definitions. Use `--include-category` and `--exclude-category` with either starting set.

Both YARA scans stay off until you enable them. On live Windows, `-f core -p extended` selects Core for files and Extended for processes. See [YARA Forge bundle selection](../collection/policy.md#choose-yara-forge-bundles).

Use an elevated, native Windows build for live/raw evidence. With no source,
Kumade discovers fixed volumes and uses its artifact catalog to select evidence. Add `--include-recovery-partitions` to include Windows recovery partitions (WinRE), or name one explicitly with `--volume`.
Use `-d` to specify an offline source. Repeat `-a` (`--artifact`) to select multiple disk artifact families. On a live host, `-L` (`--no-live-info`) skips the live inventory.
On live Windows, the wizard starts with RAM capture. To image an entire partition, use [`forensic-copy`](forensic-copy.md).

```powershell
.\kumade.exe collect -o E:\Evidence
.\kumade.exe collect -w --zip E:\Evidence
.\kumade.exe collect -w -L -P -a windows.eventlogs -a windows.prefetch -o E:\Evidence
.\kumade.exe collect --no-wizard --volume C: --create-vss-snapshot --vhdx E:\Evidence
.\kumade.exe collect -w --volume C: --hibernation -o E:\Evidence
```

Use `--case IR-042 --examiner "A. Sato" --note "Before restart"` to record [case information](../collection-wizard.md#case-information). Repeat `--note` to add more notes. Add `--case-in-name` to append the ID to generated local names.

Add `-H E:\Reports\HOST01.html` or `--html-summary E:\Reports\HOST01.html` to write a [standalone HTML summary](../output/html-summary.md) alongside the collection. The report is a separate local file. It contains paths and any captured live inventory in plaintext, even with encrypted ZIP output. For historical VSS snapshots use `-s` or `--vss-snapshots`.

When the collection includes IIS W3C or HTTPERR logs, the report also shows [Sigma alerts](../output/html-summary.md#review-sigma-alerts). The report can contain sensitive request URIs and query strings.

Write to a separate volume whenever possible. `-X` (`--allow-same-volume-output`) permits writing to a source volume, which can overwrite recoverable evidence. Even with space left on the drive, Windows can [delete older snapshots](../benchmarks/windows-11.md#snapshot-history) when the shadow storage quota fills. Live S3 recovery still requires a separate volume.

`-w` (`--no-wizard`) skips the questions and uses your explicit flags alongside the defaults.
`--pause-on-exit` waits for Enter before the command exits, so the window of a [shortcut](custom-collector.md) stays open.
`-b` (`--background`) skips prompts, leaves stdout empty and lowers resource priority for [scripts](../collection-wizard.md#running-from-a-script).
Use [`--low-priority`](../collection-wizard.md#low-priority) to keep the usual progress display. Both modes cap acquisition at two workers.
Default disk collection includes the swapfile, hibernation file, existing crash dump and minidumps. The [wizard defaults](../collection-wizard.md#defaults) list the independent switches.
DPAPI master keys, saved credentials, vaults and browser keys are off by default. Add `-k` (`--dpapi`) to include them.
Use `-m` to acquire live RAM, active pagefiles and the system swapfile together. The two companions have independent opt-outs: `--no-memory-pagefile` and `--no-memory-swapfile`. Add `--memory-compress` to save RAM as a smaller [compressed dump](../memory-acquisition.md#compressed-ram-dumps) (`Memory.zdmp`).
Use `--create-vss-snapshot` for a new snapshot, `--vss-snapshots` for historical snapshots,
`-p` or `--scan-processes` for process memory, and `-e` or `--high-entropy` for PE entropy scanning. Directory (`-o`), [ZIP](../output/zip.md), VHDX, E01, SFTP and S3 are
output choices. Select a destination for each run. With an output, `collect` runs the wizard
unless `--no-wizard` or `--background` is given. Read [the wizard](../collection-wizard.md),
[collection guide](../collection/index.md), [RAM](../memory-acquisition.md),
[hibernation](../hibernation-acquisition.md), [S3 delivery and recovery](../S3.md)
and [output guide](../output/index.md).

Add `--ai` for [AI assistant activity and Windows Recall](../collection/ai-assistants.md). Use `-a windows.ai` for the AI group or `-a windows.ai.codex` for one product. The existing developer and registry definitions still apply when selected.

Add `--apps` for [Windows application activity](../collection/apps.md) or `--app-content` for selected documents, backups, recordings and caches. Both default to off. Select one product with `-a windows.apps.teracopy` or a whole group with `-a windows.apps` or `-a windows.app-content`.

Add `--comms` for [communication activity](../collection/comms.md) or `--comms-content` for mailboxes, attachments and recordings. Both default to off. To limit disk scope to one client, use a selector such as `-a windows.comms.zoom`. The activity group includes sensitive Signal settings. Full Thunderbird profiles require separate selection.

[Core browser history and download records](../collection/browsers.md) are on by default. Add more browsers and session records with `--browser-activity`, caches and site storage with `--browser-content` or full profiles with `--browser-profiles`. Full profiles can include saved logins and cookies. To limit activity to Edge, use `-a windows.browser-activity.edge`.

For [Windows servers](../collection/servers.md), use `--server-logs` to add application logs and `--server-content` to add selected settings, web files and larger stores. Both are off by default. To select only Exchange logs on disk, use `-a windows.server-logs.exchange`.

For [Windows software](../collection/software.md), add installation and update evidence with `--software`. Use `--software-content` for selected caches and larger stores or `--appx-packages` for recursive package trees. All three default to off. Limit disk collection to the AppX registration databases with `-a windows.software.apprepository`.

[Windows storage](../collection/storage.md) adds the MFT mirror, boot records, package hives and sync settings with `--storage`. Request catalogs and kernel live dumps with `--storage-content`, Linux filesystems with `--wsl` or existing VSS backing files with `--vss-store-files`. All four default to off.

Add [security product logs and application control policies](../collection/security.md) with `--security-logs`. Select `--security-content` separately for additional quarantine stores, suspect files and settings. The default Defender selection already includes its quarantine.

Add [network and VPN logs](../collection/network.md) with `--network-logs`. Choose `--network-profiles`, `--print-jobs` and `--mobile-backups` separately for sensitive settings, print data and Apple device backups.

Start a [remote access investigation](../collection/remote.md) with `--remote-logs`. Add `--remote-profiles` for saved connections, `--remote-content` for session content or `--remote-binaries` for program files and scripts.

Add [Windows diagnostics](../collection/logs.md) with `--system-logs` and `--system-traces`. Use `--wer-content` only when you need crash attachments that can contain private memory.

Use [account activity](../collection/accounts.md) options to add logs (`--account-logs`) or settings (`--account-profiles`). Add `--account-history` separately if authorized to collect command data.

Keep [additional persistence evidence](../collection/persistence.md) with `--startup-files`, `--startup-binaries`, `--driver-files` or `--wmi-backups`. These selections work independently of the hunt threshold.

Use [file and transfer history](../collection/files.md) options `--file-activity` and `--transfer-history` for client records. Select `--file-content` or `--sync-content` separately when authorized to copy content.

Select [execution evidence](../collection/execution.md) with `--execution-traces`, `--command-history`, `--command-output` and `--clipboard`. Check the scope of sensitive histories before collecting.

Use `-Z` or `--zip-recipient` with `--zip` to [encrypt the entire ZIP](../output/zip.md#post-quantum-encryption) with a post-quantum age public key. For example, `.\kumade.exe collect -w --zip E:\Evidence -Z .\encryption-key.pub` writes a `.zip.age` file. Use [`create-encryption-keys`](create-encryption-keys.md) and [`decrypt`](decrypt.md) on the analyst workstation. Keep the private key there.

With `--vhdx` or `--e01`, add `--zip` for a plain [image ZIP](../output/zip.md#packaging-images) or `-Z encryption-key.pub` to encrypt it. For example, `.\kumade.exe collect -w --e01 E:\Evidence\case.E01 -Z .\encryption-key.pub` writes `case.E01.zip.age`. Plain `--vhdx` and `--e01` output also works on an exFAT USB drive, but an image ZIP needs an NTFS drive. A VHDX ZIP needs free space of at least twice the collection size.

Add `--zip-split-mib 1024` to save any ZIP as numbered files of at most 1,024 MiB each (`.zip.001`, `.zip.002`, …). See [split archives](../output/zip.md#split-archives).

By default, `collect` also [hunts persistence](hunt-persistence.md) after the selected artifacts are saved and collects the files that define or are launched by persistence entries, at `LOW` severity and above. Use `--persistence-min-severity` to change the threshold or `-P` (`--no-persistence-files`) to turn the step off. The collection's `ScanResults` folder then holds `Persistence.csv`, `PersistenceCoverage.csv`, `PersistenceSummary.json` and, when WMI persistence is found, `WmiSubscriptions.txt`.

Add [`--scan-files`](scan-files.md) to scan the selected sources after catalog acquisition and collect YARA matches. Use `--yara-rules` for a local rule file, directory or Forge ZIP. The file scan is off by default. It can find files outside the selected artifact families.

Acquisition defaults to available logical CPUs capped at four. `-T` accepts
1–128 workers, bounded by work items and the low-priority limit. `--reserve-mib` defaults to 2048.
More workers need not improve a constrained disk or network path.

## Collect unsigned EXE files

Use `-u` or `--unsigned-pe` when hunting for a dropped executable that a YARA rule or an entropy threshold might miss. This scan is off by default. It reads live Windows volumes, mounted Windows roots, or NTFS in `--image` DD and E01 inputs. It runs after the ordinary artifacts have been acquired. Use `collect-test` first to estimate the additional files and bytes.

```powershell
.\kumade.exe collect-test -u -o E:\Plans\Executables
.\kumade.exe collect -w -u --unsigned-pe-pattern 'Windows/Temp/**/*.exe' --unsigned-pe-pattern 'Users/Public/**/*.exe' -o E:\Evidence
.\kumade.exe collect -w --image workstation.E01 -u -o E:\OfflineEvidence
```

Repeat `--unsigned-pe-pattern` to narrow the scan to matching paths. Use quoted, volume-relative patterns with `/`. Even `**/*` selects only EXEs. Other collection features keep their own selection rules.

### How Kumade filters EXE files

1. Selects files ending in `.exe`, ignoring case.
2. Validates the Portable Executable (PE) header and checks that the executable flag (`IMAGE_FILE_EXECUTABLE_IMAGE`) is set.
3. Excludes files with the DLL flag (`IMAGE_FILE_DLL`) set, including .NET native image DLLs with names ending in `.ni.exe`.
4. Checks the embedded Authenticode signature, if present, and verifies that the signed digest matches the file.
5. For files without an embedded signature, checks for a matching SHA-1 or SHA-256 digest in the source volume's signed Windows security catalogs (`Windows/System32/CatRoot/*/*.cat`).
6. Collects files with no embedded signature and no catalog match as `UnsignedCandidate`. It also collects files with unverifiable embedded signatures and reports them separately as `SignatureReview`.
7. Reuses files already included in the normal collection so each source path is copied only once.

### Reading the EXE reports

- **Additional storage.** A file can appear in the report without adding a new copy. Check `AlreadyPlanned` in `UnsignedPE.csv` or `UnsignedPE.jsonl`. Both list the same candidates. In `UnsignedPESummary.json`, `AdditionalFiles` and `AdditionalBytes` show the number and combined size of new files for each source. `SkippedDLLs` counts files excluded in step 3.
- **Signature coverage.** Review `CatalogCoverage` and `DiscoveryIssues.csv`. Missing catalogs, package signatures, locally generated .NET assemblies and ordinary utilities can all produce unsigned candidates. A damaged or unsupported embedded signature also requires review.
- **File identity.** Group by `SHA256` and check `RelativePath` for each location. `HashMatchesAnalysis` compares the hash recorded during acquisition with the hash recorded during analysis. Check `CollectionStatus` and verify the output as well. A matching hash cannot tell you if endpoint protection later quarantined the saved copy. `Machine` is the PE machine code. Check `IsManaged` and `CLRFlags` before inferring process bitness.

Compare the time, extra files and storage needed for a whole drive or just user profiles in the [Windows 11 benchmarks](../benchmarks/windows-11.md#unsigned-executables).

Kumade checks signature integrity offline. It never runs the files, contacts a certificate service or uses the analyst's catalogs. It does not verify certificate trust, expiration or revocation. Signature status alone cannot tell you whether a file is malicious.

## Reading the reduction figure

The startup header shows the hostname and the used, unused, and total capacity of the selected source volumes. For an offline folder, use `--computer` to supply the hostname.

`Results saved` gives the final size. The next line, `Reduction`, shows how much smaller the collection is than the space in use on the selected source volumes when discovery started. For example, saving 6 GiB from 60 GiB used gives a reduction of 54 GiB (90%). Each volume counts once, including when several VSS snapshots are collected. A larger output is reported as an increase.

Directory output uses the sum of saved file lengths. ZIP and VHDX use the finished container length, E01 includes every segment, and remote deliveries count the stored objects referenced by the acknowledged delivery. An extracted offline folder has no original drive usage to measure, so its reduction is shown as unavailable. The percentage describes collection size and does not measure evidence completeness.
'''),
    'create-encryption-keys': ('Generate a post-quantum key pair for encrypted ZIP collections', r'''Run this once on the analyst computer in a trusted, encrypted workspace. Kumade generates a hybrid ML-KEM-768 + X25519 key pair locally. No additional tool or online service is required.

```powershell
.\kumade.exe create-encryption-keys -o .\keys
```

`-o` names a **new** directory. Kumade reads both files back and checks that the keys match before publishing the directory. It refuses to replace an existing directory or to use a filesystem without suitable access controls.

| File | Where it belongs |
|---|---|
| `keys\encryption-key.pub` | Copy this public key to the collection kit. Compare its SHA-256 fingerprint with the one printed by `collect`. |
| `keys\private-encryption-key` | Keep this unencrypted private key and a protected backup on the analyst side. Anyone with a copy can decrypt collections made with that public key. |

On the endpoint, pass the public key to `collect --zip` with `-Z`. Back on the analyst computer, run [`decrypt`](decrypt.md). See the [encrypted ZIP walkthrough](../output/zip.md#post-quantum-encryption) for the complete workflow. Keep old private keys for as long as you need to read older cases.
'''),
    'custom-collector': ('Ask the collection questions and save a Windows shortcut that runs them', r'''Prepare a collection for someone else to run. Answer the collection questions once, and `custom-collector` saves a Windows shortcut (`.lnk`) that runs the same collection without questions. Keep the shortcut in the same folder as the Kumade program, for example on a USB drive or a network share. On the computer to collect from, open the shortcut and allow the administrator prompt.

```powershell
.\kumade.exe custom-collector
.\kumade.exe custom-collector -o E:\Kumade\Collect.lnk
```

The questions follow the [collection wizard](../collection-wizard.md) in the same order. Then the wizard asks where to save the results and how to start the shortcut. Each question shows its default in capitals, for example `(y/N/?)`. Press Enter to accept the default, enter `?` to explain the question, or enter `q` to cancel. Nothing on the computer that runs `custom-collector` is checked or discovered, so the wizard shows no size estimates. It also runs on Linux and macOS.

File and process scans are optional. The shortcut saves each [YARA Forge bundle choice](../collection/policy.md#choose-yara-forge-bundles). A target with a different embedded pack may need network access to download the selected bundle.

The shortcut runs `collect --no-wizard --pause-on-exit` with the flags for your answers. `--pause-on-exit` keeps the console window open at the end, so the person who opened it can read the results. Before saving the file, `custom-collector` shows the command and checks that it parses.

- **ZIP and directory output** accept a local folder such as `E:\Evidence` or a network share such as `\\server\share\Evidence`. For a directory, specify the full path. For ZIP, press Enter to save in `Kumade-Results` beside the program.
- **[ZIP encryption](../output/zip.md#post-quantum-encryption)** is optional. Supply the post-quantum age public key or its file when creating the shortcut. The shortcut embeds the validated public key as `--zip-recipient`, so the collection computer needs no key file. Create a new shortcut when rotating keys.
- **VHDX and E01** require a local drive on the computer being collected. If the program runs from a share, enter a local path. The default folder beside the program works only on a local drive. Kumade checks the destination again at launch because a drive letter can point to a share.
- **[Package the image](../output/zip.md#packaging-images)** in one ZIP when prompted. Answer Yes to the next question to encrypt it. Both questions default to No. Format the collection drive as NTFS for a ZIP. A plain VHDX or E01 also works on exFAT. A VHDX ZIP needs free space of at least twice the collection size.
- **SFTP** asks for the receiver, account, host-key fingerprint, port and remote upload folder. Also enter an existing staging folder such as `E:\Staging` on an external NTFS drive attached to the target computer. Kumade uses it for protected upload metadata (`--sftp-staging-dir`). With RAM capture, the same folder also holds the dump (`--memory-staging-dir`). Allow enough space for the dump. Without RAM, you can use Windows TEMP if you explicitly accept writing to the source volume (`--allow-same-volume-output`). These writes can overwrite recoverable evidence. Kumade prompts for the SFTP password at launch and never saves it in the shortcut. S3 requires credentials from environment variables and is unavailable in this wizard.
- **Low priority** adds [`--low-priority`](../collection-wizard.md#low-priority) to the shortcut. The target uses at most two acquisition workers and still shows progress. This choice has no effect on the computer creating the shortcut.
- **Disk swapfile** controls the disk pass. With RAM enabled, Kumade still captures the active swapfile alongside RAM. To skip both copies, run `collect` directly with `--no-swapfile`.
- **Run as administrator** is on by default. Verify the program and its location before approving elevation. If you turn this off, right-click the shortcut and choose **Run as administrator**.
- **Program name** must be a valid Windows executable name such as `kumade.exe`, using up to 255 ASCII characters. Use the Windows build for the computer being collected.

Kumade saves the shortcut as **read-only** so Windows cannot replace the relative target with the path it used on the first computer. Keep the shortcut beside the trusted program. If a copy or archive tool drops the read-only attribute, restore it in Windows Properties before the first launch. If you already opened a writable copy, generate a fresh shortcut before moving it. RAM capture also requires DumpIt in `tools\DumpIt` beside the program. See [RAM acquisition](../memory-acquisition.md).

Kumade asks before replacing an existing shortcut. It writes the new shortcut separately, then replaces the directory entry so other files linked to the original keep their contents.
'''),
    'decrypt': ('Decrypt an encrypted collection to a ZIP on the analyst computer', r'''Use the private key from [`create-encryption-keys`](create-encryption-keys.md) on a trusted analyst computer. Choose a protected location with room for the plaintext ZIP.

```powershell
.\kumade.exe decrypt -f E:\Evidence\case-017.zip.age -k .\keys\private-encryption-key -o .\case-017.zip
```

`-f` selects the encrypted file. `-k` takes a **file path** to one hybrid age private key. `-o` must name a new `.zip` file. Kumade checks the authentication tags and opens the ZIP directory before publishing the file. It leaves the encrypted original intact and never overwrites an existing output. For a [split archive](../output/zip.md#split-archives), pass the first volume, such as `case-017.zip.age.001`. Kumade reads the remaining volumes in order.

The result is an **unencrypted archive**. No files are extracted automatically. Use a ZIP64-capable extractor in a protected directory and run [`verify`](verify.md) on the extracted host folder. See the [encrypted ZIP walkthrough](../output/zip.md#post-quantum-encryption) for examples.

For [packaged images](../output/zip.md#packaging-images), extract the VHDX or the complete E01 set first. Open the image read-only to access the NTFS volume.
'''),
    'forensic-copy': ('Create a bit-for-bit image of a partition on Windows or Linux', r'''This is separate from artifact collection. It writes a logical partition image
and a receipt, not the physical whole disk and not only catalogue files.
Use a destination on a different external physical disk, or stream directly with `--sftp`.

```powershell
.\kumade.exe forensic-copy -s C: -o E:\Evidence
.\kumade.exe forensic-copy -s C: --create-vss-snapshot -o E:\Evidence
.\kumade.exe forensic-copy -s D: -o E:\Evidence --verify-sha256
```

From a Linux live boot, mount the external destination and leave the source partition unmounted:

```sh
sudo ./kumade forensic-copy -s /dev/nvme0n1p3 -o /mnt/evidence --verify-sha256
```

SFTP always hashes the image and the trusted receiver verifies it. See [streaming and restoration](../forensic-copy.md#stream-directly-to-an-analyst-workstation).

Local output defaults to a single copy pass and checks the saved image length.
For a read-only source, add `--verify-sha256` to compare the acquired stream's SHA-256
with an independent readback of the saved image. A live volume can change
during either mode. See [partition imaging](../forensic-copy.md).
'''),
    'hunt-persistence': ('Find persistence entries, rate how suspicious they are and save them as CSV', r'''`hunt-persistence` checks the places where Windows starts programs automatically: Run keys, services, scheduled tasks, startup folders, WMI event subscriptions, COM hijacks, Winlogon, Image File Execution Options, LSA packages, Office add-ins and more, 136 checks in all. Its checks and default severity profile build on Juntei's `persistence-hunter` and Hexastrike's PyrsistenceSniper. [`collect`](collect.md) runs the same hunt by default and also collects the files that define or are launched by these entries.

## Choose the input

Run an elevated, native Windows build to hunt the running system, and save the results on a separate drive. Kumade reads locked registry hives, event logs and the WMI repository through raw NTFS. A separate Kumade worker queries the local WMI service directly through COM in each accessible namespace. It needs no PowerShell for this query. Use `--no-wmi-query` to skip the live query. Disabling `wmi_event_subscription` in the hunt profile also disables this query. Repeat `--volume` to select specific volumes.

```powershell
.\kumade.exe hunt-persistence -o E:\IR\Persistence
.\kumade.exe hunt-persistence --volume C: --min-severity medium -o E:\IR\Review
```

To repeat a check against saved evidence, use `-d` for a mounted Windows volume or `--image` for a raw `.dd` file or the first `.E01` segment. Set `--computer` to the source computer. These inputs use only the saved WMI repository.

```bash
./kumade hunt-persistence -d /mnt/windows/C --computer HOST01 -o ./persistence
./kumade hunt-persistence --image HOST01.E01 --computer HOST01 -o ./persistence
```

## How entries are rated

Filter `Disposition` for `Alert` to see just the suspicious entries. `TriageReason` explains each decision. The console groups alerts for one identified target. The results table keeps the individual registrations.

| Disposition | What it means |
|---|---|
| `Alert` | A specific warning, such as a task starting a script that imitates a Windows process, raises a Medium alert. A profile block or independent corroboration can raise it to High. |
| `Review` | The profile did not recognize this entry, or a file match warrants a closer look. Review the path, arguments and signer. These Medium entries do not count as alerts. |
| `Inventory` | An expected or lower-priority entry. Verify the file if other evidence raises concern. |

`ProfileSeverity` keeps the original profile rating. A full allow match gives `INFO`, a partial match gives `LOW`, no match gives `MEDIUM` and a block gives `HIGH`. `Severity` includes the additional checks. The summary counts all entries in `Alerts`, `NeedsReview` and `Inventory` before filtering.

The built-in profile recognizes specific Group Policy extensions and Windows Media Center tasks by registration, command, resolved path and PE original filename. Those checks cannot prove that a binary is genuine. A suspicious path can still override a broad built-in allow match.

On Windows 7 and Server 2008 R2 builds 7600 and 7601, a whole TaskCache tree can lack per-task `SD` values. Kumade checks the evidence hive for the OS version and multiple paired registrations. With a consistent tree and no descriptors, these entries stay in inventory. An empty descriptor, a missing value in a mixed tree, or an unknown version still warrants investigation. Task actions and missing task registrations are checked separately.

Two distinct suspicious mechanisms, such as a Run key and a service, can raise the same target to High. They must agree on computer, `TargetSourceId`, resolved path and SHA-256. Repeated entries of the same kind do not raise severity.

- Kumade hashes each program or script that an entry starts where it is, and reads the signer from its embedded signature. For built-in programs without one, the Windows catalogs supply the signer. Signer metadata does not validate a certificate chain. Kumade never executes the target. When a target cannot be opened directly and its size is unknown or above 512 MiB, Kumade streams the hash without staging a copy. `SignerStatus` then reads `streamed_hash_only`.
- `--profile` replaces the built-in allow/block profile with your own YAML profile. `--min-severity` leaves lower entries out of the findings table, and the summary still counts them.
- Change times come from the System, Security, Task Scheduler and Sysmon event logs. Logs larger than 512 MiB are skipped, and `--no-timeline` skips this step. Windows x86 reads event logs with `hayabusa-evtx` at microsecond precision. The 64-bit builds retain the seventh fractional digit when present. For a live hunt, match the build to Windows (x86, x64 or ARM64) to avoid file-system redirection.

### Check historical and staged activity

- **Domain policies.** Inspect `scripts.ini` and `psscripts.ini` under SYSVOL. A policy pointing to a staged EXE without an observed signature deserves review, especially if catalog evidence is incomplete. Check the policy link, version, script extension and client logs before concluding the script ran.
- **ASP.NET pages.** Kumade checks pages in the default IIS web root for request input, shell launch and redirected output together. A matching virtual path in the root application's compilation cache raises the priority. The compiled copy can be older than the current page. Confirm actual use in IIS and process logs. Inputs larger than 2 MiB or of unknown size are skipped and reported in coverage.
- **Historical services.** A short mixed-case service name and a matching pattern of executable directly under the Windows directory can indicate temporary service execution. Compare System event 7045 with deleted SYSTEM hive keys. `--no-timeline` skips the event records. An installation or a deleted key alone cannot establish execution or continuing access.

## Read the results

| Output | What to check |
|---|---|
| `Persistence.csv` | One row per entry: the check and its ATT&CK ID, the registry value or file, the configured command, the severity and its reason, the program it starts with its SHA-256, signer and LOLBin flag, and the change time with its evidence. `-t jsonl` writes `Persistence.jsonl` instead. |
| `PersistenceCoverage.csv` | Whether each check ran completely, partly or found nothing to read. Check it before treating a missing entry as absent. |
| `WmiSubscriptions.txt` | Every WMI event filter, consumer, binding and timer with all of their properties, by namespace. It is saved when the live query finds a subscription other than the SCM Event Log subscription that Windows creates. |
| `Summary.json` | Counts by severity and check status, the WMI query result and the number of inputs read. `RunStarted.json` lists the sources. A missing summary means that the run did not finish. |

Exit code `0` means the hunt completed within its scope. Code `3` means the hunt was incomplete. Check coverage for unreadable or malformed input, no usable inputs, an interrupted WMI query or other failed checks. A missing optional artifact can appear as `not_collected` without making the run partial. Code `2` indicates a setup or command error. Alerts alone do not change the exit code. Confirm execution and intent with independent evidence.

## Collect the files

To preserve specific [startup files and settings](../collection/persistence.md#how-collection-and-hunting-work-together) regardless of severity, use `collect --startup-files`. For example, the built-in profile records `VbaProject.OTM` as `INFO` and leaves its macros for manual review.

During `collect`, an optional [YARA scan](../output/html-summary.md#investigate-alerts) can strengthen a finding. A Medium or stronger file match requires the same computer, source, path and SHA-256. On offline sources, Kumade links the collection label to the hostname read from the SYSTEM hive for that hunt. This still requires the same source ID, file path and SHA-256. An inventory entry with only a Medium file match moves to review. Other qualifying matches raise the entry to High. Process memory can strengthen an existing alert only at the same absolute image path on the same live host. Shared services can hold unrelated data in memory.

Kumade selects persistence files before this correlation. A later priority change does not rerun file selection. The file scan has its own collection settings.

`collect` hunts persistence after the selected artifacts are saved, reading their verified copies where it can. It then collects every file at `LOW` or above that an entry is or starts, such as programs, scripts, task definitions, startup items and PowerShell profiles. A file that is already part of the collection is not copied twice. The collection's `ScanResults` folder also holds `Persistence.csv`, `PersistenceCoverage.csv`, `PersistenceSummary.json` and, when WMI persistence is found, `WmiSubscriptions.txt`. All of them are sealed with the collection.

```powershell
.\kumade.exe collect -w -o E:\Evidence
.\kumade.exe collect -w --persistence-min-severity medium -o E:\Evidence
.\kumade.exe collect -w --no-persistence-files -o E:\Evidence
```

`--persistence-min-severity` changes which files are collected, `--persistence-profile` uses your own profile and `--no-persistence-files` turns the step off. `collect-test` lists the step but does not run it, because the hunt copies registry hives. Run `hunt-persistence` to preview the entries.
'''),
    'list-artifacts': ('List supported DFIR artifacts', r'''Inspect the embedded catalogue before narrowing a collection. This lists
acquisition definitions, not every matching file on the computer.

Look for a selector such as `ServerRoles.IIS`, its acquisition stage and any source OS requirement. See [collection policy](../collection/policy.md).

```powershell
.\kumade.exe list-artifacts --builtin
.\kumade.exe list-artifacts --catalog .\custom-catalogue.yaml
```

Use an explicit `--catalog` to select custom definitions. Kumade does not
silently load a catalogue found beside the executable. See the
[generated catalogue reference](../collection/catalogue.md).

Each topic lists the available choices, how to enable them and their IDs. **On by default** marks the normal selection. The tags describe how to handle the data. `Default` means no special handling tag applies. `Sensitive` warns of possible private data, `Large` of potentially high volume, and `PotentiallyMalicious` of untrusted content. An opt-in definition can have the `Default` tag.

For built-in IDs, renaming `Category` in a custom catalogue keeps the original opt-in requirement. New custom IDs are generally enabled by default. Giving them the name of a restricted category alone cannot protect them. Review the paths with `collect-test` before acquiring evidence.

In a custom definition, `ExcludePatterns` filters volume-relative paths for just that definition. For example, `Windows/System32/config/*.evt` excludes old event logs from the registry selection. For a named stream, match the path of its containing file. Other definitions can still select the file.
'''),
    'list-vss': ('List local Volume Shadow Copies', r'''List local VSS snapshots without creating or deleting them.

```powershell
.\kumade.exe list-vss -a
.\kumade.exe list-vss --volume C: -o E:\Snapshots.csv
.\kumade.exe list-vss --volume C: -t jsonl
```

Requires elevated, native Windows. The table includes volume paths, snapshot
IDs and UTC creation times. CSV/JSON/JSONL output has PascalCase fields;
`-t` without `-o` writes structured stdout without a banner.
See [historical collection](../vss-existing.md).
'''),
    'live-info': ('Capture live Windows response data', r'''Collect current process, network, account, service, security and regional
configuration observations without ordinary disk-artifact acquisition.

```powershell
.\kumade.exe live-info --list
.\kumade.exe live-info -o E:\Live-Inventory
.\kumade.exe live-info --dataset Processes --dataset TcpConnections -t jsonl -o E:\Live-Network
```

Use a new output directory. Standalone query concurrency defaults to two
workers; the collection integration also uses at most two. Provider failures
are explicit rather than empty success. See [live inventory](../live-info.md)
and its [generated field reference](../collection/live-datasets.md).
'''),
    'collect-test': ('Discover files and write a plan without copying evidence', r'''Pass `--image FILE` to open an E01 or DD file directly. See [collecting from disk images](../collection/offline.md#disk-images).

Use the [collection policy table](../collection/policy.md) to choose selectors, sensitivity tags, source OS and size limits. `-A` starts with all compatible catalogue definitions. Use `--include-category` and `--exclude-category` with either starting set.

On a busy host, use [`--low-priority`](../collection-wizard.md#low-priority) to reduce contention while planning and limit optional scans to two workers. `-b` also suppresses stdout.

A plan with `-f core` runs the file scan to estimate the matching files. A plan with `-p extended` records the process-scan choice without reading process memory.

Preview [AI assistant data](../collection/ai-assistants.md) with `--ai` to see the combined scope or `-a windows.ai` for the AI group alone.

Preview [Windows application activity](../collection/apps.md) with `-a windows.apps` and larger content with `-a windows.app-content`. To see their effect on a normal plan, use `--apps` or `--app-content`.

Preview [communication activity](../collection/comms.md) with `-a windows.comms` and content with `-a windows.comms-content`. Use `--comms` or `--comms-content` to see overlap with the normal collection. The activity group includes sensitive Signal settings. Full Thunderbird profiles require separate selection.

Preview [additional browser activity](../collection/browsers.md), caches and full profiles separately with `-a windows.browser-activity`, `-a windows.browser-content` or `-a windows.browser-profiles`. To estimate the combined size with normal collection, use `--browser-activity`, `--browser-content` or `--browser-profiles`.

Preview [server logs and content](../collection/servers.md) separately with `-a windows.server-logs` and `-a windows.server-content`. Add `--server-logs` or `--server-content` to include them in a normal plan.

Preview [software and package evidence](../collection/software.md) with `--software`, `--software-content` or `--appx-packages`. Check the size and private data in package folders before collecting them.

Preview [storage evidence](../collection/storage.md) with `--storage`, `--storage-content`, `--wsl` or `--vss-store-files`. Check the size of virtual disks and VSS backing files before collecting them.

Preview [security logs](../collection/security.md) with `--security-logs` and additional quarantine files and settings with `--security-content`. Use `-a windows.security-logs` to focus the disk plan on logs without the default Defender quarantine.

Estimate [network and VPN evidence](../collection/network.md) with `--network-logs` and `--network-profiles`. Preview `--print-jobs` and `--mobile-backups` separately before copying documents or device backups.

Preview [remote access evidence](../collection/remote.md) with `--remote-logs`, `--remote-profiles`, `--remote-content` and `--remote-binaries`. Check the file list before copying private sessions or program files.

Estimate [Windows logs and traces](../collection/logs.md) with `--system-logs` and `--system-traces`. Check `--wer-content` separately for large crash attachments.

Preview [account activity](../collection/accounts.md) groups with `--account-logs`, `--account-profiles` or `--account-history`. Check which user profiles match before collection.

Estimate [startup files, program locations, drivers or WMI backups](../collection/persistence.md) before collection. Files added by the hunt are outside this estimate.

Estimate [file and transfer history](../collection/files.md) separately from `--file-content` and `--sync-content`. Local sync folders can be large.

Preview [execution evidence](../collection/execution.md) and saved `--clipboard` data separately. The usual selection already includes some shell histories.

Write the discovery plan to a local directory with `-o DIR`. Preview selected files and streams without copying their contents. The default format is JSON. Use `--plan-format csv` for spreadsheet output.
Each source line gives its ID, computer, root, acquisition mode, and planned file/stream counts and sizes.
Each artifact line gives its name, ID, and matches. Both lists show size first, followed by the file/stream count.
Green rows appear first, largest known byte count first. For a partial estimate, the line shows the known subtotal and the number of unknown sizes.
Blue means every matched size is unknown, orange means no matches or no sources, and red means the artifact was excluded. Ties are sorted by name.
“No matches” means discovery found no candidates in the locations it searched. Incomplete coverage is marked separately.
A file or stream may match several artifact families. The overall total counts it once.
Excluded items show how to enable them. High-entropy binaries appear with `-e` or `--high-entropy` and the process scan with `-p` or `--scan-processes`. Active pagefiles appear under live acquisitions and are paired with RAM using `-m`. The separate live acquisitions list shows RAM, its paired files, live inventory and YARA. `-m` selects the RAM phase for a live collection. Previewing it does not run DumpIt or add hypothetical bytes to the disk totals. `Plan.json` records these choices under `MemoryRequested` and `LiveAcquisition`.

When RAM capture is selected, the console preview shows the planned filename. With `-m` it is `Memory.dmp`, and adding `--memory-compress` selects `Memory.zdmp`. The filename is recorded in `LiveAcquisition.MemoryOutputFile` in JSON and `MemoryOutputFile` in the CSV summary. With RAM capture disabled, the JSON field is omitted and the CSV cell is empty.

Live previews list skipped Windows recovery partitions (WinRE) as `Excluded`. Add `--include-recovery-partitions` to preview their artifacts too.
The discovery issue total is broken down by status. Use `-q` to skip the console breakdown.

The CSV preview writes five UTF-8 tables directly in the output directory:

| File | Contents |
|---|---|
| `Plan-Files.csv` | One row per file or named stream, with source and relative paths, artifact IDs, size in bytes, UTC timestamps and the expected SHA-256 when available. A blank size means unknown. A zero means an empty file or stream. |
| `Sources.csv` | One row per source, with the host, root, scope and available snapshot details. Image sources include the volume offset and length in bytes. Profile path lists are JSON arrays within a cell. |
| `Coverage.csv` | One row per source and artifact family with the number discovered, status and reason. |
| `DiscoveryIssues.csv` | One row per issue with the source, path, status and reason. A header-only file means discovery recorded no issues. |
| `Plan-Summary.csv` | Plan creation time, catalog hash, file and byte totals, and which live acquisitions or scans were requested. |

Rerunning a preview refreshes the reports for the selected format. Switching formats leaves the earlier format in place. `collect` always writes JSON for evidence verification.
[`--scan-files`](scan-files.md) performs real file reads and YARA evaluation during preview. It writes `YaraFileSummary.json` and `YaraFileDetections.csv` alongside either plan format. Acquisition fields stay empty until a real collection.
With `--high-entropy`, the run also refreshes its entropy reports.

Add `-u` or `--unsigned-pe` to check `.exe` signatures and Windows catalogs without copying the binaries. This check is off by default. Review `UnsignedPE.csv`, `UnsignedPE.jsonl` and `UnsignedPESummary.json`. The scan reads the selected files. `AdditionalBytes` counts only new candidates. See [signature checks and scope](collect.md#collect-unsigned-exe-files).
The files that persistence entries start are listed as found during collection. `collect-test` does not copy registry hives to hunt them; run [`hunt-persistence`](hunt-persistence.md) to preview the entries.
Use a separate plan directory when working alongside an existing evidence collection.
The plan describes the files present at discovery time. `collect-test` does not create VSS snapshots.

```powershell
.\kumade.exe collect-test --volume C: -a windows.prefetch -o E:\Plans\Prefetch
.\kumade.exe collect-test -d D:\Case\C --computer HOST01 -o E:\Plans\Offline
.\kumade.exe collect-test --plan-format csv -o E:\Plans\Spreadsheet
```

Logical estimates can overlap by family. Locked/raw-only sizes may be unknown
or require metadata reads; planning does not hash every payload to estimate it.
Read [size estimation](../collection-wizard.md#size-estimation).
'''),
    'receive-sftp': ('Receive evidence through a temporary upload-only SFTP account', r'''Start one listener for a single collector or add `--collectors N` for multiple
computers. Each source gets a temporary upload-only credential, separate storage
and independent readback verification. The receiver prints one host-key
fingerprint shared by all sources.

```powershell
.\kumade.exe receive-sftp --listen 0.0.0.0:2222 --allow-ip 192.0.2.20 --output D:\Evidence --expires 2h
```

Replace the example source address with the collector's actual address.
The password is printed once: do not put it in shared logs. Pin the displayed
host key on the collector. The default listen address is loopback; an explicit
interface is required for remote collection.

The receiver can also be built from source on Linux. Follow the complete
[receiver guide](../SFTP-Receiver.md) for quotas, expiry, receipts and recovery.
Keep both the collector and receiver running for automatic reconnect after a network interruption.
'''),
    'sigma-scan': ('Scan IIS web logs with Sigma rules, live or from offline evidence', r'''Kumade finds IIS logs in the same way as `collect`, including the log folders that `applicationHost.config` moves elsewhere, and checks every web request against Sigma rules. It reads the logs in place without copying them. With no input option, a native Windows build scans the fixed volumes of the running system. Run it elevated so that the IIS log folders can be read.

```powershell
.\kumade.exe sigma-scan -o E:\SigmaScan
.\kumade.exe sigma-scan --volume D: -o E:\SigmaScan
.\kumade.exe sigma-scan -d F:\Mounted\C --computer WEB01 -o E:\SigmaScan
.\kumade.exe sigma-scan --image E:\Case\WEB01.E01 --computer WEB01 -o E:\SigmaScan
.\kumade.exe sigma-scan --logs E:\Case\IISLogs --format jsonl -o E:\SigmaScan
```

For a Kumade collection, use `--logs` on the host folder or `-d` on a drive folder such as `C` inside it.

Use `-d` for a mounted Windows volume or a collected drive folder, `--image` for a raw DD file or physical E01 segment set, and `--logs` for a `.log` file or a folder of logs. Kumade looks for IIS `.log` files with standard names (`u_ex*.log`) or in a `W3SVC<n>` folder. Other `.log` files must declare their W3C fields in the first 4 KiB. Kumade skips FTP, SMTP and NNTP logs.

Site access logs require a `#Fields:` header containing `cs-uri-stem`. Preserve the headers when collecting logs so that changes in field order are recorded.

Kumade also reads HTTP.sys error logs with a `#Fields:` header declaring `cs-uri` and `s-reason`. Look in `Windows/System32/LogFiles/HTTPERR`. Filter `LogType` for `HTTPERR`, then check `ErrorReason` and `QueueName`. HTTP.sys can record an error before the request reaches IIS. A missing status does not establish the outcome. Single-record Sigma rules run on these errors. IIS correlations exclude them.

`LoggedURI` preserves the complete `cs-uri` value recorded by HTTP.sys. HTTP.sys may already have decoded or truncated it, so the split into `URIStem` and `URIQuery` at the first `?` is a best estimate.

If an HTTPERR record matches a base rule used in a custom correlation, the scanner warns once per scan and counts suppressed alerts. Set `generate: true` in the Sigma `correlation` block to keep individual alerts. HTTPERR records remain outside the correlation.

For HTTPERR, the NemesIIS payload rule checks the full URI for `#End ExternalSource` together with a code marker such as `Response.Write`. A directive alone can appear in a documentation search. The IIS success and slow-error rules only evaluate site access logs.

Standard names such as `httperr1.log` also support headers after the first 4 KiB. Headerless logs are unsupported. In `ScannedLogs`, `Requests` counts site requests and `HTTPERRRecords` counts HTTP.sys errors separately.

For correlation, Kumade uses the server name from `s-computername`, the live computer name or the offline label supplied with `--computer`. If the name is unknown, Kumade groups rotated logs in the same folder and keeps separate source directories apart. Use `--computer` only when all inputs belong to one computer. If a path contains invalid UTF-8 bytes, `SourceFile` shows the escaped bytes with an `escaped:` prefix.

Kumade includes 13 generic SigmaHQ webserver rules and checks for NemesIIS (CVE-2026-142748) and IIS2Bleed (CVE-2026-145705). The IIS2Bleed correlation looks for an 8.3 short-name request followed by a partial-content response to the same client on the same site within five minutes.

The [shared IIS rules](https://github.com/Yamato-Security/iis-sigma-rules) look for SQL injection, cross-site scripting, OS command injection, path traversal and server-side request forgery in the decoded URI. The six payload rules suppress ordinary `404` responses. When the payload matches, they still alert on `404.5`, `404.11`, `404.18` and `404.19` because IIS request filtering may have blocked the attempt. Keep `sc-substatus` when exporting logs. Standard W3C logs omit POST bodies.

The rules also detect Exchange ProxyShell routing, unusual POSTs to static Exchange resources, SharePoint ToolShell indicators, wildcard probes for 8.3 filenames and POSTs to the F5 iControl Bash endpoint. These checks use IIS logs. Keep `cs-uri-query` and `cs(Referer)` when available.

Other rules flag requests for sensitive paths, forced browsing, scripts in upload folders and scanner user agents. A `304` response contains no file content. A successful `PUT` to a script path has higher priority than a WebDAV `MOVE` or `COPY`. Check file activity to identify the destination. The password guessing rule looks for at least 20 failed IIS logons from one client on one site within five minutes.

Use `--rules` to add webserver rules, including correlations. Kumade skips rules for other log sources. Run `kumade sigma-scan --rule-notices` for the source and license of each built-in rule.

The CVE-2026-105519 rule checks `cs-uri-stem` and `cs-uri-query` together for a traversal pattern at the query boundary. It flags attempts even if the server returns an error. A `200` response alone cannot prove an authorization bypass.

The IIS2heal rules help prioritize three kinds of requests.

- **NemesIIS indicators.** The rules look for payload fragments and unusual path structures. Searching for the word `NEMESIIS` alone does not trigger a payload alert. A 2xx response with indicators is rated `high`, including 202 and 207. A separate rule flags selected redirects and errors that took at least 50 ms or lack timing data. Neither status nor duration proves execution. Check ASP.NET events, worker processes and file changes.
- **Possible web shell or output paths.** A matching filename with a 200 or 206 response is rated `high`. Other or missing statuses, including 304 and 500, are rated `low`. Verify file existence and contents independently.
- **Possible CVE-2026-105519 bypass.** Within a 30-minute window, the same client receives a 302, 401 or 403 and then a 200 on an unusual spelling of the same page on the same site. The original `cs-uri-stem` values must differ. A query change alone does not count. A separate rule flags individual 200 responses to unusual paths. Both checks require a recorded `-` in `cs-username` on the 200 response. A missing column leaves the username unknown. Applications may authenticate users independently of IIS.

Keep `cs-uri-query`, `c-ip`, `sc-status`, `time-taken` and `cs(User-Agent)` in the log. The query helps distinguish other indicators from possible bypasses. Enable `s-sitename` for central W3C logging. Kumade skips site-based correlation when an unnumbered `W3SVC` directory lacks a usable site name. Preserve per-site folders when copying logs so that requests from different sites remain separate.

The result directory holds two tables:

| File | Contents |
|---|---|
| `SigmaAlerts.csv` | One row per rule match, with the request, the rule title, ID, level, author and source. Several rules can match one request. Correlation alerts follow the single-request alerts. |
| `ScannedLogs.csv` | Each log read, with its status (`Scanned`, `Partial`, `ReadError`, `NotWeb` or `UnsupportedFormat`) and its request and malformed row counts. Discovery failures include the affected path and reason (`Failed` or `Unsupported`). |

`--format jsonl` writes the same tables as `.jsonl` files. Matches alone do not change the exit code.

- `0` means the scan completed and read all discovered web logs.
- `3` means coverage was incomplete, even if no web logs could be read. Kumade keeps the results from readable logs. Check `ScannedLogs` for inaccessible folders, unreadable partitions and other errors.
- `2` indicates an error such as an invalid input path, or a completed search that found no IIS web logs.

A match is a lead to investigate, not proof of compromise. To keep the logs as evidence, collect them with `collect` (the `windows.iis` artifact family).

## Review Sigma alerts

```powershell
.\kumade.exe sigma-scan --logs E:\Case\IISLogs -o E:\SigmaScan -H E:\Reports\Sigma.html
```

Add `-H` (`--html-summary`) to save a standalone HTML report alongside the CSV or JSONL tables. Use **All levels** to select a severity and **All log types** to switch between IIS and HTTPERR. Choose **Open rule** for the bundled YAML and **Upstream** for the detection it was based on.

Treat this unencrypted report as evidence. URLs and query strings may contain sensitive information. See [automatic analysis during collection and report limits](../output/html-summary.md#review-sigma-alerts).
'''),
    'scan-files': ('Scan live Windows volumes, a directory or a file with YARA', r'''Use `scan-files` for a report without copying the matches. Use [`collect --scan-files`](collect.md) to preserve matching files alongside the normal evidence. Both use Boreal, the same Rust YARA engine as Juntei. [`scan-processes`](scan-processes.md) examines live process memory separately.

## Choose the input

Run as administrator on Windows to scan local fixed volumes. Save the reports on a separate drive. Repeat `--volume` to select specific volumes. Kumade normally skips the secondary destination volume and recovery partitions. It can retry a locked file through raw NTFS when scanning a live NTFS volume. Access to protected or encrypted content can still fail.

```powershell
.\kumade.exe scan-files --volume C: --ruleset core -o E:\IR\Workstation
.\kumade.exe scan-files -d C:\Users\Public -r E:\Rules -t jsonl -o E:\IR\Public
.\kumade.exe scan-files -f C:\Temp\sample.bin -r E:\Rules\triage.yar -o E:\IR\Single
```

With `-d` or `-f`, Kumade uses ordinary file access on Windows, Linux and macOS. Use `--computer` to identify an offline source. Select a new output directory outside the input tree with an existing parent.

```bash
./kumade scan-files -d /mnt/windows --computer HOST01 -r ./rules -o ./file-results
```

## Select rules and control the cost

- Choose `--ruleset core`, `--ruleset extended` or `--ruleset full`. A matching bundled pack runs offline. A standard binary downloads Core by default. Pin a dated release with `--rules-release YYYYMMDD` for repeatable scans.
- For offline use, pass `--rules` with a [Forge ZIP](update-rules.md), a UTF-8 rule file or a directory. Kumade reads the ZIP in memory. Directory rules load recursively in sorted order from `.yar` and `.yara` files. Use self-contained rules. Includes are disabled and compilation errors stop the scan.
- By default, two workers share a 256 MiB input buffer budget. `--max-file-mib` changes both the largest file accepted and that shared budget. Rule compilation and evaluation need additional memory. `-T` controls parallelism and `--timeout` sets the evaluation deadline per file in seconds (default 60).
- Use `--exclude 'Windows/Temp/**'` to skip a source-relative glob. Repeat it for other paths. Matches are case-insensitive. The scanner skips links, reparse points, the running collector, the rule inputs and its own output.
- Kumade reads each eligible regular file in full. It scans the unnamed stream as stored, without unpacking archives or carving deleted records. Run Juntei's `yara-scan` on a collected `$MFT` to examine individual resident streams.

## Read the results

| Output | What to check |
|---|---|
| `YaraFiles.csv` | Review the path relative to its source, size, SHA-256, read method, elapsed milliseconds, status and reason. Check `SizeLimit` and `Excluded` before interpreting a zero-hit result. |
| `YaraDetections.csv` | One row per matching rule and file. Review tags, metadata and the first byte offset per pattern for up to 16 patterns. The report omits matched bytes. |
| `Summary.json` | Check the rule source and hash, settings, warnings, scanned files, incomplete files and matches. `RunStarted.json` identifies the input roots. A missing summary means the run did not finish. |

YARA detections include `Level`, `Score`, `Quality` and [image metadata](../output/html-summary.md#inspect-a-matched-image) (`Signed`, `OriginalFileName`, `Publisher`, `SHA256` and `ImpHash`). See [how Kumade rates hits](../output/html-summary.md#yara-levels) and [review alerts in the HTML report](../output/html-summary.md#investigate-alerts).

Select `-t jsonl` for JSON Lines tables. Exit code `0` means the selected scope completed, `3` means a partial scan (including no eligible files), and `2` means a setup or command error. A rule match alone does not change the exit code. Investigate the file and its context before treating it as malicious.

## Preserve matching files

Add `-f core` to a collection to scan files. Add `-p extended` for a separate live process scan. See [bundle selection and limits on additional copies](../collection/policy.md#choose-yara-forge-bundles).

```powershell
.\kumade.exe collect-test --volume C: --scan-files --yara-rules E:\Rules -o E:\Plans\HOST01
.\kumade.exe collect -w --volume C: --scan-files --yara-rules E:\Rules -o E:\Evidence
.\kumade.exe collect -w -p --scan-files --yara-ruleset extended --yara-max-file-mib 512 --yara-file-timeout 120 --yara-exclude "Windows/Temp/**" -o E:\Evidence
```

The file hunt is off by default. It searches the selected volumes or directories independently of the catalog filters. A narrow `--artifact` selection does not limit this scan. `--image` is unsupported. Mount the image read-only and use a directory input. A preview performs the scan without copying files.

## Check the setup before collecting

Both `collect` and `collect-test` check `--yara-rules`, `--yara-release` and `--yara-exclude` before discovery. An inaccessible local input, a directory without `.yar` or `.yara` files, an invalid release date or a malformed glob stops the command with exit code `2` before it creates output. Use `latest` or a calendar date such as `20261122`. The standalone commands call this option `--rules-release`.

Kumade checks release availability and compiles rules at scan time. A network failure, missing release or compilation error at that stage leaves earlier evidence sealed in a partial collection (exit code `3`). Check `YaraFileSummary.json` for the file scan error. A local rule pack or a matching bundled pack allows offline use.

## Avoid scanning earlier collections

Save evidence on a separate drive. If you allow output on a scanned volume, both preview and collection keep existing files under `-o` in scope. For example, using the Desktop as the output parent leaves the rest of the Desktop visible. Kumade skips the current run and warns if it finds earlier collection metadata in a sibling directory. A folder with those filenames could also contain unrelated evidence.

After confirming which run to skip, add a source-relative exclusion such as `--yara-exclude "Users/Analyst/Desktop/HOST01_2026-12-10_09-30-00/**"`. Repeat the option for each earlier run. The exclusion applies to the YARA file scan only. Catalog collection is independent.

## Verify the collection

In a collection, hot evidence and ordinary catalog files come first. File and process scans can each use a different YARA Forge bundle. When they share a rule source, Kumade can reuse the compiled rules with separate evaluation settings. Kumade scans available preserved copies and reads other files from the selected source. Each new matching path enters the normal copy, hashing and delivery workflow once, regardless of the number of hits.

Review `YaraFileSummary.json` and `YaraFileDetections.csv` in the collection's `ScanResults` folder. Use `ObservationId` to join the detections to the manifest. Compare `SHA256` with `AcquiredSHA256`. A false `HashMatchesAnalysis` means the bytes differ, for example because the source changed after upload. The collection is partial. A blank comparison means no captured hash was available. Check `DiscoveryIssues.csv` for failures and oversized files. Protect the output and avoid executing recovered files.
'''),
    'scan-processes': ('Scan running Windows processes with YARA Forge or local YARA rules', r'''Run a native Windows build with suitable privileges. This is a live memory
scan, not disk-file scanning or an offline RAM-image parser.

```powershell
.\kumade.exe scan-processes -o E:\Yara-Core
.\kumade.exe scan-processes --ruleset full --rules-release 20261122 -o E:\Yara-Full
.\kumade.exe scan-processes --rules .\local.yar --pid 1234 -t jsonl -o E:\Yara-Selected
```

Matching bundled packs load offline; standard binaries download Core. Pin a release or provide local ZIP/source rules for
repeatability. Protected/inaccessible processes, read gaps, exits and timeouts
remain visible. A match is a lead; no match is not a clean bill of health.
Use [`scan-files`](scan-files.md) to check files on disk. For both hunts in one collection, use `collect -w -p --scan-files -o E:\Evidence`.
See [process-memory scanning](../yara-process-scan.md) for evaluator semantics,
chunk boundaries and rule-selection limitations.

YARA detections include `Level`, `Score`, `Quality` and [image metadata](../output/html-summary.md#inspect-a-matched-image) (`Signed`, `OriginalFileName`, `Publisher`, `SHA256` and `ImpHash`). See [how Kumade rates hits](../output/html-summary.md#yara-levels) and [review alerts in the HTML report](../output/html-summary.md#investigate-alerts).

Use `--ruleset` with the standalone command. In a collection, use `--scan-processes full` to select Full for processes and optionally `--scan-files core` to select Core for files. The results are sealed with the collection. See [bundle selection](../collection/policy.md#choose-yara-forge-bundles).
'''),
    'update-rules': ('Download or update a compressed YARA Forge rule package', r'''Download one versioned Core, Extended or Full ZIP and validate its release-asset
SHA-256 and compilation before saving it. Existing different contents are refused.

```powershell
.\kumade.exe update-rules --ruleset core
.\kumade.exe update-rules --ruleset extended
.\kumade.exe update-rules --ruleset full
```

The same ZIP works offline with [`scan-files --rules <ZIP>`](scan-files.md) and `collect --scan-files --yara-rules <ZIP>`.
Use the ZIP path printed by the command with `scan-processes --rules <ZIP>` or
`collect --scan-processes --yara-rules <ZIP>`. Without `-o`, download beside the
executable, without creating a subdirectory. Updating does not rewrite the embedded executable.
See [compressed/offline rules](../yara-process-scan.md#compressedoffline-rule-inputs-and-updates).
'''),
    'verify': ('Verify the integrity of a local Kumade collection', r'''Read the saved collection, validate seals/accounting and compare retained
payload hashes without reading original source evidence.

```powershell
.\kumade.exe verify E:\Evidence\HOST01_2026-11-25_09-00-00
```

Kumade checks the [case records](../output/verification.md#case-records) and displays any case ID, examiner and notes after verification succeeds.

For containers, inspect a read-only mounted run directory using the
[container guide](../output/index.md). For SFTP, use the trusted receiver or `verify-delivery`. For S3, use
`verify-s3` with the collector’s printed URI and SHA-256. A verified partial collection remains partial.
Read [verification semantics](../output/verification.md).
'''),
    'verify-delivery': ('Verify an SFTP delivery locally and optionally reconstruct files', r'''Use the trusted receiver's files after the upload credential is revoked.
Obtain the final delivery object's name and SHA256 independently from the
collector. A new receipt is required; restoration is optional and needs extra space.

```powershell
.\kumade.exe verify-delivery --incoming D:\Evidence\SESSION\incoming `
  --delivery UUID-delivery.json --delivery-sha256 COLLECTOR_PRINTED_SHA256 `
  --receipt D:\Evidence\NewReceipt.json --uploader-revoked
```

Add `--restore D:\Evidence\RestoredCase` for a separate working copy, or use `--e01 FILE` or `--vhdx FILE` for a verified receiver-side image. On macOS and Linux, Kumade writes the image directly using its built-in libraries. See [E01 export](../SFTP-Receiver.md#export-a-verified-delivery-to-e01) and [VHDX layouts and metadata](../SFTP-Receiver.md#export-a-verified-delivery-to-vhdx). Replace
all example identifiers and paths. Do not reconstruct files over the originals.
The verifier checks stored/decoded hashes and metadata bindings; it does not
prove source authenticity or atomic acquisition.

For an [image ZIP on the receiver](../SFTP-Receiver.md#package-a-receiver-image), add `--zip` or `-Z encryption-key.pub` to the image export. The independent `--receipt` file stays in plaintext.

See [SFTP receiver verification/restoration](../SFTP-Receiver.md#independent-readback-and-restoration)
and [remote output](../SFTP.md).
'''),
    'resume-s3': ('Resume phased S3 uploads from a protected workspace without reading original sources', r'''Supply the protected workspace printed by the collector and the original S3 destination. The uploader reuses acknowledged chunks and never rereads a live source. See [hybrid collection](../S3.md#hybrid-collection) and [full phased recovery](../S3.md#recoverable-phased-collection).
'''),
    'verify-s3': ('Verify an S3 collection against its delivery hash and optionally restore it', r'''Use a separate read role to verify the full delivery or an individual phase using its URI and SHA-256 printed
by the collector. Choose a new local receipt path. Add `--restore DIR` to
reconstruct the collection. See [S3 setup and verification](../S3.md).
'''),
}


def refresh_translation(path, version, help_text):
    """Copy the regenerated help snapshot into a translated command page, keeping its prose."""
    if not path.exists():
        return
    text = path.read_text(encoding='utf-8')
    block = '\n'.join(('    '+line if line else '') for line in help_text.splitlines())
    text, count = re.subn(r'(    ```text\n).*?(\n    ```)', lambda m: m[1]+block+m[2], text, count=1, flags=re.S)
    if count != 1:
        raise SystemExit(f'{path}: no help snapshot to refresh')
    text = re.sub(r'`kumade \d+\.\d+\.\d+[^`]*`', '`'+version+'`', text)
    path.write_text(text, encoding='utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    args = parser.parse_args()
    binary = args.binary.resolve()
    env = dict(os.environ, NO_COLOR='1', COLUMNS='100')
    def run(*options):
        result = subprocess.run([str(binary), *options], check=True, capture_output=True, encoding="utf-8", env=env)
        return '\n'.join(line.rstrip() for line in result.stdout.splitlines()).strip()+'\n'
    # Use the same ID-based priority as the wizard. Some paths within a
    # selector are acquired sooner, e.g. a live DB in a large profile.
    stages = {}
    for line in run('list-artifacts','--builtin').splitlines():
        match = re.search(r'\[([A-Za-z0-9]+\.[A-Za-z0-9]+) · Stage ([0-9]+)(?: · .*)?\]$',line)
        if match:
            stages.setdefault(match[1], set()).add(int(match[2]))
    if not stages:
        raise SystemExit('No acquisition stages in list-artifacts --builtin')
    (ROOT/'website/collection-stages.json').write_text('{\n'+',\n'.join(
        f'  "{selector}": {sorted(values)}' for selector,values in sorted(stages.items()))+'\n}\n')
    version = run('--version').strip()
    destination = ROOT/'docs/commands'
    help_dir = destination/'help'
    help_dir.mkdir(parents=True, exist_ok=True)
    root_help = run('--help')
    # The snapshots follow the menus exposed by the binary, including when run under emulation.
    offline_menu = not any(line.split()[:1] == ['live-info'] for line in root_help.splitlines())
    suffix = '-linux' if offline_menu else ''
    (help_dir/('kumade'+suffix+'.txt')).write_text(root_help, encoding='utf-8')
    for name, (title, explanation) in PAGES.items():
        help_text = run(name, '--help')
        platform_options = name in ('collect', 'collect-test', 'forensic-copy', 'scan-files', 'hunt-persistence')
        canonical_help = help_dir/(name+'.txt')
        if platform_options and offline_menu:
            (help_dir/(name+'-linux.txt')).write_text(help_text, encoding='utf-8')
            help_text = canonical_help.read_text(encoding='utf-8')
        else:
            canonical_help.write_text(help_text, encoding='utf-8')
        page = '# `'+name+'`\n\n'+title+'.\n\n'+explanation.strip()+'\n\n'
        page += '## Full command help\n\n'
        page += 'Snapshot from `'+version+'`. Check your binary\'s `--help` when using a different source/release revision.\n\n'
        label = 'Show Windows help' if platform_options else 'Show full help'
        page += '??? info "'+label+'"\n\n    ```text\n'
        page += '\n'.join(('    '+line if line else '') for line in help_text.splitlines())+'\n    ```\n\n'
        if platform_options:
            page += '[Windows help](help/'+name+'.txt) · [Linux offline help](help/'+name+'-linux.txt).\n'
        else:
            page += '[Download plain-text help](help/'+name+'.txt).\n'
        (destination/(name+'.md')).write_text(page, encoding='utf-8')
        refresh_translation(destination/(name+'.ja.md'), version, help_text)
    index = ['# Commands', '',
             'Run `kumade.exe` or `kumade.exe -h` for the command list. '
             'Run `kumade.exe check-support` for the support report. Add `-h` to any command to see its usage and options. '
             'Collection flags also work without writing the `collect` subcommand.', '',
             '[Short option reference and examples](../getting-started/common-use-cases.md#short-options)', '',
             '| Command | Purpose |', '|---|---|']
    for name, (title, _) in sorted(PAGES.items()):
        index.append('| [`'+name+'`]('+name+'.md) | '+title+' |')
    index += ['', '[Windows command list](help/kumade.txt) · [Linux command list](help/kumade-linux.txt). '
              'Linux supports raw imaging of unmounted partitions and artifact collection from mounted Windows volumes. Live inventory, '
              'VSS and process-memory scanning require Windows. See [offline collection](../collection/offline.md).', '',
              'These pages describe current source behavior. A release sharing the same version label may predate recent flags.', '',
              'Start with [installation](../getting-started/index.md) or [your first collection](../getting-started/first-collection.md).', '']
    (destination/'index.md').write_text('\n'.join(index), encoding='utf-8')
    (ROOT/'website/command-reference.json').write_text(json.dumps({'Version':version, 'Commands':sorted(PAGES)},indent=2)+'\n')
    print('Generated',len(PAGES),'command pages and help snapshots from',version)


if __name__ == '__main__':
    main()
