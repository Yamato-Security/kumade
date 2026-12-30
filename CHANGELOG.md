# Changelog

## Unreleased

- Record a case ID, examiner and ordered notes in sealed collections from the wizard or with `--case`, `--examiner` and repeatable `--note`. Verification displays the details and the SFTP delivery descriptor includes them. Add `--case-in-name` to append the ID to generated local names. Shortcuts made with `custom-collector` can carry the same details.
- Lower CPU and I/O priority and cap acquisition at two workers with `collect -b` or `collect-test -b`. Use `--low-priority` or either collection wizard to keep progress visible. `Kumade/Run.json` records the applied settings and any warnings.
- `-k` (`--dpapi`) also collects the `Local State` files of Chromium browsers and Electron apps, which hold the DPAPI-protected key of their saved passwords and cookies. With the hives and WLAN profiles of the standard collection, a collection made with `-k` has the files Juntei's `parse-dpapi` reads. Tests now plan DPAPI files in SYSTEM's and the service accounts' profiles.
- Document the default and exclusion settings for the sensitive DPAPI group. Add regression tests for these settings and for a synthetic offline file marked Hidden and System on Windows. Collection behavior is unchanged.

## 1.3.0 — Christmas Release — 2026-12-25

The built-in catalog now has **816 definitions** across 22 topics. Kumade enables 59 by default and offers 757 more as opt-ins. Use `kumade collect-test -A -o E:\Plan` to preview all compatible definitions before narrowing the scope.

**Upgrading from v1.2.0?** Use `--vss-snapshots` or `-s` for historical snapshots. On `collect`, `-H` now writes a separate, unencrypted HTML report.

### Collection policy and reporting

- Add [Sigma alerts](docs/output/html-summary.md#review-sigma-alerts) to the standalone HTML report. `collect -H` checks collected IIS W3C and HTTPERR logs with the bundled rules as it copies them, and `sigma-scan -H` writes a filterable report alongside its CSV or JSONL. Each alert links to the bundled rule and to the original detection it was based on. Persistence Hunter alerts link to their check definitions.
- Tag file and process YARA matches with their [YARA Forge tier](docs/output/html-summary.md#filter-by-yara-forge-tier) and choose **Core only** in the HTML report to review the narrower rule set first after a Full or Extended scan. Kumade infers the tier offline from each rule's metadata. The CSV and JSONL results are unchanged.
- Select catalogue evidence by category, subcategory or sensitivity with `collect` and `collect-test`. Start with the normal selection or use `-A` to include all four tags (`Default`, `Sensitive`, `PotentiallyMalicious` and `Large`). Set cumulative limits with `--max-size` and review the selected source OS and omissions in the plan and HTML report. The [collection policy table](docs/collection/policy.md) links each selector to its definitions.
- Keep both YARA scans opt-in. Choose file and process bundles independently, for example `-f core -p extended`, or share a bundle with `-f -p -R full`.
- Group the [catalogue](docs/collection/index.md) by investigation topic. Keep sensitive opt-ins separate when labels change. Preview extra bytes for overlapping groups and inspect shared files in the HTML report. Use explicit flags for scripted runs because the wizard questions have changed.
- Add `collect --html-summary <FILENAME>` (`-H`) for a [standalone HTML report](docs/output/html-summary.md) with interactive size and file counts, artifact and file details, host information, live inventory and collection results.
- Add an interactive [Alerts section](docs/output/html-summary.md#investigate-alerts) to the standalone HTML report. Filter file and process YARA matches and Persistence Hunter alerts by severity, rule or target. YARA detections now include `Level`, `Score` and `Quality` in CSV and JSONL.
- Add `Signed`, `OriginalFileName`, `Publisher`, `SHA256` and `ImpHash` to YARA results. Scroll across the table, follow rule references and temporarily hide Microsoft-signed or other signed images.
- Separate suspicious persistence alerts from registrations needing review and routine inventory. Recognize legacy task caches and specific Windows components, group repeated targets, and raise priority when independent evidence agrees. Keep the profile severity and triage reason in each record.
- Check SYSVOL startup policies, suspicious ASP.NET pages and compilation evidence, and short-lived service registrations in System event 7045 and deleted registry keys.

### Acquisition and Windows compatibility

- Recover sharing-locked Windows boot stores and their transaction logs from live FAT32 volumes. Collect Windows Search gather and crawl logs and small Windows content delivery cache files in the first disk batch, retry previously observed live files that briefly disappear, and flag confirmed log replacements. Copy rotating Chromium Safe Browsing stores with active databases when collecting full profiles. Record the basic metadata available on FAT32 without reporting missing NTFS features as collection errors.
- Warn when a 32-bit collector runs on 64-bit Windows. WOW64 can hide native event logs, registry hives and scheduled tasks from live discovery. The warning recommends the matching native package, including `win-x64-legacy` on Windows 7.
- Fix Windows 7 live source discovery failing with `Cannot size ProfileImagePath: Windows error 87` before collection, persistence hunting, YARA file scans or IIS log discovery could start.
- Fix SFTP uploads from legacy Windows builds failing with socket error 10041 on Windows 7 before SP1. SSH host-key verification and the connection timeout still apply.
- Fix Windows 7 rejecting readable VSS snapshots during path validation. Kumade checks the opened handle against the requested snapshot device and never switches to live data.
- On Windows, retry alternate data stream discovery through the same raw NTFS volume or snapshot when Windows refuses access or reports a lock. A repeated failure appears once even if Persistence Hunter revisits the file.
- Retire pre-Vista and pre-Server 2008 acquisition paths, including the `windows.software.help-center` ID, old profile and Recycle Bin layouts, `.evt` logs and the old WMI repository. Custom catalogs can use `ExcludePatterns` to exclude a volume-relative path from a single definition.

### Windows artifact coverage

- Add 23 optional [execution and command history definitions](docs/collection/execution.md). Choose application traces (`--execution-traces`), shell histories (`--command-history`), transcripts and job results (`--command-output`) or saved clipboard files (`--clipboard`) independently.
- Add 35 optional [file and transfer definitions](docs/collection/files.md). Select file history (`--file-activity`), transfer client history (`--transfer-history`), documents and screen clips (`--file-content`) and local sync content (`--sync-content`) independently.
- Add 15 optional [persistence evidence definitions](docs/collection/persistence.md). Persistence Hunter also inventories classic Outlook VBA projects, reviews the Safe Mode alternate shell and recognizes 32-bit PowerShell profiles under `Program Files (x86)`.
- Add 17 optional [Windows account activity definitions](docs/collection/accounts.md). Choose diagnostic logs (`--account-logs`), profile settings (`--account-profiles`) and command history (`--account-history`) independently. DPAPI stays separate.
- Add 14 optional [Windows log definitions](docs/collection/logs.md) for management and diagnostic logs (`--system-logs`), existing ETW and performance traces (`--system-traces`) and WER attachments (`--wer-content`). Standard event logs and WER summaries keep their defaults.
- Add 196 optional [Windows remote access definitions](docs/collection/remote.md). Choose logs and session databases (`--remote-logs`), saved connections (`--remote-profiles`), session content (`--remote-content`) and program files (`--remote-binaries`) independently in `collect`, `collect-test` and `custom-collector`. Defaults stay the same.
- `--remote-logs` also collects Atera's agent package logs (`Packages\AgentPackage*\log.txt`), where the console terminal records every command and its output. `--remote-profiles` also collects a ScreenConnect client's `user.config` from user and system profiles.
- Add 27 optional [Windows network definitions](docs/collection/network.md). Choose network and VPN logs (`--network-logs`), profiles (`--network-profiles`), print queue files (`--print-jobs`) and Apple MobileSync backups (`--mobile-backups`) independently in `collect`, `collect-test` and `custom-collector`. Defaults stay the same.
- Add 47 optional [Windows security definitions](docs/collection/security.md). `--security-logs` adds endpoint logs, scan databases and application control policies. `--security-content` adds quarantine stores, analysis queues, files with known indicator names and selected settings. Both work with `collect`, `collect-test` and `custom-collector`. Default collection stays the same.
- Add 15 optional [Windows storage definitions](docs/collection/storage.md). Use `--storage` for the MFT mirror, exported NTFS records, boot and package hives, settings and sync records. Select `--storage-content`, `--wsl` and `--vss-store-files` separately for larger files. All four work in `collect`, `collect-test` and `custom-collector`.
- Add 26 optional [Windows software definitions](docs/collection/software.md). Use `--software` for installation, update and package records, `--software-content` for selected caches and larger stores, and `--appx-packages` for recursive package trees. All three work in `collect`, `collect-test` and `custom-collector` and leave the existing defaults unchanged.
- Add 47 optional Windows server definitions. Use `--server-logs` for application and audit logs or `--server-content` for selected settings, web files and larger stores. Both choices work in `collect`, `collect-test` and `custom-collector`. Existing server role defaults stay the same.
- Narrow the three default browser definitions to browsing and download history, including Firefox bookmarks, legacy WebCache databases and recovery files. Keep Outlook attachment copies (`Content.Outlook`) in `windows.outlook` and Office and Word files (`Content.MSO` and `Content.Word`) in `windows.office-cache` by default. Scripts that need the previous full profiles must now select them explicitly. Add separate `--browser-activity`, `--browser-content` and `--browser-profiles` choices for 51 Windows browser layouts in `collect`, `collect-test` and `custom-collector`. See the [browser collection guide](docs/collection/browsers.md) for migration examples.
- Add optional collection for 19 Windows communication clients and services. Use `--comms` for activity and `--comms-content` for larger files, or select one client with an ID such as `-a windows.comms.zoom`. Both groups default to off. The wizard shows their estimated sizes separately and counts overlapping files once in the total. Signal collection includes its sensitive `config.json` alongside the message database.
- Make full Thunderbird profiles (`windows.thunderbird`) opt-in. The wizard asks separately from Mail. The two communication groups can collect Thunderbird history or mail without including the profile's saved logins and key database.
- Add optional Windows application collection for 82 products. Use `--apps` for history, logs, databases and settings, and `--app-content` for selected backups, recordings, synchronized documents and caches. Both are off by default. The wizard and `custom-collector` offer separate choices. Use an individual ID such as `-a windows.apps.teracopy` to narrow the selection. Catalog patterns are checked at startup and compiled on first use.
- Add optional collection for 12 AI applications and Windows features. Use `--ai` to include their local data in a normal collection, `-a windows.ai` to select the group, or an application ID such as `-a windows.ai.codex`. The wizard and `custom-collector` offer the same opt-in. Existing developer and registry selections are unchanged. VS Code coverage includes `state.vscdb` chat indexes and legacy chat history, database companions, workspace metadata and separate GitHub Copilot transcripts.

### Dependencies and documentation

- Update dependencies for SFTP, S3, ZIP, XML and the 32-bit Windows event log reader. Update directory traversal on Linux and macOS.
- Update the IIS rules to [iis-sigma-rules 1.0.1](https://github.com/Yamato-Security/iis-sigma-rules/blob/v1.0.1/CHANGELOG.md), which renames the broad NemesIIS URI alert to `IIS Path Traversal or Suspicious ASP.NET URI`. Its rule ID, severity and matching logic are unchanged.
- Update the Sigma engine to [sigma-rust 0.7.5](https://github.com/Yamato-Security/sigma-rust/releases/tag/v0.7.5). `sigma-scan` checks large IIS logs about ten times faster, and `collect -H` adds about a second per 20 MB of IIS logs. The alerts are unchanged.
- Refresh the [collector comparison](docs/tool-comparison.md) with verified catalog counts, Windows 7 coverage, archive encryption, offline HTML reports and sensitivity filters.

## 1.2.0 — Winter Release — 2026-12-19

- Make the collection folder easier to read. Kumade's own records (the plan, run settings, manifests, coverage, discovery issues, errors, summary, seal and NTFS metadata inventory) are now in a `Kumade` folder. The persistence hunt and the unsigned EXE, high-entropy and file YARA scans save their reports in a `ScanResults` folder, and the process scan saves its reports in `ScanResults/YaraScan`. The drive folders, `LiveInfo`, `Memory` and `client_info.json` stay at the top level. `verify`, `verify-s3`, `verify-delivery`, `resume-s3` and `scripts/sftp_restore.py` still accept collections from earlier versions, which keep these files at the top level.
- Split any ZIP into numbered files of at most a given size with `--zip-split-mib`. For example, `--zip-split-mib 1024` writes `case.zip.001`, `case.zip.002` and so on. Plain, encrypted and image ZIPs are supported. Kumade applies the size limit to the archive volumes and temporary ZIP members, then verifies the complete set before publishing it. 7-Zip opens the first volume, and `decrypt` accepts the first `.zip.age.001` volume of an encrypted set.
- DPAPI master keys, saved credentials and vaults (`windows.dpapi`) are no longer collected by default. Add `-k` or `--dpapi` to include them, answer Yes to the wizard's DPAPI question or select `--artifact windows.dpapi`. `custom-collector` writes `--dpapi` into shortcuts that include them.
- Package a VHDX or a complete E01 segment set and its report in one verified ZIP. Add `--zip` for plain ZIP output or `-Z encryption-key.pub` for post-quantum encryption. Windows `collect`, the wizard, `custom-collector` and 64-bit `verify-delivery` support both options. Allow space for temporary unencrypted images on a protected destination.
- Encrypt a complete ZIP, including filenames and reports, with a post-quantum age public key (ML-KEM-768 + X25519). Use `collect --zip` with `-Z` or `--zip-recipient`, the collection wizard or `custom-collector`. On the analyst computer, run `create-encryption-keys` to generate the key pair and `decrypt` to recover the ZIP. Only the public key goes to the endpoint. Both commands refuse to overwrite existing output.
- `sigma-scan` now uses the same [IIS rules](https://github.com/Yamato-Security/iis-sigma-rules) as Juntei. New detections cover Exchange and SharePoint requests, short-name probes, the F5 iControl Bash endpoint, common web attacks, sensitive paths, WebDAV writes, scanners and password guessing. The URI rules preserve matching payloads blocked by IIS request filtering. Local rules can use `IISDecodedURI`.
- `sigma-scan` keeps the requests that correlation rules may report in a temporary file in the output folder instead of in memory, which roughly halves peak memory when a log has many matches.
- Resolve Windows drive letters for NTFS partitions in DD and E01 images using `SYSTEM\MountedDevices`. Collect registered NTDS and IIS locations on other partitions in the same image. A volume with a known letter is collected into a folder named after it, such as `C` or `D`, instead of `Volume-N`. Record the drive letter and its source in the collection plan. Use `--map-drive D=Volume-3` for a known assignment when automatic mapping is unavailable or incorrect. If multiple Windows installations share an image, Kumade flags ambiguous IIS and NTDS paths before following them into another installation.
- Follow the Active Directory database, log and checkpoint folders that a domain controller's registry names in `Services\NTDS\Parameters` (`DSA Database file`, `Database log files path` and `DSA Working Directory`). `windows.dc` now also collects the database files in those folders (`ntds.dit`, `edb*.log`, `edb*.jrs`, `edb.chk`, `temp.edb` and `*.jfm`), for example when the logs are on their own drive or in `C:\Windows\Logs`. Kumade reads the values from the registry on a live system and from the `SYSTEM` hive for directory and image input. A folder that can't be mapped to a selected volume, such as one on a network share, is listed in `DiscoveryIssues.csv`. Missing custom locations, unreliable control sets and unsuccessful hive recovery are reported without abandoning other readable evidence.
- Update the shared NTFS image reader to ys-vhdx-parser 1.5.0.
- Update compatible Rust crates and the third-party notices, including the stable releases of the SSH key and cipher libraries used for SFTP (`ssh-key` 0.7.0 with `russh` 0.66.2).
- Fix build warnings for unused volume space code on macOS and the older `binrw` dependency in the raw NTFS reader.

## 1.1.2 — Arashi Release — 2026-12-17

- Collect Group Policy preference history from `AppData/Local/Microsoft/Group Policy/History` in each discovered profile under `windows.gpo`.

## 1.1.1 — Arashi Release — 2026-12-16

- Add `custom-collector`. It asks the collection wizard's questions and saves a read-only Windows shortcut (`.lnk`) that runs the same collection without repeating the wizard. The shortcut starts the Kumade program in its own folder, so the folder can be copied to another drive or computer. It can ask for administrator rights when opened and saves to ZIP, VHDX, E01, a directory or SFTP.
- Enter `?` at any wizard question for an explanation. The questions now show it as a choice, for example `(y/N/?)`.
- Add `--pause-on-exit` to `collect` and `collect-test`. It waits for Enter before exiting, so the window that a shortcut opens stays open.
- Read local WOF-compressed files from NTFS disk images for acquisition and unsigned EXE checks. Preserve selected app execution aliases as inert metadata and handle uninitialized LZNT1 ranges.
- Collect downloaded OneDrive files and walk OneDrive folders in NTFS disk images. Online-only files, links and junctions are still reported and not followed. Missing initial NTFS data extents mark the collection partial without creating a false zero-byte file.
- Update the shared NTFS image reader to ys-vhdx-parser 1.4.0 and refresh compatible Cargo dependencies and notices.
- Use the v1.0.0 releases of ys-e01-parser, ys-lnk-parser, ys-ntfs-parser and ys-registry-parser (`tag = "v1.0.0"`) instead of their main branches. Their code is unchanged.

## 1.1.0 — Arashi Release — 2026-12-15

- Collect more artifact types by default:
  - the Transactional NTFS operations stream (`$Extend/$RmMetadata/$TxfLog/$Tops:$T`), read through raw NTFS;
  - packaged app settings hives (`settings.dat`) and the Syscache hive, with their recovery files;
  - PowerShell ISE autosave files (added to `windows.powershell`);
  - Windows Notepad tab and window state;
  - OneDrive and Google Drive sync metadata and logs;
  - AnyDesk, TeamViewer, Splashtop and RustDesk logs and connection records, plus AnyDesk `user.conf` and RustDesk `RustDesk_local.toml`;
  - Avast, AVG, ESET, Malwarebytes, McAfee, Sophos and Symantec logs and scan results;
  - DPAPI master keys, saved credentials and vaults for the system and every profile;
  - Windows Error Reporting reports and minidumps. Heap dumps are left out because they can be very large;
  - the certificate URL cache (`CryptnetUrlCache`), which keeps files downloaded with `certutil -urlcache`, and the certificate stores of every profile.

  `windows.registry.system` no longer collects the whole SYSTEM profile under `Windows/System32/config/systemprofile`. It keeps the files directly in `config` and the `RegBack` and `TxR` trees. SYSTEM's profile is now collected by the same definitions as other profiles, so selecting Registry alone no longer pulls in SYSTEM's DPAPI files or Windows Error Reporting dumps. SYSTEM's `AppData/Local/Temp` folders are still collected in full, now by `windows.staging`. A few other SYSTEM files, such as shader and Windows Store caches, are no longer collected.

  The catalog now has 60 definitions. Use `-a` to collect only the definitions you choose, or deselect a category in the wizard.

- Add `-a` (`--artifact`), `-L` (`--no-live-info`), `-P` (`--no-persistence-files`) and `-X` (`--allow-same-volume-output`) to `collect` and `collect-test`. Live `scan-files` and `hunt-persistence` also accept `-X`.
- Add short options for common inputs, output formats, S3 and SFTP transfers, RAM compression, new and historical VSS snapshots, YARA, IIS logs and live inventory. All long options and defaults remain available.
- Update Rust dependencies, including the S3 SDK, EVTX reader and NTFS image writer.

- Detect CVE-2026-105519 attempts across IIS path and query fields in `sigma-scan`, including failed requests. Avoid duplicate path-variant alerts and keep independent NemesIIS indicators.

- Add opt-in `-u` (`--unsigned-pe`) to `collect` and `collect-test` for checking `.exe` files against embedded signatures and Windows catalogs, including on DD and E01 images. Skip DLLs, report unverifiable signatures separately and narrow the scan with repeatable `--unsigned-pe-pattern` globs.
- Add `win-x64-legacy` and `win-x86-legacy` packages for Windows 7 SP1, Windows 8.1, Windows Server 2008 R2 and Windows Server 2012 R2. Rust's standard Windows targets require Windows 10, so these packages are built with Rust's Windows 7 targets. The release build fails if either executable imports a Windows function that hasn't been reviewed for Windows 7. Kumade now looks up `IsWow64Process2` and `ResizeVirtualDisk` when it runs, because Windows refuses to start a program with a missing import. On Windows 7 and Server 2008 R2, VHDX and E01 output stop before collection starts, and live inventory reports once that it needs Windows PowerShell 3.0 or later. See [Older Windows versions](docs/getting-started/index.md#older-windows-versions).
- Read HTTP.sys error logs with declared fields in `sigma-scan`. Preserve `LoggedURI`, reasons and queue names. Warn when HTTPERR matches are excluded from custom IIS correlations. `ScannedLogs` now reports unsupported headers as `UnsupportedFormat` (previously `NotW3C`).

## 1.0.0 — Official Release — 2026-12-12

- Add `hunt-persistence` to find persistence entries on a live Windows host, a mounted volume (`-d`) or a disk image (`--image`) and save them to `Persistence.csv` with a severity for each. It runs Juntei's `persistence-hunter` checks (131 checks adapted from Hexastrike's PyrsistenceSniper), reads locked hives and the WMI repository through raw NTFS, and queries accessible WMI namespaces directly through Windows COM. The x86 build correlates event logs using `hayabusa-evtx`. When it finds WMI persistence, the full subscriptions are saved to `WmiSubscriptions.txt`. `collect` now runs the same hunt after the selected artifacts and collects the configuration files and programs associated with entries rated `LOW` or higher. Use `--persistence-min-severity` to change the threshold, `--persistence-profile` for your own allow/block profile, or `--no-persistence-files` to turn it off. The wizard asks about it after the file scan question.
- Add `scan-files` for YARA scans of live Windows volumes, directories and single files. Use `collect --scan-files` to preserve matching files after the standard artifacts, or preview matches with `collect-test --scan-files`. File and process scans accept local rule directories and can share one compiled rule set. The wizard now asks about file scanning after the entropy question. Collection and preview check local rule inputs, release dates and exclusion patterns at startup. Earlier collections under the output folder trigger a warning and stay in scope unless explicitly excluded.
- Add `sigma-scan` to check IIS web logs against Sigma rules on a live server, an offline volume (`-d`), a disk image (`--image`) or a folder of logs (`--logs`). It reads IIS `.log` files using the recorded `#Fields:` declarations. It finds the logs like `collect`, including folders moved by `applicationHost.config`, and reads them in place. The built-in rules detect CVE-2026-142748 (NemesIIS) and CVE-2026-145705 (IIS2Bleed) requests and include 13 SigmaHQ webserver rules and an IIS2Bleed correlation rule. IIS2heal rules flag suspicious request fragments, responses to possible web shell paths and scanner traffic. A 2xx response with NemesIIS indicators is a high-priority lead. The CVE-2026-105519 correlation requires a different spelling of the original path and an explicit username dash on the 200 response. `--rules` adds local webserver rules, including correlation rules. The built-in rules and IIS parser are based on Juntei's `parse-file iis --sigma`. Results go to `SigmaAlerts.csv` and `ScannedLogs.csv` (or JSONL). Exit code 3 indicates incomplete discovery or unreadable logs.
- Keep copying, sealing and cleaning up a collection when the program reading Kumade's output exits, for example a monitoring tool or a pager. If stdout is closed, remote delivery receipts go to stderr, and Kumade reports an error only if neither stream accepts them. The SFTP receiver stops if it cannot show its temporary credentials on stdout, and it never prints them to stderr. The console now shows `Complete` for a complete collection or readback. `Summary.json` and readback receipts still record `CompleteWithinSelectedPrototypeScope`, so existing evidence and tools keep working. Help no longer calls Kumade a development prototype.
- Collect staged files and potential ransomware impact evidence, AD CS database and enrollment files, and SQL Server master and msdb files in standard locations. The SQL Server and AD CS database files are acquired with the other active databases.
- Disk collection includes `swapfile.sys`, `hiberfil.sys`, `Windows/MEMORY.DMP` and minidumps by default. Exclude each with `--no-swapfile`, `--no-hibernation`, `--no-crash-dump` or `--no-minidumps`. Active pagefiles are acquired with RAM (`-m`).
- `collect` and `collect-test` can read selected NTFS artifacts directly from raw DD files and physical E01 segment sets with `--image FILE`. A BitLocker-encrypted or ReFS volume in the image can't be read. It is listed as a discovery error, and the collection is marked partial. Native 4 KiB-sector NTFS is supported. Missing or truncated partitions are reported, and the artifacts that can still be read are collected. A selected reparse-point file is reported as unsupported.
- Add `--memory-compress` to save RAM as DumpIt's compressed `Memory.zdmp`, which is usually much smaller than RAM. Kumade checks the CRC-32 of every block, decompresses the blocks with Windows and applies the usual full-dump checks. It records the decompressed SHA-256, so a dump converted with Comae Z2Dmp can be checked against it. When RAM capture is enabled, the wizard asks whether to compress the dump. If you pipe answers to the wizard, add an answer for that question.
- Collect the files needed to investigate ASP.NET exploitation through IIS, such as CVE-2026-142748 (NemesIIS). `windows.iis` now includes the HTTP.sys `HTTPERR` logs and the older `LogFiles/W3SVC*` and `LogFiles/FTPSVC*` folders, and it follows the active IIS configuration for relocated logs. Per-site, FTP, central and failed-request logs are matched on their configured volume. Missing configurations, network paths and unmapped drive letters are reported in `DiscoveryIssues.csv`. The new `windows.aspnet` family collects the .NET Framework `Config` files (`machine.config` and the root `web.config`), `Temporary ASP.NET Files` and the `System.Web.dll` copies that show the patch level.

- Stop before writing collection output or staging on a volume selected for acquisition, because the writes can overwrite recoverable evidence. This covers directory, ZIP, VHDX, E01 and `collect-test` output, SFTP/S3 staging and RAM staging. Automatic live discovery leaves out a secondary drive used for any of them. Pass `--allow-same-volume-output` to accept the risk.
- Check the free space on the output volume, or on the local upload workspace, before RAM and live capture start. The wizard also counts the selected files and RAM for directory, VHDX, E01 and fully staged S3 output. Directory collections include files that can only be read through raw NTFS, such as `$MFT`, in their space check, and ZIP output is checked before its workspace is created. An insufficient-space error shows the destination, the space needed, the space available and the shortfall.
- Added `verify-delivery --e01 FILE` for 64-bit SFTP receivers. Linux and macOS can create a compressed E01 segment set from selected files or a streamed partition, verify the media hash, and record each segment’s SHA-256.
- Export a verified SFTP delivery to a new VHDX on a 64-bit receiver, including macOS and Linux, with `verify-delivery --vhdx FILE`. Selected files go into a generated NTFS volume under `/Evidence`, and a `forensic-copy` partition keeps its bytes from offset zero. The receipt records the virtual media SHA-256. No external imaging tools or administrator access are needed.
- Add `-b` (`--background`) to `collect`, `collect-test`, `forensic-copy`, `live-info` and `scan-processes` for scripts. It skips prompts and leaves stdout empty. Errors and remote delivery receipts go to stderr, and SFTP needs `--sftp-password-stdin`.
- Show the hostname and the used, unused and total capacity of the selected source volumes at startup. After saving, report how much smaller the collection is than the used space.
- With `-w`, print the collection settings and the planned evidence for each category before acquisition starts.
- Save Windows app execution aliases as inert reparse records under `ReparsePoints/` instead of following them.
- The collection wizard asks separately about creating a new VSS snapshot and collecting existing snapshots. Partition imaging is no longer part of the wizard; use `forensic-copy`.
- Recover files such as Brave LevelDB lock markers through raw NTFS when Windows opens the file but locks the first read.
- Preserve readable NTFS clusters at the end of a live Windows volume when a raw cache read spans its unreadable tail.
- Retry transient source read failures up to twice per file and show grouped file errors and retry outcomes in the collection summary.
- Count successful live reads as collected when only the source size or timestamps changed. The manifest retains the change flag.
- Skip Windows recovery partitions during automatic live discovery. Use `--include-recovery-partitions` to collect them or select a specific one with `--volume`.
- The collection wizard asks short questions in acquisition order and explains unavailable features in red. It skips confirmed empty categories, keeps zero-byte files and incompletely searched categories eligible, and includes selected live RAM in the transfer estimate.
- The [documentation site](https://yamato-security.github.io/kumade/ja/) is also available in Japanese, and the Japanese README matches the English README.
- Refresh Rust dependencies, including the Windows API bindings, SSH and S3 clients, and the multiline progress bar fix.
- Preserve sequential ZIP extraction after a source read fails by removing stale bytes before writing the replacement member.

- Stream a raw Windows or Linux partition directly to an upload-only receiver with `forensic-copy --sftp`. The receiver verifies the partition length and SHA-256 and can restore the `.dd` image. The collector needs no local image space.

- On Linux, `forensic-copy` images an unmounted partition to a separate external disk. Add `--verify-sha256` to verify the saved image by SHA-256 readback. Linux help shows the commands and collection options available for offline investigations.

- Release packages include static Linux binaries for x64 and ARM64
  (`linux-x64-musl`, `linux-aarch64-musl`) for offline collection from mounted
  Windows volumes, verification and the SFTP receiver. CI builds both and runs
  an offline collection on each.

- Add `collect --zip [FILE_OR_DIR]` to stream selected disk artifacts into a Deflate ZIP64 archive and verify the completed collection before publication.

- Show the command list at the top level and command-specific help with `-h`.
  Run `check-support` directly for the host support report. Other bare commands
  display help. Use `list-artifacts --builtin` and `list-vss --all` for the catalog and
  snapshot listings.

- Rename `list` to `list-artifacts`, `plan` to `collect-test`, and `receive` to
  `receive-sftp`.

- A collection needs an output (`-o DIR`, or `--vhdx`, `--e01`, `--sftp` or
  `--s3`) and then runs the wizard, also when stdin is redirected.
  `--no-wizard` collects the defaults without it. `--quiet` and
  `--sftp-password-stdin` need `--no-wizard`.

- Reject options that belong to an option that is not used, instead of ignoring
  them: `--vhdx-size-gib`, `--e01-volume-size-gib`, the `--s3-*` and `--sftp-*` options
  next to another output, and `--vss-timeout` and the `--yara-*` options with
  `-d`.

- Default S3 collection to hybrid delivery with protected volatile staging beside
  the executable, direct disk streaming,
  per-file acknowledgements and recovery of completed files after a collector interruption.
  Retry an unconfirmed S3 chunk once under a fresh key. Hybrid delivery preserves
  readable prefixes of interrupted source reads as independently verifiable partial files.
  Use `--s3-direct` to opt into direct-only delivery.

- Add external S3 recovery workspaces, independently verifiable live, memory and
  hot-disk phases, and chunk-level `resume-s3` delivery of the original evidence.

- Add direct Amazon S3 collection with short-lived credentials, conditional
  writes, multipart retries and per-host evidence prefixes. Add `verify-s3`
  for independent SHA-256 readback and restoration. Unconfirmed writes retain
  staging and return an error. Restored evidence is published after verification.

- Accept concurrent SFTP collections on one listener with `receive-sftp --collectors N`.
  Each computer gets its own expiring credentials, inbox and readback receipt.
  A running collector can reconnect to a running Kumade receiver and continue
  at the receiver's accepted byte offset. Set the reconnect budget with
  `--sftp-retries` (default 3).

- Load local or bundled YARA Forge ZIPs directly into memory without expanded
  rule files on the target. Add `update-rules` with Core/Extended/Full selection,
  pinned release metadata/hash validation and versioned non-clobbering ZIPs.
  Build optional offline ruleset variants for Windows x86, x64 and ARM64;
  preserve compressed source and rule notices as separate release assets.

- Add `list-vss` and opt-in `--vss-snapshots` collection from existing local
  snapshots. Support all/newest/newest-N-per-volume/GUID selection, structured
  listings, distinct historical source roots and explicit ownership/unknown
  writer provenance. Keep identical historical versions and never delete
  enumerated snapshots. Older snapshot metadata remains readable.

- Add opt-in `--hibernation`, a dedicated `windows.hibernation` family and a
  size-estimating wizard choice for `hiberfil.sys`. Preserve existing broad
  paging selections and deduplicate overlaps. Use verified copying/raw NTFS
  fallback without changing hibernation settings; document VSS exclusions and
  full versus reduced hibernation-file limitations.

- Acquire physical RAM first with a separately supplied, hash/architecture-checked
  DumpIt toolkit (`--memory`, `--dumpit`). Disable vendor analytics, validate full
  dump structure/length, hash captured bytes and retain failed/partial captures.
  Support directory, VHDX/E01 and SFTP delivery with explicit remote RAM staging,
  bounded diagnostics, deadlines and free-space reserves. Directory imports do not
  budget a duplicate RAM allocation when hard-linking; copy fallback checks the full
  extra size while preserving pending evidence and destination/host reserves.
  Active paging files are copied concurrently with the RAM dump by default
  (`--no-memory-pagefile` skips them), recorded in `Memory/Pagefiles.json` and
  verified like the RAM dump. No vendor tools bundled.

- Add a built-in `receive-sftp` command with ephemeral SFTP credentials, append-only
  uploads, expiry/session revocation, quotas and optional source-IP restrictions.
  Verify disk readback automatically and reconstruct exports without Python
  using `verify-delivery`. Share device-name checks with export encoding so
  reserved source names remain recoverable; match IPv4-mapped IPv6 peers to IPv4
  allowlist entries. No OS upload account or OpenSSH service is required.

- Add direct SFTP streaming with pinned SSH host keys, hidden/stdin passwords,
  bounded gzip compression and exclusive remote objects. Preserve locked-file
  acquisition and volatility ordering without local payload staging. Retain
  private metadata on failure; distinguish upload acknowledgements from trusted
  server readback. Include temporary upload-only OpenSSH account provisioning,
  expiry/session revocation, a hash-verifying safe restorer and interoperability
  tests. See `docs/SFTP.md` for setup and forensic footprint limitations.

- Scope automatic entropy output exclusions by source volume, including snapshot
  reads and preserved-copy analysis. Excluding `C:\Evidence` no longer hides
  `D:\Evidence`; explicit user exclusion globs remain global. Record automatic
  paths by `SourceId` in `Settings.OutputExcludes` and accept older settings
  without that optional field.

- Acquire in volatility order: handle RAM requests first, preserve process/network/DNS/logon state before VSS and
  disk planning, then prioritize USN, `$LogFile`, `$MFT`, event logs, registry and
  active databases. Use parallel workers inside priority barriers; keep native
  base files and their ADS together so USN `$J` is not postponed behind bulk
  data. Run slower inventory and optional process YARA after hot disk evidence,
  and defer full-drive entropy analysis until selected artifacts are acquired.
  Analyze already collected files from their verified copies. Import protected
  early live-state staging with hash checks and retain it on failures. Allow
  only newly owned automatic VHDX/E01 staging containers to grow for late
  candidates; never resize source disks or silently exceed explicit capacities.

- Add an interactive collection wizard with per-category and deduplicated total
  logical transfer estimates, explicit unknown sizes, optional VSS, entropy and
  live process YARA scanning, and output choices. Use `forensic-copy` for partition imaging.
  Confirm before snapshots/scans/output and support `--no-wizard` for scripts.
  Default acquisition to at most four logical CPU workers. Keep hashing, readback
  verification and locked-file fallback enabled. Seal embedded YARA results
  and report incomplete/failed scans as partial, including container output.

- Validate CLR header sizes, metadata bounds/signature and complete managed
  resource ranges before excluding bytes from PE section entropy. Invalid or
  overlapping declarations keep the original bytes in scoring. Clarify that
  the renamed UPX `.dat` example requires comprehensive extension coverage.

- Add opt-in `--high-entropy` drive discovery and collection of PE packing
  candidates, including binaries with misleading filename extensions. Measure
  whole-file and executable-section Shannon entropy with streaming SHA-256,
  bounded scan workers, configurable thresholds/exclusions and optional limits.
  Reuse locked-file raw NTFS and VSS sources; seal PascalCase CSV/JSONL reports,
  detect analysis/acquisition hash changes, and include candidates in directory,
  VHDX and E01 output. Only files whose extension is on the selected list are
  opened: `--entropy-coverage standard` (default: exe dll sys scr com cpl ocx xll
  drv pyd node), `broad` (adds wll ax acm tsp ime bpl efi) or `comprehensive`
  (adds bin dat tmp ini cfg png jpg cmd); `--entropy-extension` adds names and
  `--entropy-all-files` opens everything.
  PE-format files that are not executable images count as non-PE, a malformed
  PE header gets a `Malformed` row instead of failing the run, and `Plan.json`
  keeps settings and counters while the per-file inventory lives only in the
  sealed reports, which `collect-test` writes beside the plan. Managed assemblies are
  measured without their embedded CLR resources, so satellite `.resources.dll`
  files no longer qualify on compressed strings alone, and `IsManaged` is
  reported. High entropy is a heuristic, not a malware verdict.

- Add opt-in `scan-processes` with Boreal, YARA Forge Core/Extended/Full, local rule sources, CSV/JSONL matches, explicit coverage failures, deadlines and resource measurements. VSS acquisition and process scanning share one native-architecture check, which also rejects the x64 build under the x64 emulation of Windows on ARM64 (not reported as WOW64).

- Add opt-in `--create-vss-snapshot` for live artifact collection (directory/VHDX/E01) and
  `forensic-copy`, plus `--volume` selection for live collection. Create an owned
  Microsoft Software Provider snapshot set with crash-consistent, no-writer,
  auto-release semantics; remap both file reads and raw NTFS fallback to it.
  Record snapshot provenance, reject unsupported/emulated requesters, report
  unsupported volumes and VSS-excluded paging data without live fallback, and
  delete only this run's snapshots. Source builds use a small Windows SDK C++
  ABI bridge, statically linked into the executable; VSS is loaded on demand.

- Add `forensic-copy -s C: -o E:\Evidence` to image one logical partition into a
  raw `.dd` file on a different external physical disk. Check actual volume and
  disk identities, available space and filesystem limits before output creation;
  use read-only sector-aligned reads and bounded memory. By default, flush the image
  and check its length in one copy pass. Add `--verify-sha256` for SHA-256 readback verification
  with the file cache bypassed where sector geometry permits. Recheck the reopened
  image's true length before bounded verification; preserve no-clobber finalization,
  PascalCase JSON receipts and failed output as `.dd.partial`. Hardware-RAID sources
  are supported; unresolved network/pool/file-backed source storage stays refused.
  Document live-volume consistency and unsupported storage limits.

- Name collections and automatically named VHDX/E01 files with the hostname and UTC run start time; store evidence directly under drive-letter directories. A bare `--vhdx`/`--e01` uses the `Kumade-Results` directory beside the executable, like `-o`. Live collection keeps the catalog scope on every local fixed volume; the volume holding the destination is excluded by volume identity (the running Windows volume is always acquired), and volumes without a readable file system are recorded as excluded instead of failing the run. Offline source directories cannot take a collection metadata name such as `LiveInfo`.

- Add live-response inventory with 59 read-only Windows providers, PascalCase CSV/JSON/JSONL, bounded concurrency/deadlines/output, provider diagnostics and integrity seals. Capture volatile state before live file collection, including VHDX/E01 output. Add inventory-only `live-info`, provider selection, format selection and `--no-live-info`; offline scans never query the analyst host.

- Add `--e01 FILE` to package a collection in compressed EWF1 physical segments,
  with the VHDX backend's NTFS metadata and native ADS preservation. Reopen the
  staging disk read-only, encode with bounded segment scratch, verify the full
  media and publish a receipt last. Retain staging on failure and refuse existing
  segment sets. Add `--e01-volume-size-gib` for automatic/explicit NTFS capacity.
  Source builds now require Rust 1.99 or later for the native EWF library.
- Read the metadata of a file Windows refuses to open, such as the in-use
  `pagefile.sys`, from the raw `$STANDARD_INFORMATION` as for NTFS system
  files, so a default live `--vhdx` or `--e01` run no longer ends partial with a
  metadata error for the paging file. Only metadata-open failures use this fallback;
  failures while reading identity, security or extended attributes retain captured
  fields and remain visible as metadata errors.
- Size evidence containers to hold their largest stream at its logical size: a
  sparse copy keeps a USN journal's `$J` at that size, and The Sleuth Kit rejects
  an NTFS run longer than the volume. An E01 run refused before staging leaves
  no empty staging directory behind.

- Default acquisition workers to the available logical CPU count (at most 128), show help
  when no arguments are supplied, and add `-v, --verbose` to list each source
  file/stream being copied instead of displaying a progress bar.
- Keep permission-sensitive ACE order and absent/empty ACL distinctions in
  VHDX metadata readback checks; size worker reserve slack from active workers.

- Add opt-in `--vhdx FILE` collection into a fresh dynamic NTFS container,
  with automatic/explicit virtual capacity and physical host-space checks.
  Preserve file/directory basic timestamps, owner/group, ACLs, attributes,
  extended attributes and native named streams; seal metadata inventories and
  report incomplete preservation as partial. Raw-only NTFS metafiles take their
  basic information and sizes from the raw provider, a container reserve keeps
  room for the manifests and seal, and kernel-namespace extended attributes and
  protected-DACL normalization are noted instead of counted as errors. See the
  VHDX guide for limits.

- Add a green Kumade terminal banner, green output labels with white values,
  and a Hayabusa/Juntei-style progress bar with a green spinner, file counters,
  percentage and a filename/size line. Keep redirected output uncolored.

- Fix Windows live collection aborting when an accessible recovery or EFI
  volume has no drive letter. Resolve GUID paths consistently for discovery
  and source-containment checks. Record unavailable volumes as discovery
  failures while continuing with accessible volumes.
- Fix raw NTFS acquisition stopping on a Windows volume handle's unsupported
  file-metadata query; obtain its length and sector size through device IOCTLs.

## 0.1.0 — Initial Release — 2026-11-18

- Initial Rust implementation under RPL-1.5.
- Embedded catalogue covering 43 Windows artifact families.
- Collection planning, explicit artifact selection and parallel local acquisition.
- Windows volume/profile discovery, backup privilege setup and read-only raw NTFS
  fallback for files that cannot be opened normally.
- Offline Windows volume-directory collection on Windows, Linux and macOS.
- Bounded copying, sparse output where supported, SHA-256 verification,
  source-change reporting and original timestamps in the manifest.
- CSV/JSONL manifests, coverage/error exports, metadata seals and verification.
- Progress display, fresh protected run directories and free-space preflight.

This is an early development release. RAM capture, VSS, cloud upload, packaging
of collected evidence, resume and comprehensive ADS discovery are not implemented.
`--memory` records a failed RAM task and returns partial status. Live Windows
acquisition still needs controlled endpoint qualification. See
[implementation status](docs/implementation-status.md) and
[validation results](docs/testing.md).
