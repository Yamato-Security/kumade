# `collect`

Collect DFIR artifacts.

Pass `--image FILE` to open an E01 or DD file directly. See [collecting from disk images](../collection/offline.md#disk-images).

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

## Full command help

Snapshot from `kumade 1.3.0`. Check your binary's `--help` when using a different source/release revision.

??? info "Show Windows help"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.3.0

    Collect DFIR artifacts

    Usage: kumade.exe collect [OPTIONS]

    Options:
      -b, --background         Run at low priority without prompts or stdout (errors and remote receipts go to stderr)
          --low-priority       Lower CPU and I/O priority and cap acquisition at two workers, keeping normal output
      -w, --no-wizard          Skip the wizard and use collection defaults plus any options you specify
      -T, --threads <THREADS>  Maximum acquisition workers (default: available logical CPUs, at most 4) [default: 4]
      -q, --quiet              Suppress progress and routine console messages
      -v, --verbose            List each file being copied instead of displaying a progress bar
          --pause-on-exit      Wait for Enter before exiting, so the window of a shortcut stays open
      -h, --help               Print help

    Input:
      -d, --source <DIR>                 Mounted Windows volume directory; repeat for additional volumes
      -i, --image <FILE>                 Read NTFS volumes directly from an E01 segment set or a raw DD image
          --map-drive <LETTER=VOLUME>    Assign an image drive letter, e.g. D=Volume-3 (repeatable)
      -D, --volume <VOLUME>              Select a specific live volume such as C: (repeatable)
          --include-recovery-partitions  Include Windows recovery partitions (WinRE) in automatic live volume discovery
      -c, --computer <COMPUTER>          Computer name for offline evidence
          --profile-root <DIR>           Additional local profile root under a selected source

    Case Information:
          --case <ID>        Record the case identifier in the sealed collection
          --examiner <NAME>  Record the examiner's name
          --note <TEXT>      Add a single-line case note (repeatable, in order)
          --case-in-name     Append the case ID to generated local folder and archive names

    Artifact Selection:
      -C, --catalog <CATALOG>  Explicit acquisition catalog; executable-directory configs are never auto-loaded
      -a, --artifact <ID>      Limit disk collection to these artifact families (repeatable). Live inventory runs unless --no-live-info is set
          --ai                 Add AI assistant activity and Windows Recall files (default: off)
          --apps               Add Windows application history, logs and settings (default: off)
          --app-content        Add selected application content, recordings and caches (default: off)
          --comms              Add communication activity including sensitive Signal settings (default: off)
          --comms-content      Add mailboxes, attachments, recordings and chat caches (default: off)
          --browser-activity   Add browser activity, sessions, settings and extension metadata (default: off)
          --browser-content    Add browser caches, site storage and extensions (default: off)
          --browser-profiles   Add full browser profiles including sensitive data and caches (default: off)
          --server-logs        Add server application logs, audit trails and diagnostic traces (default: off)
          --server-content     Add selected server settings, web files and large data stores (default: off)
          --software           Add Windows installation, update, package registration and software activity records (default: off)
          --software-content   Add package caches, Cortana databases and the Windows Subsystem for Android user disk (default: off)
          --appx-packages      Add full AppX data trees, SystemApps and WindowsApps deletion folders, including private files (default: off)
          --storage            Add the MFT mirror, exported NTFS metadata, package hives, settings and sync records (default: off)
          --storage-content    Add signature catalogs and kernel live dumps (default: off)
          --wsl                Add Windows Subsystem for Linux root filesystems and ext4.vhdx disks (default: off)
          --vss-store-files    Add existing VSS catalog and difference store files without creating or mounting snapshots (default: off)
          --security-logs      Add security product logs, scan records and application control policies (default: off)
          --security-content   Add security product quarantine, suspect files and selected settings (may contain malware) (default: off)
          --network-logs       Add network and VPN logs, device records and transfer traces (default: off)
          --network-profiles   Add selected network settings, VPN profiles and netscan.xml files (may contain secrets) (default: off)
          --print-jobs         Add print queue metadata and spool files (may contain complete documents) (default: off)
          --mobile-backups     Add Apple MobileSync backups (potentially large and private) (default: off)
          --remote-logs        Add remote access logs, session databases and selected event logs (default: off)
          --remote-profiles    Add selected remote access settings and saved connections (may contain secrets) (default: off)
          --remote-content     Add remote session content, transfers and diagnostic files (large and private) (default: off)
          --remote-binaries    Add selected remote tool programs, installers and deployed scripts (default: off)
          --system-logs        Add Windows diagnostic, management agent and Office logs (default: off)
          --system-traces      Add Windows ETW, power, performance and diagnostic traces (default: off)
          --wer-content        Add Windows Error Reporting attachments and dumps (may contain memory) (default: off)
          --account-logs       Add authentication channels and account client diagnostics (default: off)
          --account-profiles   Add client preferences, profile names and aliases (sensitive) (default: off)
          --account-history    Add selected account command histories and output (sensitive) (default: off)
          --startup-files      Add startup settings, scripts and Office startup files (default: off)
          --startup-binaries   Add selected program and library locations for persistence review (default: off)
          --driver-files       Add *.sys files directly in System32\drivers (default: off)
          --wmi-backups        Add numbered WMI repository backup files (default: off)
          --file-activity      Add file history, recent items and sync client metadata (default: off)
          --transfer-history   Add transfer histories, queues, logs and selected client state (default: off)
          --file-content       Add Office recovery, screenshots and selected transfer files (default: off)
          --sync-content       Add local synced files and caches (live Windows skips placeholder folders) (default: off)
          --execution-traces   Add CLR, compatibility, job, shortcut and application traces (default: off)
          --command-history    Add shell histories and selected Git settings and reflogs (default: off)
          --command-output     Add PowerShell transcripts, job results and temporary output (default: off)
          --clipboard          Add Windows and Clipboard Master history including images (default: off)
      -k, --dpapi              Include DPAPI master keys, saved credentials, vaults and browser keys (default: off)
          --swapfile           Include swapfile.sys in disk collection (default: on)
          --no-swapfile        Exclude swapfile.sys from disk and RAM acquisition
          --hibernation        Include hiberfil.sys in disk collection (default: on)
          --no-hibernation     Exclude hiberfil.sys from disk collection
          --crash-dump         Include Windows/MEMORY.DMP in disk collection (default: on)
          --no-crash-dump      Exclude Windows/MEMORY.DMP from disk collection
          --minidumps          Include Windows/Minidump files in disk collection (default: on)
          --no-minidumps       Exclude Windows/Minidump files from disk collection

    Collection Policy:
      -A, --all-artifacts              Select compatible catalog artifacts across all tags. Extra scans still require their own flags
          --include-category <NAME>    Add categories or subcategories to the starting set (e.g. ServerRoles.IIS,Accounts.DPAPI)
          --exclude-category <NAME>    Exclude categories or subcategories, including shared paths (repeatable)
          --include-sensitivity <TAG>  Add definitions tagged Default, Sensitive, PotentiallyMalicious or Large
          --exclude-sensitivity <TAG>  Veto matching payloads, including scan additions (repeatable)
          --max-size <NAME=SIZE>       Limit total payload per category or subcategory, e.g. ServerRoles.IIS=512MiB (repeatable)
          --target-os <OS>             Filter by the source Windows version (Auto, Any, Win7, Win11, Server2022, Client:BUILD, ...) [default: Auto]

    Local Output:
      -o, --output <DIR>                 Output parent directory (required unless --zip, --vhdx, --e01, --sftp or --s3 is given); collect-test writes its plan here
      -H, --html-summary <FILENAME>      Write a separate, unencrypted interactive report with paths and live data (new .html file)
      -X, --allow-same-volume-output     Permit collection output or staging on a selected source volume (may overwrite recoverable evidence)
          --reserve-mib <RESERVE_MIB>    Keep this much destination space free (MiB) [default: 2048]
      -z, --zip [<FILE_OR_DIR>]          Save a verified ZIP (default: Kumade-Results beside the executable). With --vhdx or --e01, wrap the image and give the destination once
      -Z, --zip-recipient <KEY_OR_FILE>  Encrypt as .zip.age with a post-quantum age public key or key file (implies --zip for --vhdx or --e01)
          --zip-split-mib <MIB>          Split the ZIP into numbered files of at most this many MiB: NAME.zip.001, NAME.zip.002, … (implies --zip for --vhdx or --e01)
      -x, --vhdx [<FILE_OR_DIR>]         Save to an NTFS VHDX; a directory (or no value: Kumade-Results beside the executable) names it by hostname and UTC start time
          --vhdx-size-gib <GIB>          Virtual capacity in GiB (default: automatic, dynamically allocated)
      -E, --e01 [<FILE_OR_DIR>]          Save to compressed E01 segments; a directory (or no value: Kumade-Results beside the executable) names them by hostname and UTC start time
          --e01-volume-size-gib <GIB>    Virtual volume capacity in GiB before E01 compression (default: automatic)

    RAM Acquisition:
      -m, --memory                           Acquire physical RAM first with a separately supplied DumpIt toolkit
      -M, --memory-compress                  Save RAM as a compressed DumpIt Memory.zdmp (convert it with Comae Z2Dmp before analysis)
          --no-memory-pagefile               Do not copy active pagefiles during RAM capture (default: copy) [alias: --no-pagefile]
          --no-memory-swapfile               Skip swapfile.sys during RAM capture (default: copy if present)
          --dumpit <FILE_OR_DIR>             DumpIt toolkit directory or executable (otherwise tools/DumpIt beside Kumade)
          --dumpit-sha256 <SHA256>           Trust a different DumpIt release by its independently verified SHA-256
          --memory-timeout <MEMORY_TIMEOUT>  RAM capture deadline in seconds [default: 1800]
          --memory-staging-dir <DIR>         Explicit RAM staging parent (required with --memory and remote delivery; prefer external storage)

    Live Response:
      -L, --no-live-info                           Skip the automatic live-response inventory (offline sources always skip it)
          --live-info-format <LIVE_INFO_FORMAT>    Live-response inventory output format [default: csv] [possible values: csv, json, jsonl]
          --live-info-timeout <LIVE_INFO_TIMEOUT>  Per-provider live-response deadline in seconds [default: 90]

    Volume Shadow Copies:
      -S, --create-vss-snapshot          Create a temporary VSS snapshot and collect from it
      -s, --vss-snapshots [<SELECTION>]  Also collect from existing VSS snapshots. Omit SELECTION for all, or specify newest, a count per volume, or a GUID
          --vss-timeout <SECONDS>        VSS snapshot creation deadline in seconds

    YARA Process Scanning:
      -p, --scan-processes [<BUNDLE>]  Scan live process memory after hot disk artifacts with an optional Forge bundle (default: off) [possible values: core, extended, full]

    YARA File Scanning:
      -f, --scan-files [<BUNDLE>]        Scan files with an optional Forge bundle and collect matching files (default: off) [possible values: core, extended, full]
      -Y, --no-yara-file-scan            Keep file scanning off and skip its wizard question
          --yara-max-file-mib <MIB>      Skip and report larger files during file scanning (default: 256 MiB)
          --yara-file-timeout <SECONDS>  YARA evaluation deadline per file (default: 60 seconds)
          --yara-exclude <GLOB>          Skip a source-relative path glob during file scanning (repeatable)

    YARA Rules:
      -R, --yara-ruleset <YARA_RULESET>  Shared Forge bundle for enabled scans without their own bundle (bundled selection or core) [possible values: core, extended, full]
      -r, --yara-rules <PATH>            Use a local Forge ZIP, YARA file or directory for file or process scans
          --yara-release <YARA_RELEASE>  YARA Forge release tag for file or process scans (default: latest)

    Persistence:
      -P, --no-persistence-files                 Do not hunt persistence or collect the files that persistence entries are or start
          --persistence-min-severity <SEVERITY>  Collect the files of persistence entries at or above this severity (default: low) [possible values: info, low, medium, high]
          --persistence-profile <FILE>           Replace the built-in persistence allow/block profile with a YAML profile

    High-Entropy File Scanning:
      -e, --high-entropy                                       Scan selected source drives for high-entropy PE candidates and collect them
          --entropy-threshold <ENTROPY_THRESHOLD>              Entropy threshold in bits/byte (default: 7.2; range >0 through 8)
          --entropy-scope <ENTROPY_SCOPE>                      Candidate criterion (default: executable-sections) [possible values: file, executable-sections, either]
          --entropy-min-bytes <ENTROPY_MIN_BYTES>              Minimum measured region size in bytes (default: 4096)
          --entropy-max-file-mib <ENTROPY_MAX_FILE_MIB>        Optional size cap for entropy analysis; no default file-size limit
          --entropy-max-candidates <ENTROPY_MAX_CANDIDATES>    Optional limit on additional binary files selected for collection
          --entropy-max-collect-mib <ENTROPY_MAX_COLLECT_MIB>  Optional total MiB cap on additional binary collection
          --entropy-exclude <GLOB>                             Exclude a source-relative glob from entropy discovery; repeat as needed
          --entropy-coverage <ENTROPY_COVERAGE>                Built-in extension list to open: standard (exe dll sys scr com cpl ocx xll drv pyd node), broad (adds wll ax acm tsp ime bpl efi) or comprehensive (adds bin dat tmp ini cfg png jpg cmd) [possible values: standard, broad, comprehensive]
          --entropy-extension <EXT>                            Also open files with this extension (case-insensitive, dot optional); repeat as needed
          --entropy-all-files                                  Open every regular file instead of only the built-in extension list

    EXE Signature Scanning:
      -u, --unsigned-pe                 Check .exe files for missing or unverifiable signatures (off by default)
          --unsigned-pe-pattern <GLOB>  Narrow the .exe scan with a volume-relative glob (repeatable)

    SFTP Upload:
          --sftp-staging-dir <SFTP_STAGING_DIR>  Parent for private metadata-only staging (default: system temporary directory)
      -F, --sftp <HOST>                          Stream evidence to this SFTP host (no local payload copies)
          --sftp-user <SFTP_USER>                Temporary upload-only account name
          --sftp-host-key <SFTP_HOST_KEY>        Required pinned SSH host-key fingerprint, e.g. SHA256:... from the server administrator
          --sftp-port <SFTP_PORT>                SFTP port (default: 22)
          --sftp-directory <SFTP_DIRECTORY>      Pre-provisioned upload directory inside the server chroot (default: /incoming)
          --sftp-password-stdin                  Read the password from the first stdin line instead of a hidden terminal prompt
          --sftp-timeout <SFTP_TIMEOUT>          Per-operation network deadline in seconds (default: 60)
          --sftp-retries <SFTP_RETRIES>          Maximum reconnect attempts per collection with a resume-capable receiver (default: 3)
          --sftp-no-compression                  Disable gzip payload compression (sparse zero ranges will use network bandwidth)

    S3 Upload:
      -B, --s3 <S3>                            Collect to s3://BUCKET/PREFIX using hybrid delivery by default
          --s3-direct                          Stream directly without a restartable workspace
          --s3-recovery-dir <S3_RECOVERY_DIR>  Stage the entire collection here for restartable delivery
          --s3-hybrid-dir <S3_HYBRID_DIR>      Hybrid workspace parent (default: beside the executable on a separate volume)
          --s3-region <S3_REGION>              AWS region (default: AWS_REGION, AWS_DEFAULT_REGION or us-east-1)
          --s3-endpoint <S3_ENDPOINT>          Explicit S3-compatible HTTPS endpoint (HTTP allowed on loopback for testing)
          --s3-staging-dir <S3_STAGING_DIR>    Existing staging parent for hybrid evidence or direct-mode metadata
          --s3-part-mib <S3_PART_MIB>          Multipart buffer or recovery chunk size in MiB (default 8, range 5–256)
    ```

[Windows help](help/collect.txt) · [Linux offline help](help/collect-linux.txt).
