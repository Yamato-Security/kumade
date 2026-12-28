# `collect-test`

Discover files and write a plan without copying evidence.

Pass `--image FILE` to open an E01 or DD file directly. See [collecting from disk images](../collection/offline.md#disk-images).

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

    Discover files and write a plan without copying evidence

    Usage: kumade.exe collect-test [OPTIONS] --output <DIR>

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

    Artifact Selection:
      -C, --catalog <CATALOG>  Explicit acquisition catalog; executable-directory configs are never auto-loaded
      -a, --artifact <ID>      Limit the disk artifacts included in the plan (repeatable)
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
      -o, --output <DIR>               Directory for the discovery plan
      -X, --allow-same-volume-output   Permit collection output or staging on a selected source volume (may overwrite recoverable evidence)
          --reserve-mib <RESERVE_MIB>  Keep this much destination space free (MiB) [default: 2048]
      -t, --plan-format <PLAN_FORMAT>  Format of the discovery plan [default: json] [possible values: json, csv]

    RAM Acquisition:
      -m, --memory                           Acquire physical RAM first with a separately supplied DumpIt toolkit
      -M, --memory-compress                  Plan a compressed RAM dump (Memory.zdmp) with --memory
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
      -s, --vss-snapshots [<SELECTION>]  Also collect from existing VSS snapshots. Omit SELECTION for all, or specify newest, a count per volume, or a GUID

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
    ```

[Windows help](help/collect-test.txt) · [Linux offline help](help/collect-test-linux.txt).
