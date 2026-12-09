# `collect-test`

Discover files and write a plan without copying evidence.

Pass `--image FILE` to open an E01 or DD file directly. See [collecting from disk images](../collection/offline.md#disk-images).

Preview the selected files and streams without copying their contents. The default format is JSON. Use `--plan-format csv` for spreadsheet output.
Each source line gives its ID, computer, root, acquisition mode, and planned file/stream counts and sizes.
Each artifact line gives its name, ID, and matches. Both lists show size first, followed by the file/stream count.
Green rows appear first, largest known byte count first. For a partial estimate, the line shows the known subtotal and the number of unknown sizes.
Blue means every matched size is unknown, orange means no matches or no sources, and red means the artifact was excluded. Ties are sorted by name.
“No matches” means discovery found no candidates in the locations it searched. Incomplete coverage is marked separately.
A file or stream may match several artifact families. The overall total counts it once.
Excluded items show how to enable them. High-entropy binaries appear with `-e` or `--high-entropy` and the process scan with `-p` or `--scan-processes`. Active pagefiles appear under live acquisitions and are paired with RAM using `-m`. The separate live acquisitions list shows RAM, its paired files, live inventory and YARA. `-m` selects the RAM phase for a live collection. Previewing it does not run DumpIt or add hypothetical bytes to the disk totals. `Plan.json` records these choices under `MemoryRequested` and `LiveAcquisition`.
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
With `--high-entropy`, the run also refreshes its entropy reports.
Use a separate plan directory when working alongside an existing evidence collection.
The plan describes the files present at discovery time. `collect-test` does not create VSS snapshots.

```powershell
.\kumade.exe collect-test --volume C: --artifact windows.prefetch -o E:\Plans\Prefetch
.\kumade.exe collect-test -d D:\Case\C --computer HOST01 -o E:\Plans\Offline
.\kumade.exe collect-test --plan-format csv -o E:\Plans\Spreadsheet
```

Logical estimates can overlap by family. Locked/raw-only sizes may be unknown
or require metadata reads; planning does not hash every payload to estimate it.
Read [size estimation](../collection-wizard.md#size-estimation).

## Full command help

Snapshot from `kumade 1.0.0`. Check your binary's `--help` when using a different source/release revision.

??? info "Show Windows help"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.0.0

    Discover files and write a plan without copying evidence

    Usage: kumade.exe collect-test [OPTIONS]

    Options:
      -b, --background         Run without prompts or stdout; errors and remote receipts go to stderr
      -w, --no-wizard          Skip the wizard and use collection defaults plus any options you specify
      -T, --threads <THREADS>  Maximum acquisition workers (default: available logical CPUs, at most 4) [default: 4]
      -q, --quiet              Suppress progress and routine console messages
      -v, --verbose            List each file being copied instead of displaying a progress bar
      -h, --help               Print help

    Input:
      -d, --source <DIR>                 Mounted Windows volume directory; repeat for additional volumes
          --image <FILE>                 Read NTFS volumes directly from an E01 segment set or a raw DD image
          --volume <VOLUME>              Select a specific live volume such as C: (repeatable)
          --include-recovery-partitions  Include Windows recovery partitions (WinRE) in automatic live volume discovery
          --computer <COMPUTER>          Computer name for offline evidence
          --profile-root <DIR>           Additional local profile root under a selected source

    Artifact Selection:
          --catalog <CATALOG>  Explicit acquisition catalog; executable-directory configs are never auto-loaded
          --artifact <ID>      Limit scope to an artifact ID; repeat to include several
          --paging             Select swap, hibernation and existing crash dumps, including minidumps
          --swapfile           Include swapfile.sys in disk collection (default: on)
          --no-swapfile        Exclude swapfile.sys from disk and RAM acquisition
          --hibernation        Include hiberfil.sys in disk collection (default: on)
          --no-hibernation     Exclude hiberfil.sys from disk collection
          --crash-dump         Include Windows/MEMORY.DMP in disk collection (default: on)
          --no-crash-dump      Exclude Windows/MEMORY.DMP from disk collection
          --minidumps          Include Windows/Minidump files in disk collection (default: on)
          --no-minidumps       Exclude Windows/Minidump files from disk collection

    Local Output:
      -o, --output <DIR>               Output parent directory (required unless --zip, --vhdx, --e01, --sftp or --s3 is given); collect-test writes its plan here
          --allow-same-volume-output   Permit collection output or staging on a selected source volume (may overwrite recoverable evidence)
          --reserve-mib <RESERVE_MIB>  Keep this much destination space free (MiB) [default: 2048]
          --zip [<FILE_OR_DIR>]        Save a verified ZIP archive (directory or filename; default: Kumade-Results beside the executable)
          --vhdx [<FILE_OR_DIR>]       Save to an NTFS VHDX; a directory (or no value: Kumade-Results beside the executable) names it by hostname and UTC start time
          --vhdx-size-gib <GIB>        Virtual capacity in GiB (default: automatic, dynamically allocated)
          --e01 [<FILE_OR_DIR>]        Save to compressed E01 segments; a directory (or no value: Kumade-Results beside the executable) names them by hostname and UTC start time
          --e01-size-gib <GIB>         NTFS capacity in GiB before E01 compression (default: automatic)
          --plan-format <PLAN_FORMAT>  Format of the discovery plan [default: json] [possible values: json, csv]

    RAM Acquisition:
      -m, --memory                           Acquire physical RAM first with a separately supplied DumpIt toolkit
          --no-memory-pagefile               Do not copy active pagefiles during RAM capture (default: copy) [alias: --no-pagefile]
          --no-memory-swapfile               Skip swapfile.sys during RAM capture (default: copy if present)
          --dumpit <FILE_OR_DIR>             DumpIt toolkit directory or executable (otherwise tools/DumpIt beside Kumade)
          --dumpit-sha256 <SHA256>           Trust a different DumpIt release by its independently verified SHA-256
          --memory-timeout <MEMORY_TIMEOUT>  RAM capture deadline in seconds [default: 1800]
          --memory-staging-dir <DIR>         Explicit RAM staging parent (required with --memory and remote delivery; prefer external storage)

    Live Response:
          --no-live-info                           Skip the automatic live-response inventory (offline sources always skip it)
          --live-info-format <LIVE_INFO_FORMAT>    Live-response inventory output format [default: csv] [possible values: csv, json, jsonl]
          --live-info-timeout <LIVE_INFO_TIMEOUT>  Per-provider live-response deadline in seconds [default: 90]

    Volume Shadow Copies:
          --create-vss-snapshot          Create a temporary VSS snapshot and collect from it
          --vss-snapshots [<SELECTION>]  Also collect from existing VSS snapshots. Omit SELECTION for all, or specify newest, a count per volume, or a GUID
          --vss-timeout <SECONDS>        VSS snapshot creation deadline in seconds

    YARA Process Scanning:
      -p, --scan-processes               Scan live process memory after hot disk artifacts (default: off)
          --yara-ruleset <YARA_RULESET>  YARA Forge package (bundled selection by default, otherwise core) [possible values: core, extended, full]
          --yara-rules <YARA_RULES>      Use a local Forge ZIP or YARA source for the process scan
          --yara-release <YARA_RELEASE>  YARA Forge release for the process scan (default: latest)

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

    SFTP Upload:
          --sftp-staging-dir <SFTP_STAGING_DIR>  Parent for private metadata-only staging (default: system temporary directory)
          --sftp <HOST>                          Stream evidence to this SFTP host (no local payload copies)
          --sftp-user <SFTP_USER>                Temporary upload-only account name
          --sftp-host-key <SFTP_HOST_KEY>        Required pinned SSH host-key fingerprint, e.g. SHA256:... from the server administrator
          --sftp-port <SFTP_PORT>                SFTP port (default: 22)
          --sftp-directory <SFTP_DIRECTORY>      Pre-provisioned upload directory inside the server chroot (default: /incoming)
          --sftp-password-stdin                  Read the password from the first stdin line instead of a hidden terminal prompt
          --sftp-timeout <SFTP_TIMEOUT>          Per-operation network deadline in seconds (default: 60)
          --sftp-retries <SFTP_RETRIES>          Maximum reconnect attempts per collection with a resume-capable receiver (default: 3)
          --sftp-no-compression                  Disable gzip payload compression (sparse zero ranges will use network bandwidth)

    S3 Upload:
          --s3 <S3>                            Collect to s3://BUCKET/PREFIX using hybrid delivery by default
          --s3-direct                          Stream directly without a restartable workspace
          --s3-recovery-dir <S3_RECOVERY_DIR>  Stage the entire collection here for restartable delivery
          --s3-hybrid-dir <S3_HYBRID_DIR>      Hybrid workspace parent (default: beside the executable on a separate volume)
          --s3-region <S3_REGION>              AWS region (default: AWS_REGION, AWS_DEFAULT_REGION or us-east-1)
          --s3-endpoint <S3_ENDPOINT>          Explicit S3-compatible HTTPS endpoint (HTTP allowed on loopback for testing)
          --s3-staging-dir <S3_STAGING_DIR>    Existing staging parent for hybrid evidence or direct-mode metadata
          --s3-part-mib <S3_PART_MIB>          Multipart buffer or recovery chunk size in MiB (default 8, range 5–256)
    ```

[Windows help](help/collect-test.txt) · [Linux offline help](help/collect-test-linux.txt).
