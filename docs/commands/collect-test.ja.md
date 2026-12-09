# `collect-test`

証拠をコピーせずにファイルを探索し、収集計画を書き出します。

E01 または DD のファイルを直接開くには `--image FILE` を指定します。[ディスクイメージからの収集](../collection/offline.md#disk-images)を参照してください。

選択したファイルとストリームを、内容をコピーせずに事前確認できます。既定の形式は JSON です。表計算ソフトで扱う場合は `--plan-format csv` を指定します。収集元ごとの行には、ID、コンピューター名、ルート、取得方法、予定しているファイル・ストリームの数とサイズが表示されます。アーティファクトごとの行には、名前、ID、一致した件数が表示されます。どちらの一覧でも、サイズを先に、ファイル・ストリームの数を後に表示します。緑の行が先頭に並び、判明しているバイト数が大きい順に表示されます。サイズの一部しか見積もれない場合は、判明している小計と、サイズが不明な件数を表示します。青は一致したすべてのサイズが不明、オレンジは一致なしまたは収集元なし、赤はそのアーティファクトが除外されたことを示します。同順のものは名前順に並びます。「一致なし」は、探索した場所で候補が見つからなかったことを意味します。探索のカバレッジが不完全な場合は、別に表示されます。1 つのファイルやストリームが、複数のアーティファクトのファミリーに一致することがあります。全体の合計では 1 回だけ数えます。除外された項目には、有効にする方法が表示されます。エントロピーの高いバイナリは `-e` または `--high-entropy`、プロセスのスキャンは `-p` または `--scan-processes` を指定すると表示されます。使用中のページファイルはライブ取得の項目に表示され、`-m` を指定すると RAM と一緒に取得されます。ライブ取得の一覧は別に表示され、RAM、それに付随するファイル、稼働中のシステム情報、YARA が含まれます。`-m` は、ライブ収集で RAM の取得フェーズを選択します。事前確認では DumpIt を実行せず、仮のバイト数をディスクの合計に加えることもありません。これらの選択内容は、`Plan.json` の `MemoryRequested` と `LiveAcquisition` に記録されます。ライブでの事前確認では、除外した Windows の回復パーティション（WinRE）を `Excluded` として表示します。そのアーティファクトも事前確認するには、`--include-recovery-partitions` を追加します。探索で見つかった問題の総数は、状態ごとの内訳とともに表示されます。コンソールの内訳を省略するには `-q` を使います。

CSV 形式の事前確認では、UTF-8 の表を 5 つ、出力ディレクトリの直下に書き出します。

| ファイル | 内容 |
|---|---|
| `Plan-Files.csv` | ファイルまたは名前付きストリームごとに 1 行です。収集元のパスと相対パス、アーティファクト ID、バイト単位のサイズ、UTC のタイムスタンプ、利用できる場合は想定される SHA-256 を記録します。サイズが空欄の場合は不明、0 の場合は空のファイルまたはストリームを示します。 |
| `Sources.csv` | 収集元ごとに 1 行です。ホスト、ルート、範囲、利用できるスナップショットの詳細を記録します。イメージを指定した場合は、ボリュームのオフセットと長さもバイト単位で記録します。プロファイルのパスの一覧は、セル内に JSON 配列で記録します。 |
| `Coverage.csv` | 収集元とアーティファクトのファミリーの組み合わせごとに 1 行です。検出数、状態、理由を記録します。 |
| `DiscoveryIssues.csv` | 問題ごとに 1 行です。収集元、パス、状態、理由を記録します。ヘッダー行だけの場合は、探索で問題が記録されなかったことを示します。 |
| `Plan-Summary.csv` | 計画の作成時刻、カタログのハッシュ、ファイル数とバイト数の合計、要求されたライブ取得やスキャンを記録します。 |

事前確認を再実行すると、選択した形式のレポートが更新されます。形式を切り替えても、以前の形式のファイルはそのまま残ります。`collect` は、証拠の検証用に常に JSON を書き出します。`--high-entropy` を指定した場合は、エントロピーのレポートも更新されます。既存の証拠の収集結果と並行して作業する場合は、計画用に別のディレクトリを使ってください。計画は、探索した時点に存在したファイルを表します。`collect-test` は VSS スナップショットを作成しません。

```powershell
.\kumade.exe collect-test --volume C: --artifact windows.prefetch -o E:\Plans\Prefetch
.\kumade.exe collect-test -d D:\Case\C --computer HOST01 -o E:\Plans\Offline
.\kumade.exe collect-test --plan-format csv -o E:\Plans\Spreadsheet
```

論理サイズの見積もりは、ファミリー間で重複することがあります。ロック中のファイルや、NTFS の直接読み取りでしか読めないファイルのサイズは、不明になるか、メタデータの読み取りが必要になる場合があります。計画の作成時に、見積もりのためにすべてのデータのハッシュを計算することはありません。[サイズの見積もり](../collection-wizard.md#size-estimation)を参照してください。

## コマンドヘルプ全文 { #full-command-help }

`kumade 1.0.0` 時点のスナップショットです。別のソースやリリースのリビジョンを使う場合は、お使いのバイナリの `--help` を確認してください。

??? info "Windows のヘルプを表示"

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

[Windows 版のヘルプ](help/collect-test.txt) · [Linux 版（オフライン収集）のヘルプ](help/collect-test-linux.txt)。
