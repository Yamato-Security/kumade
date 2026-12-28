# `collect-test`

証拠をコピーせずにファイルを探索し、収集計画を書き出します。

E01 または DD のファイルを直接開くには `--image FILE` を指定します。[ディスクイメージからの収集](../collection/offline.md#disk-images)を参照してください。

負荷の高い端末で [`--low-priority`](../collection-wizard.md#low-priority) を指定すると、計画作成の優先度を下げ、追加スキャンのワーカー数を最大 2 に制限します。`-b` では標準出力も抑制します。

[収集方針の一覧](../collection/policy.md)で指定名、取扱区分、対象 OS、サイズの上限を確認できます。`-A` は対象 OS に対応するすべてのカタログ定義を選択します。既定の選択でも全件選択でも、`--include-category` と `--exclude-category` で収集範囲を調整できます。

`-f core` を指定すると、収集計画の作成時にファイルスキャンを実行して対象ファイルを見積もります。`-p extended` を指定した場合は、プロセスメモリを読み取らずにスキャンの選択だけを記録します。

[AI アシスタントのデータ](../collection/ai-assistants.md)を追加した収集範囲を確認するには `--ai`、AI グループだけを確認するには `-a windows.ai` を使います。

[Windows アプリケーションの利用履歴](../collection/apps.md)は `-a windows.apps` で、大容量のコンテンツは `-a windows.app-content` で収集対象を確認できます。通常の収集計画に追加したときの影響は `--apps` または `--app-content` で確認します。

[通信履歴](../collection/comms.md)は `-a windows.comms`、コンテンツは `-a windows.comms-content` で収集対象を確認できます。通常の収集と重複するものを調べるには、`--comms` または `--comms-content` を指定します。通信履歴には機密情報を含み得る Signal の設定も含まれます。Thunderbird のプロファイル全体は別途選択が必要です。

[ブラウザーの追加の利用履歴](../collection/browsers.md)、キャッシュ、プロファイル全体の収集範囲は、`-a windows.browser-activity`、`-a windows.browser-content`、`-a windows.browser-profiles` で個別に確認できます。通常の収集に追加した場合の合計サイズは、`--browser-activity`、`--browser-content`、`--browser-profiles` で見積もります。

[サーバーのログとその他のファイル](../collection/servers.md)を個別に見積もるには、`-a windows.server-logs` または `-a windows.server-content` を指定します。通常の収集対象に加えて見積もる場合は `--server-logs` または `--server-content` を指定します。

[ソフトウェアとパッケージの収集対象](../collection/software.md)は `--software`、`--software-content`、`--appx-packages` で確認できます。収集前にパッケージフォルダーのサイズやプライベートなデータの有無を確認してください。

[ストレージの収集対象](../collection/storage.md)は `--storage`、`--storage-content`、`--wsl`、`--vss-store-files` で確認できます。収集前に仮想ディスクや VSS の保存ファイルのサイズを確認してください。

[セキュリティ製品のログ](../collection/security.md)は `--security-logs`、追加の隔離ファイルや設定は `--security-content` で見積もれます。既定の Defender の隔離ファイルを含めず、ログを中心としたディスク収集計画に絞るには `-a windows.security-logs` を指定します。

[ネットワークと VPN のデータ](../collection/network.md)は `--network-logs` と `--network-profiles` で見積もれます。印刷した文書や端末のバックアップをコピーする前に、`--print-jobs` と `--mobile-backups` の対象も個別に確認してください。

[リモートアクセス関連のデータ](../collection/remote.md)は `--remote-logs`、`--remote-profiles`、`--remote-content`、`--remote-binaries` で見積もれます。私的なやり取りやプログラムをコピーする前に、ファイル一覧を確認してください。

追加の [Windows のログとトレース](../collection/logs.md)は `--system-logs` と `--system-traces` で見積もります。大きなクラッシュ時の添付ファイルは `--wer-content` で別途確認できます。

`--account-logs`、`--account-profiles`、`--account-history` で[アカウント関連データ](../collection/accounts.md)の収集対象を見積もり、該当するユーザープロファイルを確認します。

[起動ファイル、プログラム、ドライバー、WMI バックアップ](../collection/persistence.md)の容量を見積もります。ハンティングで追加されるファイルは含まれません。

[ファイル操作や転送履歴](../collection/files.md)は `--file-content` や `--sync-content` と分けて見積もります。ローカルの同期フォルダーは大容量になる場合があります。

[実行履歴の証拠](../collection/execution.md)と `--clipboard` で収集する保存済みの記録は別々に確認できます。一部のシェル履歴は通常の収集対象にも含まれます。

`-o DIR` で指定したローカルディレクトリに収集計画を書き出します。選択したファイルとストリームを、内容をコピーせずに事前確認できます。既定の形式は JSON です。表計算ソフトで扱う場合は `--plan-format csv` を指定します。収集元ごとの行には、ID、コンピューター名、ルート、取得方法、予定しているファイル・ストリームの数とサイズが表示されます。アーティファクトごとの行には、名前、ID、一致した件数が表示されます。どちらの一覧でも、サイズを先に、ファイル・ストリームの数を後に表示します。緑の行が先頭に並び、判明しているバイト数が大きい順に表示されます。サイズの一部しか見積もれない場合は、判明している小計と、サイズが不明な件数を表示します。青は一致したすべてのサイズが不明、オレンジは一致なしまたは収集元なし、赤はそのアーティファクトが除外されたことを示します。同順のものは名前順に並びます。「一致なし」は、探索した場所で候補が見つからなかったことを意味します。探索のカバレッジが不完全な場合は、別に表示されます。1 つのファイルやストリームが、複数のアーティファクトのファミリーに一致することがあります。全体の合計では 1 回だけ数えます。除外された項目には、有効にする方法が表示されます。エントロピーの高いバイナリは `-e` または `--high-entropy`、プロセスのスキャンは `-p` または `--scan-processes` を指定すると表示されます。使用中のページファイルはライブ取得の項目に表示され、`-m` を指定すると RAM と一緒に取得されます。ライブ取得の一覧は別に表示され、RAM、それに付随するファイル、稼働中のシステム情報、YARA が含まれます。`-m` は、ライブ収集で RAM の取得フェーズを選択します。事前確認では DumpIt を実行せず、仮のバイト数をディスクの合計に加えることもありません。これらの選択内容は、`Plan.json` の `MemoryRequested` と `LiveAcquisition` に記録されます。ライブでの事前確認では、除外した Windows の回復パーティション（WinRE）を `Excluded` として表示します。そのアーティファクトも事前確認するには、`--include-recovery-partitions` を追加します。探索で見つかった問題の総数は、状態ごとの内訳とともに表示されます。コンソールの内訳を省略するには `-q` を使います。

RAM の取得を選択すると、コンソールに予定のファイル名が表示されます。`-m` を指定すると `Memory.dmp`、さらに `--memory-compress` を指定すると `Memory.zdmp` になります。JSON では `LiveAcquisition.MemoryOutputFile`、CSV のサマリーでは `MemoryOutputFile` に記録されます。RAM の取得を無効にすると、JSON ではこの項目が省略され、CSV のセルは空欄になります。

CSV 形式の事前確認では、UTF-8 の表を 5 つ、出力ディレクトリの直下に書き出します。

| ファイル | 内容 |
|---|---|
| `Plan-Files.csv` | ファイルまたは名前付きストリームごとに 1 行です。収集元のパスと相対パス、アーティファクト ID、バイト単位のサイズ、UTC のタイムスタンプ、利用できる場合は想定される SHA-256 を記録します。サイズが空欄の場合は不明、0 の場合は空のファイルまたはストリームを示します。 |
| `Sources.csv` | 収集元ごとに 1 行です。ホスト、ルート、範囲、利用できるスナップショットの詳細を記録します。イメージを指定した場合は、ボリュームのオフセットと長さもバイト単位で記録します。プロファイルのパスの一覧は、セル内に JSON 配列で記録します。 |
| `Coverage.csv` | 収集元とアーティファクトのファミリーの組み合わせごとに 1 行です。検出数、状態、理由を記録します。 |
| `DiscoveryIssues.csv` | 問題ごとに 1 行です。収集元、パス、状態、理由を記録します。ヘッダー行だけの場合は、探索で問題が記録されなかったことを示します。 |
| `Plan-Summary.csv` | 計画の作成時刻、カタログのハッシュ、ファイル数とバイト数の合計、要求されたライブ取得やスキャンを記録します。 |

事前確認を再実行すると、選択した形式のレポートが更新されます。形式を切り替えても、以前の形式のファイルはそのまま残ります。`collect` は、証拠の検証用に常に JSON を書き出します。`--high-entropy` を指定した場合は、エントロピーのレポートも更新されます。永続化のエントリが起動するファイルは、収集時に見つかるものとして一覧に表示されます。`collect-test` はレジストリハイブをコピーしないため、これらは調査しません。エントリを事前に確認するには [`hunt-persistence`](hunt-persistence.md) を実行します。既存の証拠の収集結果と並行して作業する場合は、計画用に別のディレクトリを使ってください。計画は、探索した時点に存在したファイルを表します。`collect-test` は VSS スナップショットを作成しません。

```powershell
.\kumade.exe collect-test --volume C: -a windows.prefetch -o E:\Plans\Prefetch
.\kumade.exe collect-test -d D:\Case\C --computer HOST01 -o E:\Plans\Offline
.\kumade.exe collect-test --plan-format csv -o E:\Plans\Spreadsheet
```

論理サイズの見積もりは、ファミリー間で重複することがあります。ロック中のファイルや、NTFS の直接読み取りでしか読めないファイルのサイズは、不明になるか、メタデータの読み取りが必要になる場合があります。計画の作成時に、見積もりのためにすべてのデータのハッシュを計算することはありません。[サイズの見積もり](../collection-wizard.md#size-estimation)を参照してください。

[`--scan-files`](scan-files.md) を指定すると、プレビュー時にも実際にファイルを読み取り、YARA ルールを評価します。収集計画の形式にかかわらず `YaraFileSummary.json` と `YaraFileDetections.csv` を出力します。実際に収集するまでは取得結果の欄は空欄です。

`-u` または `--unsigned-pe` を指定すると、`.exe` の署名と Windows カタログを照合し、`UnsignedPE.csv`、`UnsignedPE.jsonl`、`UnsignedPESummary.json` を出力します。既定では無効です。対象ファイルを読み取りますが、コピーは行いません。`AdditionalBytes` は新たに追加する候補のみの合計です。[署名の確認方法と対象範囲](collect.md#collect-unsigned-exe-files)も参照してください。

## コマンドヘルプ全文 { #full-command-help }

`kumade 1.3.0` 時点のスナップショットです。別のソースやリリースのリビジョンを使う場合は、お使いのバイナリの `--help` を確認してください。

??? info "Windows のヘルプを表示"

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

[Windows 版のヘルプ](help/collect-test.txt) · [Linux 版（オフライン収集）のヘルプ](help/collect-test-linux.txt)。
