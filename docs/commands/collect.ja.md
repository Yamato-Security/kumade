# `collect`

DFIR アーティファクトを収集します。

E01 または DD のファイルを直接開くには `--image FILE` を指定します。[ディスクイメージからの収集](../collection/offline.md#disk-images)を参照してください。

[収集方針の一覧](../collection/policy.md)で指定名、取扱区分、対象 OS、サイズの上限を確認できます。`-A` は対象 OS に対応するすべてのカタログ定義を選択します。既定の選択でも全件選択でも、`--include-category` と `--exclude-category` で収集範囲を調整できます。

どちらの YARA スキャンも明示的に有効にするまで実行されません。稼働中の Windows で `-f core -p extended` を指定すると、ファイルには Core、プロセスには Extended が使われます。[YARA Forge のルールセットの選択](../collection/policy.md#choose-yara-forge-bundles)を参照してください。

ライブ収集や NTFS の直接読み取りが必要な証拠には、Windows ネイティブのビルドを管理者として実行してください。収集元を指定しない場合、Kumade は固定ボリュームを検出し、アーティファクトのカタログに従って証拠を選択します。Windows の回復パーティション（WinRE）も含めるには `--include-recovery-partitions` を指定するか、`--volume` で明示的に指定します。オフラインの収集元は `-d` で指定します。ディスク上のアーティファクトを種類ごとに選ぶには、`-a`（`--artifact`）を繰り返し指定します。稼働中の端末では、`-L`（`--no-live-info`）を付けるとライブインベントリの取得を省略できます。稼働中の Windows では、ウィザードは RAM の取得から始まります。パーティション全体のイメージを取得するには、[`forensic-copy`](forensic-copy.md) を使ってください。

```powershell
.\kumade.exe collect -o E:\Evidence
.\kumade.exe collect -w --zip E:\Evidence
.\kumade.exe collect -w -L -P -a windows.eventlogs -a windows.prefetch -o E:\Evidence
.\kumade.exe collect --no-wizard --volume C: --create-vss-snapshot --vhdx E:\Evidence
.\kumade.exe collect -w --volume C: --hibernation -o E:\Evidence
```

`--case IR-042 --examiner "A. Sato" --note "Before restart"` で[案件情報](../collection-wizard.md#case-information)を記録できます。メモを追加するには `--note` を繰り返し指定します。ローカルで自動生成される名前の末尾に案件 ID を付ける場合は `--case-in-name` を追加します。

`-H E:\Reports\HOST01.html` または `--html-summary E:\Reports\HOST01.html` を追加すると、収集結果とは別に[単体で開ける HTML サマリー](../output/html-summary.md)を保存できます。ZIP を暗号化しても、ファイルパスやライブ情報を含むレポートはローカルに平文で保存されます。過去の VSS スナップショットを収集する場合は `-s` または `--vss-snapshots` を使ってください。

IIS W3C ログや HTTPERR ログを収集すると、[Sigma アラート](../output/html-summary.md#review-sigma-alerts)も表示します。レポートにはリクエストの URI やクエリ文字列が含まれる場合があります。

可能な限り、収集元とは別のボリュームに保存してください。`-X`（`--allow-same-volume-output`）を指定すると収集元のボリュームに書き込めますが、復元可能な証拠を上書きするおそれがあります。ドライブに空きがあっても、シャドウコピーの保存領域が上限に達すると、[以前のスナップショットが削除される](../benchmarks/windows-11.md#snapshot-history)ことがあります。ライブ収集時の S3 復旧用ワークスペースには、引き続き別のボリュームが必要です。

`-w`（`--no-wizard`）を指定すると、質問を省略し、既定の設定に明示したオプションを加えて収集します。`-b`（`--background`）も質問を省略し、標準出力には何も書き込まず、処理の優先度を下げます。進捗を表示したまま優先度を下げるには [`--low-priority`](../collection-wizard.md#low-priority) を使います。どちらも取得ワーカー数の上限は 2 です。[スクリプト](../collection-wizard.md#running-from-a-script)から実行する場合に使います。`--pause-on-exit` を指定すると、終了前に Enter キーの入力を待つため、[ショートカット](custom-collector.md)から開いたウィンドウが閉じずに残ります。ディスクからの既定の収集には、スワップファイル、休止状態ファイル、既存のクラッシュダンプとミニダンプが含まれます。個別に切り替えられる項目は、[ウィザードの既定値](../collection-wizard.md#defaults)に一覧があります。DPAPI のマスターキー、保存済みの資格情報、資格情報コンテナー、ブラウザーの鍵は既定では収集しません。収集するには `-k`（`--dpapi`）を追加します。`-m` を指定すると、稼働中の RAM、使用中のページファイル、システムのスワップファイルをまとめて取得します。RAM に付随するこの 2 つのファイルは、`--no-memory-pagefile` と `--no-memory-swapfile` で個別に除外できます。`--memory-compress` を追加すると、RAM をサイズの小さい[圧縮ダンプ](../memory-acquisition.md#compressed-ram-dumps)（`Memory.zdmp`）として保存します。新しいスナップショットには `--create-vss-snapshot`、既存のスナップショットには `--vss-snapshots`、プロセスメモリの YARA スキャンには `-p` または `--scan-processes`、PE のエントロピースキャンには `-e` または `--high-entropy` を使います。ディレクトリ（`-o`）、[ZIP](../output/zip.md)、VHDX、E01、SFTP、S3 から出力先を選んでください。出力先を指定すると、`--no-wizard` または `--background` を付けない限り、`collect` はウィザードを起動します。[ウィザード](../collection-wizard.md)、[収集ガイド](../collection/index.md)、[RAM の取得](../memory-acquisition.md)、[休止状態ファイル](../hibernation-acquisition.md)、[S3 への転送と復旧](../S3.md)、[出力ガイド](../output/index.md)を参照してください。

`--ai` を追加すると、[AI アシスタントの利用履歴と Windows Recall のデータ](../collection/ai-assistants.md)も収集します。AI グループに絞るには `-a windows.ai`、製品を個別に指定するには `-a windows.ai.codex` などを使います。開発ツールやレジストリの定義も選択した場合は、その対象ファイルも収集します。

[Windows アプリケーションの利用履歴](../collection/apps.md)は `--apps` で、対象の文書、バックアップ、録画、キャッシュは `--app-content` で追加できます。どちらも既定では無効です。製品を 1 つ選ぶには `-a windows.apps.teracopy`、グループ全体を選ぶには `-a windows.apps` または `-a windows.app-content` と指定します。

[通信履歴](../collection/comms.md)を追加するには `--comms`、メールボックス、添付ファイル、録画を追加するには `--comms-content` を指定します。どちらも既定では無効です。ディスクの収集対象を特定のクライアントに絞るには、たとえば `-a windows.comms.zoom` を指定します。通信履歴には機密情報を含み得る Signal の設定も含まれます。Thunderbird のプロファイル全体は別途選択が必要です。

主要なブラウザーの[閲覧履歴とダウンロード履歴](../collection/browsers.md)は既定で収集します。`--browser-activity` でほかのブラウザーやセッションの記録を、`--browser-content` でキャッシュやサイトデータを、`--browser-profiles` でプロファイル全体を追加します。プロファイル全体には保存済みのログイン情報や Cookie が含まれる場合があります。Edge の利用履歴に絞る場合は `-a windows.browser-activity.edge` を指定します。

[Windows サーバー](../collection/servers.md)では、`--server-logs` でアプリケーションのログを、`--server-content` で特定の設定ファイルや Web ファイル、大容量のデータを追加できます。どちらも既定では無効です。ディスクの収集対象を Exchange のログだけに絞るには `-a windows.server-logs.exchange` を指定します。

[Windows ソフトウェア](../collection/software.md)のインストール・更新履歴は `--software`、一部のキャッシュや大容量データは `--software-content`、パッケージのフォルダー全体は `--appx-packages` で追加します。すべて既定では無効です。ディスクの収集対象を AppX の登録データベースに絞るには `-a windows.software.apprepository` を指定します。

[Windows ストレージ](../collection/storage.md)では、`--storage` で MFT ミラー、ブート構成データ、パッケージのハイブ、同期設定を追加します。署名カタログとカーネルライブダンプは `--storage-content`、Linux ファイルシステムは `--wsl`、既存の VSS の保存ファイルは `--vss-store-files` で指定します。4 つとも既定では無効です。

[セキュリティ製品のログとアプリケーション制御ポリシー](../collection/security.md)を追加するには `--security-logs` を指定します。追加の隔離データ、調査対象のファイル、設定は `--security-content` で個別に選択します。Defender の隔離データは既定の収集対象です。

[ネットワークと VPN のログ](../collection/network.md)を追加するには `--network-logs` を指定します。機密情報を含む設定、印刷データ、Apple デバイスのバックアップはそれぞれ `--network-profiles`、`--print-jobs`、`--mobile-backups` で個別に選択します。

[リモートアクセスの調査](../collection/remote.md)では、まず `--remote-logs` でログを取得します。必要に応じて接続設定は `--remote-profiles`、セッションの内容は `--remote-content`、プログラムやスクリプトは `--remote-binaries` で追加します。

[Windows の診断ログ](../collection/logs.md)は `--system-logs` と `--system-traces` で追加します。`--wer-content` はメモリの内容を含む可能性のあるクラッシュ時の添付ファイルが必要な場合に使います。

[アカウント活動](../collection/accounts.md)のログは `--account-logs`、設定は `--account-profiles` で追加します。コマンド履歴の収集が許可されている場合は、別途 `--account-history` を指定します。

`--startup-files`、`--startup-binaries`、`--driver-files`、`--wmi-backups` で、ハンティングのしきい値にかかわらず[永続化の証拠](../collection/persistence.md)を追加できます。

クライアント側の[ファイル操作や転送履歴](../collection/files.md)には `--file-activity` と `--transfer-history` を使います。内容の収集が許可されている場合は `--file-content` や `--sync-content` を別途選択します。

[実行履歴の証拠](../collection/execution.md)には `--execution-traces`、`--command-history`、`--command-output`、`--clipboard` を指定します。機密情報を含む履歴の収集範囲を事前に確認してください。

取得のワーカー数は、既定で利用可能な論理 CPU の数（最大 4）です。`-T` には 1～128 を指定できますが、作業項目の数や低優先度モードの上限を超えることはありません。`--reserve-mib` の既定値は 2048 です。ディスクやネットワークの速度に制約がある場合、ワーカーを増やしても速くなるとは限りません。

`--zip` と一緒に `-Z` または `--zip-recipient` を指定すると、耐量子暗号に対応した age の公開鍵で [ZIP 全体を暗号化](../output/zip.md#post-quantum-encryption)できます。例えば `.\kumade.exe collect -w --zip E:\Evidence -Z .\encryption-key.pub` を実行すると `.zip.age` ファイルが出力されます。分析用の端末で [`create-encryption-keys`](create-encryption-keys.md) と [`decrypt`](decrypt.md) を実行し、秘密鍵はその端末で保管してください。

`--vhdx` または `--e01` に `--zip` を追加すると通常の [ZIP にイメージを格納](../output/zip.md#packaging-images)し、`-Z encryption-key.pub` を追加すると暗号化します。例えば `.\kumade.exe collect -w --e01 E:\Evidence\case.E01 -Z .\encryption-key.pub` を実行すると `case.E01.zip.age` が作成されます。ZIP にまとめない `--vhdx` と `--e01` の出力は exFAT の USB ドライブにも保存できますが、イメージを ZIP にまとめるには NTFS のドライブが必要です。VHDX を ZIP にまとめる場合は、収集サイズの 2 倍以上の空き容量を確保してください。

`--zip-split-mib 1024` を追加すると、ZIP を 1,024 MiB 以下の番号付きファイル（`.zip.001`、`.zip.002`、…）に分けて保存します。[分割アーカイブ](../output/zip.md#split-archives)を参照してください。

既定では、`collect` は選択したアーティファクトを保存した後に[永続化を調査](hunt-persistence.md)し、評価が `LOW` 以上の永続化エントリについて、エントリそのもののファイルやエントリが起動するファイルを収集します。基準は `--persistence-min-severity` で変更でき、`-P`（`--no-persistence-files`）を指定するとこの処理を行いません。収集結果の `ScanResults` フォルダーには `Persistence.csv`、`PersistenceCoverage.csv`、`PersistenceSummary.json` を保存し、WMI による永続化が見つかった場合は `WmiSubscriptions.txt` も保存します。

[`--scan-files`](scan-files.md) を追加すると、カタログの収集後に選択した収集元をスキャンし、YARA ルールに一致したファイルを保全します。ローカルのルールファイル、ディレクトリ、または Forge の ZIP は `--yara-rules` で指定します。ファイルスキャンは既定で無効です。収集対象に選択したアーティファクト以外のファイルも調べます。

## 署名のない EXE ファイルの収集 { #collect-unsigned-exe-files }

YARA ルールやエントロピーのしきい値で検出できない実行ファイルを探すには、`-u` または `--unsigned-pe` を指定します。稼働中の Windows、マウント済みのボリューム、`--image` で指定した DD・E01 イメージ内の NTFS が対象です。既定では無効です。通常のアーティファクトを取得した後にスキャンするため、追加のファイル数と容量は `collect-test` で事前に確認してください。

```powershell
.\kumade.exe collect-test -u -o E:\Plans\Executables
.\kumade.exe collect -w -u --unsigned-pe-pattern 'Windows/Temp/**/*.exe' --unsigned-pe-pattern 'Users/Public/**/*.exe' -o E:\Evidence
.\kumade.exe collect -w --image workstation.E01 -u -o E:\OfflineEvidence
```

`--unsigned-pe-pattern` を複数回指定すると、いずれかのパターンに一致するパスに絞り込めます。ボリューム直下からの相対パスを `/` で区切り、引用符で囲みます。`**/*` を指定しても対象は EXE ファイルだけです。ほかの収集機能の対象は変わりません。

### EXE ファイルの絞り込み手順 { #how-kumade-filters-exe-files }

1. ファイル名が `.exe` で終わるファイルを選びます。大文字と小文字は区別しません。
2. PE（Portable Executable）ヘッダーを検証し、実行可能ファイルを示すフラグ（`IMAGE_FILE_EXECUTABLE_IMAGE`）が立っていることを確認します。
3. DLL フラグ（`IMAGE_FILE_DLL`）が立っているファイルを除外します。ファイル名が `.ni.exe` で終わる .NET ネイティブイメージの DLL も対象外です。
4. 埋め込みの Authenticode 署名があれば、署名を検証し、署名に含まれるハッシュ値がファイルから計算した値と一致するか確認します。
5. 埋め込み署名がない場合は、収集元ボリュームにある署名済みの Windows セキュリティカタログ（`Windows/System32/CatRoot/*/*.cat`）と SHA-1 または SHA-256 のハッシュ値を照合します。
6. 埋め込み署名がなく、カタログにも一致しないファイルを `UnsignedCandidate` として収集します。埋め込み署名を検証できないファイルも収集し、`SignatureReview` として区別して報告します。
7. 通常の収集対象に含まれるファイルは、取得済みのコピーを使います。同じパスのファイルを二重にコピーすることはありません。

### EXE レポートの読み方 { #reading-the-exe-reports }

- **追加の容量**　レポートに記載されたファイルがすべて追加でコピーされるわけではありません。`UnsignedPE.csv` または `UnsignedPE.jsonl` の `AlreadyPlanned` を確認してください。どちらにも同じ候補が記録されます。`UnsignedPESummary.json` の `AdditionalFiles` と `AdditionalBytes` は、収集元ごとに新たに追加するファイルの件数と合計バイト数を示します。`SkippedDLLs` は手順 3 で除外したファイルの件数です。
- **署名の確認範囲**　`CatalogCoverage` と `DiscoveryIssues.csv` を確認してください。カタログの不足やパッケージ単位の署名により、署名が見つからないことがあります。端末上で生成された .NET アセンブリや正規のツールも候補に含まれます。埋め込み署名が破損している場合や、未対応の形式の場合も確認が必要です。
- **ファイルの特定**　`SHA256` でグループ化し、`RelativePath` で各ファイルの保存場所を確認します。`HashMatchesAnalysis` は、取得時と解析時に記録したハッシュ値を比較します。`CollectionStatus` を確認し、出力も検証してください。ハッシュ値が一致していても、保存後にセキュリティ製品がファイルを隔離したかどうかは分かりません。`Machine` は PE のマシンコードです。実行時のビット数を推定する際は `IsManaged` と `CLRFlags` も確認してください。

[Windows 11 の測定結果](../benchmarks/windows-11.md#unsigned-executables)では、ドライブ全体とユーザープロファイル配下だけを検査した場合の所要時間、追加ファイル数、容量を比較しています。

Kumade は署名の整合性をオフラインで検証します。ファイルの実行や外部の証明書サービスへの問い合わせは行わず、解析端末のカタログも使いません。証明書の信頼性、有効期限、失効状態は確認しません。署名の有無だけでファイルが悪意のあるものかどうかは判断できません。

## 削減量の読み方 { #reading-the-reduction-figure }

開始時のヘッダーには、ホスト名と、選択した収集元のボリュームの使用済み容量、空き容量、合計容量を表示します。オフラインのフォルダーでは、`--computer` でホスト名を指定してください。

`Results saved` には最終的なサイズを表示します。次の行の `Reduction` は、検出を開始した時点で選択した収集元のボリュームで使われていた容量と比べて、収集結果がどれだけ小さいかを示します。たとえば、使用中の 60 GiB から 6 GiB を保存した場合、削減量は 54 GiB（90%）です。複数の VSS スナップショットを収集した場合も、各ボリュームは 1 回だけ数えます。出力のほうが大きい場合は、増加として報告します。

ディレクトリ出力では、保存したファイルの長さの合計を使います。ZIP と VHDX では完成したコンテナーの長さ、E01 ではすべてのセグメントを含めた長さを使い、リモートへの転送では、確認応答のあった転送が参照する保存済みのオブジェクトを数えます。展開済みのオフラインのフォルダーには測定できる元のドライブの使用量がないため、削減量は利用できないと表示します。この割合は収集結果のサイズを表すもので、証拠の網羅性を測るものではありません。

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

[Windows 版のヘルプ](help/collect.txt) · [Linux 版（オフライン収集）のヘルプ](help/collect-linux.txt)。
