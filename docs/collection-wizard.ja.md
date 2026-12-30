# 収集ウィザード { #collection-wizard }

収集には出力先の指定が必要です。`-o DIR`、または `--zip`、`--vhdx`、`--e01`、`--sftp`、`--s3` のいずれかを指定します。出力先を指定すると、`collect` はウィザードを起動します。ウィザードは、収集する証拠と使用するオプション機能を尋ね、転送する論理サイズの見積もりを表示し、スナップショット、エントロピー解析、プロセスのスキャン、証拠の出力を始める前に確認を求めます。`collect` だけを実行するとヘルプが表示されます。`collect-test` は、引き続き対話なしで計画を作成するコマンドです。回答を保存して質問なしで収集する Windows のショートカットを作るには、[`custom-collector`](commands/custom-collector.md) を使います。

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

`-w`（`--no-wizard`）を指定すると、質問を省略します。指定していない機能は既定値のままで、明示した収集フラグが反映されます。標準入力をリダイレクトした場合もウィザードは起動し、回答を標準入力から読み取ります。EOF、`q`、または最後の確認での拒否では、収集を開始せずに終了します。yes/no や数値の回答が無効な場合は、再入力を求めます。`collect` で `--sftp-password-stdin` を使い、対話なしで SFTP の認証を行うには、`--no-wizard` または `--background` を指定してください。`-w` を指定すると、ディスクの計画ができた時点で **Collection settings** を表示します。RAM と揮発性の高い稼働中のシステム情報は、有効にした場合は最初に取得します。選択したディスクの各カテゴリには、推定バイト数とファイルまたはストリームの数を表示します。有効なカテゴリで検出が不完全なまま、ファイルを 1 つも確認できなかった場合は、その旨を示します。

| ステータス | 意味 |
|---|---|
| **Enabled**（緑） | 機能が有効か、カテゴリに取得予定の証拠があります。 |
| **Disabled**（赤） | 最終的な設定またはアーティファクトの選択によって無効になっています。 |
| **Skipped**（オレンジ） | 選択に一致するファイルやスナップショットがないか、要求したライブ機能がオフラインの入力では使えません。 |

これらは計画段階の見積もりです。取得の結果は、結果の概要で報告されます。通常の出力を抑えるには、`-w` と一緒に `-q` を指定します。

**分類と収集範囲**　同じ分類に複数の質問があっても、回答はそれぞれ独立しています。たとえば **Web Browsers** の履歴を有効にしたまま、プロファイル全体の収集は無効にできます。`?` を入力すると、対象の ID、追加オプション、取り扱い上の注意点が表示されます。実際の読み取り順はファイルの揮発性で決まります。

手順を自動化する場合は `--no-wizard` と必要なオプションを使ってください。今回の変更で質問の数と順序が変わりました。古い回答をそのまま標準入力に渡すと、意図しない項目を選択するおそれがあります。

### スクリプトから実行する { #running-from-a-script }

`collect`、`collect-test`、`forensic-copy`、`hunt-persistence`、`live-info`、`scan-files`、`scan-processes` に `-b`（`--background`）を指定すると、質問を表示せず、標準出力には何も書き込みません。コマンドは収集が終わるまで待ちます。エラーとリモートでの検証の受領記録は、標準エラー出力に書き込まれます。SFTP では、一時的なパスワードを `--sftp-password-stdin` でパイプから渡してください。

収集中に進捗表示用のプログラムが終了しても、Kumade は証拠のコピーと整合性情報の記録を続けます。標準出力に書き込めなくなると、リモート検証用の受領記録は標準エラー出力に書き込まれます。両方の出力を保存してください。SFTP 受信側のコンソールは、一時認証情報を控えるまで開いたままにしてください。

```powershell
.\kumade.exe collect -b -o E:\Evidence 2> collection-stderr.txt
$LASTEXITCODE
```

`collect` の終了コードは、`0` が完了、`3` が一部のみの結果、`2` がエラーを意味します。

稼働中の Windows でウィザードに回答をパイプで渡している場合は、以前の `Full partition imaging?` への回答を削除してください。ウィザードは RAM の取得から始まるようになりました。RAM の取得を利用できない場合、最初の入力は稼働中のシステム情報の質問への回答になります。RAM の取得を有効にすると、次に `Compress RAM dump?` を質問するため、その回答も用意してください。対応している Windows ホストでは、新しいスナップショットの作成と既存のスナップショットの読み取りに、それぞれ回答を用意してください。

### 案件情報 { #case-information }

ワーカー数を選んだ後、**Add case information?** に **Yes** と答えると、証拠を収集した担当者や収集の目的を記録できます。既定は **No** です。案件 ID と担当者名を入力し、メモは 1 行ずつ入力します。空欄のまま Enter を押すと、その項目を飛ばすか、メモの入力を終了します。コマンドラインで指定した ID と担当者名は保持され、ウィザードで入力したメモは既存のメモの後に追加されます。

```powershell
.\kumade.exe collect -w -o E:\Evidence --case IR-042 --examiner "A. Sato" `
  --note "Laptop 7, reception desk" --note "Collected before restart"
```

3 項目とも任意です。`--case` と `--examiner` はそれぞれ UTF-8 で 256 バイトまで指定できます。`--note` は 1 件あたり UTF-8 で 4,096 バイトまで、最大 32 件指定できます。各項目は制御文字を含まない 1 行で入力してください。コマンドライン引数はシェルの履歴やプロセス一覧、イベントログに残る可能性があるため、機密性の高い情報にはウィザードを使ってください。

ローカルのフォルダー名やアーカイブ名に案件 ID を付けるには、名前に含めるかどうかを尋ねる質問に **Yes** と答えるか、`--case` と一緒に `--case-in-name` を指定します。例えば、`HOST01_2026-12-29_09-00-00_IR-042` の時刻は収集開始時刻（UTC）です。Kumade はファイル名に使えない文字をエンコードし、拡張子を除く名前全体を UTF-8 で 220 バイトまでに制限します。明示的に指定したアーカイブ名は変更しません。ZIP を暗号化しても名前に付けた ID は見えます。SFTP と S3 の命名規則は変わりません。

[`custom-collector`](commands/custom-collector.md) も同じ質問を表示し、回答をショートカットに保存します。記録される項目については[検証](output/verification.md#case-records)を参照してください。スクリプトで収集する場合は、決まった順序で回答を渡す代わりに `-w` または `-b` を使ってください。

### 低優先度での収集 { #low-priority }

業務中のサーバーでは、ワーカー数の入力直前に表示される **Low priority** で **Yes** を選ぶと、収集開始の確認後に優先度が下がります。ファイルの探索とサイズの見積もりから優先度を下げるには、コマンドラインで `--low-priority` を指定します。この場合、ウィザードが開く前に選択が確定します。カスタムコレクターでも、実行先の端末に同じ設定を指定できます。

スクリプトでウィザードに回答する場合は、ワーカー数の直前に **Low priority** への回答を追加します。`--low-priority` を指定した場合は、この回答は不要です。

```powershell
# Keep the wizard and progress display
.\kumade.exe collect --low-priority -o E:\Evidence

# No prompts, progress visible, only one acquisition worker
.\kumade.exe collect -w --low-priority -T 1 -o E:\Evidence

# No prompts or stdout, up to two acquisition workers
.\kumade.exe collect -b -o E:\Evidence 2> collection-stderr.txt
```

`-b` で優先度が下がるのは `collect` と `collect-test` のみです。優先度を変えずに無人で収集するには、`-w -q` を使います。通常のメッセージは抑制されますが、リモート検証用の受領記録は標準出力に書き込まれることがあります。どのモードでもコマンドは処理の完了を待ちます。

`-T 8` を指定しても、取得ワーカー数は最大 2 です。1 を指定した場合は 1 のままです。この上限は取得処理のワーカープールに適用されます。プロセス全体のスレッド数、外部ツール、CPU 使用率やディスク帯域には上限を設定しません。

- **Windows** では [CPU の優先度を通常以下に設定し、プロセスをバックグラウンドモードに切り替える](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setpriorityclass)ことで、CPU、I/O、メモリの競合を抑えます。
- **Linux** では [nice 値 10](https://man7.org/linux/man-pages/man2/setpriority.2.html) と [ベストエフォートクラスの I/O 優先度 7](https://man7.org/linux/man-pages/man1/ionice.1.html) を要求します。既に優先度がそれより低ければ維持します。I/O 優先度の効果はディスクスケジューラーによって異なります。
- **macOS** では nice 値 10 と [ディスク I/O の抑制](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/setiopolicy_np.3.html) を要求します。

`Kumade/Run.json` の `LowPriorityRequested`、`AcquisitionWorkers`、`PriorityAdjustments` を確認してください。最後の項目に、OS が受け付けた CPU と I/O の設定および警告が記録されます。OS が設定を拒否しても、標準エラー出力に警告を表示し、ワーカー数の上限を維持して収集を続けます。収集対象やハッシュ計算、検証の手順は変わりません。収集時間が延びると、稼働中のファイルが途中で変化する可能性が高くなります。

[Windows と Linux の収集時間を比較する](benchmarks/index.md#background-acquisition) · [Windows 11 で収集中の CPU とメモリの使用量を確認する](benchmarks/background-collection.md)

## 既定値 { #defaults }

[収集方針の一覧](collection/policy.md)では、ウィザードの各グループの指定名を確認できます。`-A` を指定すると、対象 OS に対応するカタログ定義がすべて選択された状態で始まります。ファイルとプロセスの YARA スキャンはそれぞれ個別に実行の有無とルールセットを選択できます。`-Y` を指定するとファイルスキャンの質問を省略します。

表の行は、Kumade が証拠を取得する順序に従っています。スワップファイル、休止状態ファイル、既存のダンプは、最後のディスクのグループでまとめてコピーします。各手順の詳細は、[取得順序](acquisition-order.md)を参照してください。

| 機能 | 既定値 |
|---|---|
| 新たな物理 RAM の取得 | 無効。`--memory` には別途用意した DumpIt ツールキットが必要です |
| [圧縮した RAM ダンプ](memory-acquisition.md#compressed-ram-dumps)（`Memory.zdmp`） | 無効。RAM の取得を有効にした後に質問します。`--memory-compress` で有効にできます。 |
| 新たな RAM と同時に取得するページングファイルとスワップファイル | `-m` を指定するとどちらも有効です。`--no-memory-pagefile` または `--no-memory-swapfile` で個別に省略できます。 |
| 稼働中のシステム情報 | ライブ収集では有効で、クエリのワーカーは最大 2 つです。高速なクエリは RAM の直後に、時間のかかるクエリは更新頻度の高いディスク上のアーティファクトの後に実行します。 |
| 新しい VSS スナップショット | 無効。`--create-vss-snapshot` で有効にします。 |
| 既存の VSS スナップショット | 無効。選択した各ボリュームの最新のスナップショットには `--vss-snapshots newest` を、すべてのスナップショットには `--vss-snapshots all` を使います。 |
| ネイティブの読み取りと NTFS の直接読み取りによるロック中のファイルの取得 | 対応している環境では有効。整合性と引き換えに省略できるオプションではありません |
| 低優先度 | 既定では無効です。ウィザードまたは `--low-priority` で有効にします。`-b` でも有効になります。 |
| 取得ワーカー | 既定では利用可能な論理 CPU 数（上限 4）。`-T` には 1～128 を指定できます。低優先度モードでは最大 2 です。 |
| 案件情報 | 任意。`--case`、`--examiner`、`--note` またはウィザードで指定します。 |
| 稼働中のプロセスメモリの YARA スキャン | 無効。`-p` または `--scan-processes` で有効にします。更新頻度の高いディスク上のアーティファクトの後に実行します。既定では 2 つのワーカーと同梱のルールセットを使い、標準のバイナリでは Core を使います。 |
| ディスク上のスワップファイル（`swapfile.sys`） | 有効。`--no-swapfile` で無効にします。 |
| 休止状態ファイル（`hiberfil.sys`） | 有効。`--no-hibernation` で無効にします。 |
| 既存のクラッシュダンプ（`Windows/MEMORY.DMP`） | 有効。`--no-crash-dump` で無効にします。 |
| 既存のミニダンプ（`Windows/Minidump`） | 有効。`--no-minidumps` で無効にします。 |
| 開発ツールと AI ツールのデータ | 既定で有効。`windows.developer` には `.claude`、`.codex`、シェルの履歴などが含まれます。会話や資格情報が残っていることがあります。 |
| リモート接続と SSH | 既定で有効。`windows.ssh` は `.ssh` 内の秘密鍵も対象とします。RDP やリモートサポートの記録もこの項目で選択します。 |
| クラウド同期のメタデータ | 既定で有効。`windows.cloudsync` は OneDrive と Google Drive の記録を対象とします。 |
| [AI アシスタントの追加データ](collection/ai-assistants.md)（`windows.ai`） | 無効。`--ai` で有効にします。無効でも開発ツールやレジストリの収集対象に含まれるファイルがあります。 |
| [アプリケーションの利用履歴](collection/apps.md)（`windows.apps`） | 無効。`--apps` でログ、データベース、履歴、設定を追加します。 |
| [アプリケーションのコンテンツとキャッシュ](collection/apps.md)（`windows.app-content`） | 無効。`--app-content` で利用履歴とは別に追加できます。事前に容量を確認してください。 |
| [通信履歴の追加収集](collection/comms.md)（`windows.comms`） | 無効。`--comms` でメッセージのデータベース、通話履歴、ログ、機密情報を含み得る Signal の設定を追加します。 |
| [メールボックス、添付ファイル、録画、チャットのキャッシュ](collection/comms.md)（`windows.comms-content`） | 無効。`--comms-content` で個別に追加できます。メール、コラボレーションツール、任意で追加するブラウザーキャッシュの収集対象と重複したファイルは、合計に 1 回だけ加算します。 |
| `INetCache` 内の Outlook と Office のファイル | 既定で有効。Outlook mailboxes and opened attachments で `Content.Outlook` を、File and folder opening artifacts で `Content.MSO` と `Content.Word` を収集します。ブラウザーのキャッシュとは別に選択できます。 |
| [ブラウザーの閲覧履歴とダウンロード履歴](collection/browsers.md) | 主要なブラウザーでは既定で有効。Firefox のブックマークと旧 WebCache データベースを含みます。 |
| [ブラウザーの利用履歴の追加収集](collection/browsers.md)（`windows.browser-activity`） | 無効。`--browser-activity` で対象製品を増やし、セッション、設定、拡張機能のメタデータを追加します。 |
| [ブラウザーのキャッシュ、サイトデータ、拡張機能](collection/browsers.md)（`windows.browser-content`） | 無効。`--browser-content` で追加できます。事前に見積もり容量を確認してください。 |
| [ブラウザーのプロファイル全体](collection/browsers.md)（`windows.browser-profiles`） | 無効。キャッシュ、Cookie、保存済みのログイン情報を収集する許可がある場合のみ `--browser-profiles` を使用します。重複したファイルは合計に 1 回だけ加算します。 |
| [サーバーのログ、監査記録、トレースの追加収集](collection/servers.md)（`windows.server-logs`） | 無効。`--server-logs` で追加します。サーバーの役割と Windows イベントログは個別に指定します。 |
| [サーバーの設定ファイル、Web ファイル、データ](collection/servers.md)（`windows.server-content`） | 無効。収集の許可がある場合のみ `--server-content` で追加します。データベースやエクスポート、ビルド成果物のサイズを確認してください。 |
| [ソフトウェアのインストール、更新、利用状況](collection/software.md)（`windows.software`） | 無効。`--software` でインストールログ、更新履歴、パッケージの登録情報や設定を追加します。 |
| [ソフトウェアのキャッシュ、Cortana のデータ、Android のユーザーディスク](collection/software.md)（`windows.software-content`） | 無効。`--software-content` を指定する前にユーザーディスクのサイズを確認してください。 |
| [AppX パッケージのフォルダー全体](collection/software.md)（`windows.appx-packages`） | 無効。`--appx-packages` では他のグループが無効でも個人情報や大容量ファイルが含まれる場合があります。 |
| [ストレージのメタデータ、パッケージのハイブ、同期記録](collection/storage.md)（`windows.storage`） | 無効。`--storage` には MFT ミラーも含まれます。 |
| [署名カタログとカーネルライブダンプ](collection/storage.md)（`windows.storage-content`） | 無効。`--storage-content` には機密性の高いメモリの内容が含まれることがあります。 |
| [WSL ファイルシステムとディスク](collection/storage.md)（`windows.wsl`） | 無効。`--wsl` で Linux ディストリビューション全体をコピーすることがあります。 |
| [VSS の保存ファイル](collection/storage.md)（`windows.vss-store-files`） | 無効。`--vss-store-files` は既存の VSS ファイルをコピーします。スナップショットは作成しません。 |
| [セキュリティ製品の追加ログ、スキャン記録、アプリケーション制御ポリシー](collection/security.md)（`windows.security-logs`） | 無効。`--security-logs` でログ、レポート、セキュリティ製品のデータベース、ポリシーを追加します。 |
| [追加の隔離ファイル、調査対象のファイル、セキュリティ設定](collection/security.md)（`windows.security-content`） | 無効。`--security-content` にはマルウェアや個人情報が含まれることがあります。Defender の隔離データは既定の収集対象です。 |
| [ネットワークと VPN のログ、デバイス記録、トレース](collection/network.md)（`windows.network-logs`） | 無効。`--network-logs` で診断ログやデバイスの利用履歴を追加します。 |
| [ネットワーク設定、VPN プロファイル、スキャナーのファイル](collection/network.md)（`windows.network-profiles`） | 無効。`--network-profiles` には埋め込まれた機密情報が含まれることがあります。標準のネットワーク項目とは別に選択します。 |
| [印刷待ちのジョブ](collection/network.md)（`windows.print-jobs`） | 無効。`--print-jobs` には文書全体が含まれることがあります。 |
| [Apple MobileSync バックアップ](collection/network.md)（`windows.mobile-backups`） | 無効。`--mobile-backups` では個人情報を含む大容量の端末バックアップをコピーする場合があります。 |
| [リモート接続ログとセッションデータベース](collection/remote.md)（`windows.remote-logs`） | 無効。`--remote-logs` で接続記録、エージェントの診断ログ、一部のイベントを追加します。 |
| [リモートアクセスの設定](collection/remote.md)（`windows.remote-profiles`） | 無効。`--remote-profiles` には保存済みの認証情報が含まれる場合があります。 |
| [リモートセッションの内容](collection/remote.md)（`windows.remote-content`） | 無効。`--remote-content` には録画、チャット、受信ファイル、クラッシュダンプが含まれる場合があります。 |
| [リモートツールのプログラム](collection/remote.md)（`windows.remote-binaries`） | 無効。`--remote-binaries` で一部のプログラム、インストーラー、スクリプトを追加します。安全性が不明なため実行しないでください。 |
| [Windows、管理エージェント、Office の追加ログ](collection/logs.md)（`windows.system-logs`） | 無効。`--system-logs` で Windows と管理エージェントのテキストログを追加します。 |
| [Windows の診断トレースとパフォーマンスログ](collection/logs.md)（`windows.system-traces`） | 無効。`--system-traces` で保存済みの ETW トレースとパフォーマンスログを追加します。 |
| [Windows エラー報告の添付ファイルとダンプ](collection/logs.md)（`windows.wer-content`） | 無効。`--wer-content` では障害発生時のメモリ内の機密情報が含まれる場合があります。 |
| [アカウントのイベントとクライアントの診断ログ](collection/accounts.md)（`windows.account-logs`） | 無効。`--account-logs` でアカウント関連のイベントと診断ログを追加します。 |
| [アカウント設定とエイリアス](collection/accounts.md)（`windows.account-profiles`） | 無効。`--account-profiles` で設定、プロファイル名、エイリアスの一部を追加します。 |
| [アカウント関連のコマンド履歴と出力](collection/accounts.md)（`windows.account-history`） | 無効。`--account-history` ではクエリ、引数、実行結果が含まれる場合があります。 |
| [起動スクリプト、Office ファイルと設定](collection/persistence.md)（`windows.startup-files`） | 無効。`--startup-files` で起動スクリプト、設定、Office プロジェクトを保存します。 |
| [起動に関係するプログラムとライブラリ](collection/persistence.md)（`windows.startup-binaries`） | 無効。`--startup-binaries` で特定のプログラムとライブラリを収集します。 |
| [Windows ドライバーのファイル](collection/persistence.md)（`windows.driver-files`） | 無効。`--driver-files` でシステムのドライバーフォルダーからファイルを収集します。 |
| [WMI リポジトリの世代別バックアップ](collection/persistence.md)（`windows.wmi-backups`） | 無効。`--wmi-backups` で WMI の世代別バックアップを収集します。 |
| [ファイル履歴と同期クライアントのメタデータ](collection/files.md)（`windows.file-activity`） | 無効。`--file-activity` でファイルの索引や同期メタデータを追加します。 |
| [転送クライアントの履歴とキュー](collection/files.md)（`windows.transfer-history`） | 無効。`--transfer-history` でクライアント側の転送記録やキューを追加します。 |
| [Office 復旧ファイル、画面キャプチャ、転送ファイルの一部](collection/files.md)（`windows.file-content`） | 無効。`--file-content` で Office の下書きや画面キャプチャなどを収集します。 |
| [ローカルの同期フォルダーと Google ドライブのキャッシュ](collection/files.md)（`windows.sync-content`） | 無効。`--sync-content` でローカルの同期フォルダーやキャッシュを収集します。稼働中の Windows ではプレースホルダーのフォルダーをスキップするため、見積もりがゼロになる場合があります。 |
| [実行やアプリの利用に関する追加の痕跡](collection/execution.md)（`windows.execution-traces`） | 無効。`--execution-traces` で利用ログ、索引、ショートカット、スケジュールされたジョブの定義を追加します。 |
| [シェル履歴と Git の操作記録](collection/execution.md)（`windows.command-history`） | 無効。`--command-history` でシェル履歴と所定の作業フォルダー内の Git 記録を追加します。 |
| [コマンド出力、トランスクリプト、ジョブの実行結果](collection/execution.md)（`windows.command-output`） | 無効。`--command-output` でトランスクリプト、ジョブ結果、一部の一時ファイルを追加します。 |
| [保存されたクリップボード履歴と画像](collection/execution.md)（`windows.clipboard`） | 無効。`--clipboard` で保存済みの記録や画像を追加します。稼働中のクリップボードにはアクセスしません。 |
| Thunderbird のプロファイル全体（`windows.thunderbird`） | 無効。保存済みログイン情報を含みます。専用の質問に Yes と答えて選択します。ディスクの収集対象をこの定義だけに絞るには `-a windows.thunderbird` を指定します。 |
| DPAPI の鍵と保存済みの資格情報（`windows.dpapi`） | 無効。`-k` または `--dpapi` で有効にします。 |
| ドライブ全体の PE エントロピー検出 | 無効。`-e` または `--high-entropy` で有効にします。 |
| 署名のない EXE ファイルの収集 | 既定では無効です。[`-u` または `--unsigned-pe`](commands/collect.md#collect-unsigned-exe-files) で有効にします。 |
| YARA ファイルスキャン | 既定では無効です。[`--scan-files`](commands/scan-files.md) を指定すると、カタログの収集後に一致したファイルを追加します。 |
| 永続化の調査 | 有効。評価が `LOW` 以上の永続化エントリについて、[エントリそのもののファイルや起動するファイルを収集](commands/hunt-persistence.md#collect-the-files)します。`--no-persistence-files` で無効にします。 |
| SHA-256 と保存先での読み戻し | ローカルのコピーは収集ツールが確認します。リモートの読み戻しには、SFTP の受信サーバー、または解析用端末での `verify-s3` を使います。 |
| 保存先 | 既定はディレクトリ出力です。Windows では ZIP、VHDX、E01 も選べます。SFTP や S3 は、接続オプションを明示して選択します。 |
| [イメージの ZIP 化](output/zip.md#packaging-images) | VHDX または E01 を選ぶと、ZIP にまとめるかどうかを尋ねます。既定は No です。Yes と答えると、次に暗号化するかどうかを尋ねます。`-Z` を指定すると、両方とも有効になります。ZIP にまとめるには、保存先が NTFS のドライブである必要があります。ZIP にまとめない VHDX と E01 は exFAT にも保存できます。 |
| [ZIP の暗号化](output/zip.md#post-quantum-encryption) | 既定はオフです。ZIP 出力で Yes を選択し、耐量子暗号に対応した age 公開鍵またはそのファイルを 1 つ指定します。`--zip-recipient` を明示すると、その鍵に固定して質問を省略します。 |

ディスク上の各ファミリーには、ウィザードでの個別の選択肢と見積もりがあります。`--artifact` で明示的に選択している場合は、`--swapfile`、`--hibernation`、`--crash-dump`、`--minidumps` で、そのファミリーだけを追加できます。旧カタログ ID の `windows.paging` は、ディスク上の 4 つのファミリーをすべて選択します。旧 ID の `windows.crashdumps` は、既存のダンプの 2 つのファミリーを選択します。個別の除外指定が優先されます。`--no-swapfile` は、RAM のフェーズでのスワップファイルのコピーも無効にします。使用中のページファイルは、`-m` を指定すると RAM と並行して取得します。`--no-memory-pagefile`（別名 `--no-pagefile`）で省略できます。VSS での除外については、[休止状態ファイルの取得](hibernation-acquisition.md)を参照してください。

明示した機能フラグは、ウィザードの初期回答になります。`--zip`、`--vhdx`、`--e01`、`--sftp`、`--s3` を指定すると、出力モードが固定されます。Windows でディレクトリ出力を選んだ場合、ウィザードは VHDX、E01、ZIP も提示します。`-T` を明示した場合はその値がワーカー数の初期値となり、変更もできます。オフラインの収集元では、稼働中のシステム情報、VSS、プロセスメモリの YARA スキャンは選択肢に表示されません。バイナリがホストのネイティブアーキテクチャに対応していない場合も、ウィザードで VSS とプロセスメモリの YARA スキャンは無効になります。エントロピーのスキャンとファイルの収集はオフラインでも動作します。Windows では、オフラインの入力をコンテナにまとめることもできます。

### 機密性の高いファイルの収集範囲 { #sensitive-files }

組み込みのカタログでは、`systemprofile` を独立したプロファイルとして扱います。**DPAPI keys and saved credentials** の既定の回答は No です。SYSTEM を含む各プロファイルの DPAPI マスターキー、保存済みの資格情報、資格情報コンテナー、ブラウザーの鍵を収集するには、Yes と答えるか `-k`（`--dpapi`）を指定します。Windows エラー報告（WER）のレポートとミニダンプは **Process execution artifacts** で選択します。ヒープダンプの収集には別途 `--wer-content` を指定します。

**Remote Access** の `windows.remoteaccess` は、リモートサポートツールのログと接続記録に加え、AnyDesk の `user.conf` と RustDesk の `RustDesk_local.toml` の 2 種類の設定ファイルを収集します。`--remote-logs` を追加しても設定ファイルは対象に残ります。ディスク上の収集対象を[リモート接続ログ](collection/remote.md)に絞るには `-a windows.remote-logs` を指定します。製品単位で絞る場合は `-a windows.remote-logs.anydesk` のように指定します。

## 質問の例 { #example-questions }

ウィザードは、Kumade が証拠を取得する順序で質問します。実際のカテゴリと値は、選択したカタログと収集元のメタデータから生成されます。以下の数値は、稼働中の Windows での収集の例です。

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

UAL の行は、`Windows/System32/LogFiles/SUM` にあるファイルを数えます。ローカルユーザーとグループのメンバーシップは、稼働中のシステム情報を CSV 出力で有効にした場合、`LiveInfo/LocalUsers.csv` と `LiveInfo/GroupMemberships.csv` で確認してください。

進行状況のメッセージと転送量の見積もりは白、項目のラベル、セクションの見出し、質問は緑で表示します。yes/no の選択肢 `(Y/n/?):` と `(y/N/?):` は白です。省略したカテゴリはオレンジ、エラーは赤で表示します。DumpIt が見つからない場合や、バイナリがネイティブアーキテクチャと一致しない場合など、機能を有効にできないときは、ウィザードがその理由を赤で表示し、次の質問に進みます。関連する収集元で検出が正常に完了し、一致するものが見つからなかったカテゴリは省略します。0 バイトのファイルは、名前、タイムスタンプ、NTFS の代替データストリームが証拠になりうるため、対象に残します。検出が不完全な場合は、取得時に再試行して残った欠落を報告できるよう、そのカテゴリを選択肢に表示します。Enter キーを押すと大文字で示された既定値を選び、`?` を入力すると質問の説明を表示し、`q` を入力すると中止します。

2 つの VSS の質問は、それぞれ異なる証拠の取得元を制御します。どちらも既定値は **No** です。

- **新しいスナップショットの作成**では、現在のディスク上のアーティファクトを、ある一時点の状態で読み取ります。Kumade は確認後に一時的なスナップショットを作成し、収集が終わると解放します。このスナップショットはクラッシュ整合性を持ちますが、アプリケーションのライターとは連携しません。
- **以前のバージョンのファイルの収集**では、既に存在していたスナップショットから、一致するアーティファクトをコピーします。Yes と答えた場合、ウィザードの既定ではすべての既存のスナップショットを対象にします。範囲を絞るには、`--vss-snapshots newest`、ボリュームごとの数、またはスナップショットの GUID を指定して開始してください。Kumade は、選択した過去のファイルを転送量の見積もりに含め、内容が同じでも別々に保存します。

現在の安定したコピーと以前のバージョンの履歴の両方が必要な場合は、両方の質問に **Yes** と答えてください。

## サイズの見積もり { #size-estimation }

事前確認では、カタログに一致するファイルを検出し、通常のファイルシステムのメタデータからサイズを読み取ります。ロック中のファイルや、NTFS の直接読み取りでしか取得できない候補については、NTFS のメタデータを直接読み取って、ストリームの論理サイズを取得できます。質問を表示するためだけに、すべてのデータのハッシュ計算やコピーを行うことはありません。サイズが不明または読み取れない場合は、不明な項目として明示し、0 バイトの転送として表示することはありません。直接読み取りの候補が実際に存在しない場合は、0 バイトとして計算します。

重複する場合、`[adds …]` はすでに選択したグループに含まれないファイルとストリームの容量と件数を示します。たとえば `--software` と `--storage` の両方が同じブート構成データベースに一致しても、収集するのは 1 回だけです。どの定義が一致したかは `Manifest.jsonl` の `ArtifactIds` で確認できます。

1 つのファイルが複数のアーティファクトのファミリーに一致することがあるため、カテゴリごとのサイズは重複する場合があります。有効にした収集定義のいずれかに一致すれば、そのファイルは収集対象になります。最終的な合計では、計画した各ファイルやストリームを 1 回だけ数えます。稼働中の RAM の取得を選択した場合は、推定される RAM ダンプのサイズも合計に含め、ディスクと RAM の量を分けて表示します。Windows が物理メモリのサイズを報告できない場合、ウィザードは RAM をサイズ不明の項目として示します。圧縮する場合、RAM の量には `before compression` と表示します。圧縮後のファイルは通常これよりかなり小さくなります。対になるページングデータやダンプのヘッダーの分だけ、転送量が増える場合があります。収集元のパスが異なるもの、ハードリンク、異なる場所から収集した同じ内容のファイルは、通常の取得と同様に別々の観測として扱います。

これは入力の論理サイズであり、物理的な I/O 量、ネットワークの転送量、出力の割り当てサイズを保証するものではありません。スパースファイルは論理サイズが非常に大きくなる場合があります。VHDX／E01 のヘッダー、追加した ADS、稼働中のシステム情報、レポートファイルの分だけサイズが増えます。圧縮とスパース割り当てによって、出力の物理サイズは変わります。見積もりの時点では永続化の調査、エントロピースキャン、EXE の署名の確認、YARA ファイルスキャンが未実行のため、これらが追加するファイルは含まれません。事前確認から取得までの間にファイルが変化することもあります。最終的には、取得処理とコンテナの容量・空き容量の確認結果が優先されます。

ライブ取得を開始する前に、Kumade は出力先ボリュームまたはアップロード用のローカル作業領域の空き容量を確認します。既定では 2 GiB を空けておきます（`--reserve-mib 2048`）。ディレクトリ出力、VHDX、E01 の一時領域、およびすべてのデータを一時保存してから S3 に転送する場合、ウィザードは選択したファイルのうちサイズが判明しているものと、取得対象の RAM のサイズが判明していればその分も見積もりに含めます。無人実行では最初に確保する空き容量を確認し、ディスクの収集計画ができた時点で再度確認します。容量が足りない場合は、出力先、必要な容量、空き容量、不足分をエラーに表示します。

ZIP のサイズは圧縮率によって変わります。Kumade は作業領域を作成する前に空き容量を確認し、圧縮データの書き込み中も監視します。SFTP または S3 に直接ストリーミングする場合、ローカルで確認するのは一時領域の空き容量です。転送先の容量やクォータの制限により、アップロードが拒否される場合もあります。

## オプションのプロセスメモリのスキャン { #optional-process-memory-scanning }

`--scan-processes` は無人収集でも使えます。追加のフラグとして、`--yara-ruleset core|extended|full`、`--yara-release <TAG>`、ダウンロードせずにローカルのルールを使う `--yara-rules <FILE>` があります。ローカルのルールは、パッケージやリリースの明示的な選択とは同時に指定できません。収集に組み込まれたスキャンでは、単独実行時の既定値と同じく、2 つのプロセスワーカー、16 MiB のチャンク、プロセスごとに 60 秒の制限時間を使います。さらに細かく調整する場合や特定の PID を選ぶ場合は、単独の `scan-processes` を使ってください。

結果は、収集結果の `ScanResults/YaraScan/` ディレクトリに保存されます。VHDX／E01 や ZIP アーカイブの中でも同様です。これらのファイルは、外側の整合性シールの対象に含まれます。成功、一部のみのカバレッジ、失敗は、`Kumade/Summary.json` の `ProcessScanStatus` に記録されます。スキャンが一部のみ、または失敗した場合は、収集全体が一部のみの結果となります。スキャンの準備やルールのコンパイルで致命的なエラーが発生した場合は、検出なしのスキャンとして黙って扱うのではなく、シールされた `ScanResults/YaraScan/Failure.json` を残します。`verify` は、スキャンの完了マーカーとハッシュを確認し、未完了の件数が外側のステータスと一致するかも確認します。

最初に高速なライブ情報の取得、次に更新頻度の高いディスク上のアーティファクト、その後にこの組み込みのプロセススキャンと時間のかかる設定情報の取得を行います。オプションのエントロピー解析、EXE の署名の確認、YARA ファイルスキャンは、選択したアーティファクトの取得が終わるまで後回しにします。各段階の区切りと、保護された初期データの一時保存については、[取得順序](acquisition-order.md)を参照してください。一致した YARA ルールはハンティングの手がかりであり、自動的なマルウェアの判定ではありません。[プロセススキャンの意味](yara-process-scan.md)を参照してください。

## パーティションのイメージ取得 { #partition-imaging }

パーティションをビット単位でコピーするには、[`forensic-copy`](forensic-copy.md) を使ってください。たとえば、Windows で `C:` を外部ドライブにイメージ取得するには、次のコマンドを実行します。

```powershell
.\kumade.exe forensic-copy -s C: -o E:\Evidence
```
