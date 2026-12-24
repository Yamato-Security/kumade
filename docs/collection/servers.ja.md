# Windows サーバー { #windows-servers }

SharePoint サーバーへのリクエストを調べる場合は、まず IIS のアクセスログを確認します。SharePoint の ULS ログを追加すると、同じ時間帯にアプリケーションが記録した処理を調べられます。レイアウトディレクトリのファイルに対するリクエストがあれば、該当するページも収集します。時刻、リクエスト ID、ファイルのメタデータを照合して判断します。

## 収集範囲の選択 { #choose-the-scope }

| 選択項目 | 既定 | 収集対象 |
|---|---|---|
| [サーバーの役割に関するアーティファクト](catalogue.md#server-roles) | **有効** | IIS、HTTP.sys、ASP.NET、AD、AD CS、DHCP、DNS、SQL Server の一部のファイル。Windows イベントログ、レジストリハイブ、グループポリシー、SYSVOL は別の既定カテゴリで収集します。 |
| [サーバーログの追加収集](catalogue.md#server-logs) · `--server-logs` | 無効 | アプリケーションログ、監査記録、ジョブレポート、トレースの 31 定義。 |
| [サーバーのファイルとデータ](catalogue.md#server-content) · `--server-content` | 無効 | 設定ファイル、一部の Web ファイル、過去の事例で確認された名前のファイル、データベースファイル、エクスポート、ビルド成果物の 16 定義。 |

2 つのオプションは通常の収集範囲に個別に追加できます。[収集ウィザード](../collection-wizard.md)は候補が見つかるとファイル数と推定サイズを表示します。`?` を入力するとグループ内の定義を確認できます。[カスタムコレクター](../commands/custom-collector.md)では対象端末を調べずに同じ選択をショートカットに保存できます。

1 つのファイルが複数の定義に一致することがあります。たとえば `inetpub` 配下の Delinea のログは IIS でも収集できます。追加グループを選ばなくても IIS の定義に一致すれば収集対象になります。[明示的に除外](policy.md#combine-selections)すると、ほかの定義にも一致するパスは収集されません。推定サイズの合計でも実際の収集でも、重複するファイルは 1 件として扱います。どの定義に一致したかは `Manifest.jsonl` の `ArtifactIds` で確認できます。

## 使用例 { #examples }

通常の収集対象に両方を追加して見積もります。収集前に推定サイズと `Plan-Files.csv` を確認します。

```powershell
.\kumade.exe collect-test -w --server-logs --server-content --plan-format csv -o E:\Plans\Servers
```

通常の収集にアプリケーションログを追加します。サーバーのファイルとデータの追加収集は無効のままです。

```powershell
.\kumade.exe collect -w --server-logs --zip E:\Evidence\ServerLogs.zip
```

ディスクの収集範囲をグループに絞るには `-a windows.server-logs` または `-a windows.server-content` を指定します。個別の定義を組み合わせるには `-a` を繰り返します。稼働中の Windows では `-L` でシステム情報の収集を、`-P` で永続化の調査を省略します。次の例では IIS と SharePoint の 2 つの定義を組み合わせます。

```powershell
.\kumade.exe collect -w -L -P -a windows.iis -a windows.server-logs.sharepoint -a windows.server-content.sharepoint -o E:\Evidence
```

[ディスクイメージ](offline.md#disk-images)から Exchange のログだけを収集します。RAW 形式の DD イメージでも同じコマンドを使えます。

```powershell
.\kumade.exe collect -w -P -i D:\Images\Mail01.E01 -a windows.server-logs.exchange --zip E:\Evidence\Mail01.zip
```

## 製品別の選択 { #product-selections }

2 列目の識別子を `windows.server-logs.` または `windows.server-content.` の後ろに付けます。ダッシュは該当する追加定義がないことを示します。正確なパスとワイルドカードの範囲は[カタログ](catalogue.md#server-logs)で確認できます。

| 製品 | 識別子 | ログ | ファイルとデータ |
|---|---|---|---|
| AD FS / Entra | `entra` | Entra Connect、認証エージェント、プロビジョニングエージェント、プライベートネットワークコネクタ。AD FS のイベントログは既定の収集対象。 | — |
| AD CS | `adcs` | — | CA のインストールポリシー（`CAPolicy.inf`）。 |
| ADSelfService Plus | `adselfservice` | アクセスログとサービスログ。 | 特定のレポート、プロモーション、エラーのページ、証明書、JAR。 |
| Apache HTTP Server | `apache` | アクセスログとエラーログ。一般的な XAMPP と WampServer の配置も対象。 | — |
| Azure IIS | `azure-iis` | `Resources/Directory` 配下のロールインスタンスのサイトログ。 | — |
| Cleo | `cleo` | Harmony、VLTrader、LexiCom。 | 特定のホスト定義と自動実行ファイル。 |
| Commvault | `commvault` | ContentStore と Simpana のサービスログ。 | — |
| Confluence | `confluence` | アプリケーションログとサーバーログ。 | — |
| CrushFTP | `crushftp` | サーバーログとローテーション後のログ。 | Windows の一時フォルダーにある特定のファイル。 |
| CyberArk | `cyberark` | Vault、PVWA、CPM、PSM。 | Vault の一部の設定。 |
| Delinea | `delinea` | Secret Server、Distributed Engine、RDP ランチャー。 | — |
| Duo | `duo` | Authentication Proxy と Windows Logon。 | — |
| Exchange | `exchange` | クライアントアクセス、トランスポート、メッセージ追跡、セットアップのログ。 | Outlook on the web のコンパイル記録。 |
| FileZilla Server | `filezilla` | サーバーログ。 | 所定の場所にある `settings.xml`。 |
| GoAnywhere MFT | `goanywhere` | インストール先のログ。 | JSP ページと Windows 配下の特定のファイル。 |
| Google Password Sync | `google-sync` | Windows の 2 つのサービスプロファイルにあるトレース。 | — |
| ManageEngine | `manageengine` | Password Manager Pro、Access Manager Plus、PAM360。 | — |
| MongoDB | `mongodb` | 標準の配置と別の配置にあるサービスログ。 | WiredTiger のデータ、カタログ、ジャーナルの一部。 |
| MOVEit Transfer | `moveit` | Web、SSH、SFTP ログとローテーション後のログ。 | Web ルートにある特定の ASPX ページ。 |
| NAKIVO | `nakivo` | Director のバックアップログとコントローラーログ。 | — |
| nginx | `nginx` | サーバーログとローテーション後のログ。 | — |
| Okta | `okta` | AD、LDAP、RADIUS、Device Access の各エージェント。 | — |
| Oracle | `oracle` | リスナー、アラート、監査、Data Pump のログ。 | 所定のダンプディレクトリにある Data Pump のエクスポート。 |
| Qlik Sense | `qlik` | プロキシとスケジューラー。 | — |
| Redis | `redis` | — | サーバーの設定ファイル。 |
| SAP | `sap` | Java、ABAP セキュリティ監査、ゲートウェイ、ICM、SAProuter。 | ポータルの JSP と作業ファイル、ゲートウェイとルーターのルール。 |
| ServiceNow | `servicenow` | MID Server のエージェントとラッパーのログ。 | — |
| SharePoint | `sharepoint` | バージョン 15 と 16 の ULS トレース。 | レイアウトディレクトリにある特定のページとスクリプト。 |
| Splunk | `splunk` | Universal Forwarder のログ。 | — |
| TeamCity | `teamcity` | サーバー、認証、操作のログ。 | 起動設定、プロジェクト設定、プラグイン、ビルド成果物、特定のファイル。 |
| Tomcat | `tomcat` | リクエスト、Catalina、仮想ホストのログ。 | — |
| Veeam | `veeam` | ジョブ、セットアップ、リストアの監査ログ。 | ジョブのメタデータ（`.vbm`）とダウンロードフォルダー内の特定のファイル。 |
| Veritas Backup Exec | `veritas` | ジョブレポート。 | — |

## 制限と取り扱い { #limits-and-handling }

- **保存場所を確認してください。** 追加定義は、選択したボリュームや検出したプロファイルの所定の場所を調べます。`access.log` などの名前を全フォルダーから検索したり、製品固有の環境変数を任意に展開したりはしません。保存先が変更されている場合は、サーバーの設定を確認し、`--catalog` で[独自のカタログ](../commands/list-artifacts.md)を指定します。結果が空でも、該当する記録が存在しないと判断する前に `Coverage.csv` と `DiscoveryIssues.csv` を確認してください。
- **収集結果を保護してください。** ログには非公開の URL や識別子、設定ファイルやデータベース、ビルド成果物には秘密情報や顧客データが含まれる場合があります。収集の許可と空き容量を確認し、必要に応じて[出力を暗号化](../output/zip.md#post-quantum-encryption)してください。追加グループは、鍵やアカウント専用の保管場所、AD FS と Entra 同期のデータベース、バックアップ本体、セッション録画を対象にしていません。IIS の Web ルートなど、既存の広い収集範囲に機密ファイルが含まれることはあります。
- **ファイル収集には限界があります。** イベントログやレジストリハイブに目的の記録が含まれているかどうかは別途確認します。Kumade は SQL クエリの実行、管理画面からのレポート出力、リモートリポジトリからのデータ取得は行いません。ファイル名だけで侵害の有無を判断することもできません。稼働中にコピーしたデータベースでは整合性が失われる場合があります。関連するジャーナルを保管し、解析前に作業用コピーで整合性を確認してください。

## 参考資料 { #references }

Michael Abbassat 氏の [Windows Servers 一覧](https://artefacts.sh/#windows?section=servers)を [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) に基づいて一部改変しました。代表的なインストール先を指定し、パスを製品別に整理して、ログとその他のファイルに分けています。[Exchange のメッセージ追跡](https://learn.microsoft.com/en-us/exchange/mail-flow/transport-logs/message-tracking)、[TeamCity のデータディレクトリ](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html)、[GoAnywhere のデータの場所](https://forum.goanywhere.com/viewtopic.php?t=1147)、[ServiceNow MID Server の場所](https://www.servicenow.com/docs/r/servicenow-platform/mid-server/mid-authentication-soap-requests.html)、[Veeam のログ保存先](https://helpcenter.veeam.com/docs/vbr/userguide/logging.html)も参照してください。
