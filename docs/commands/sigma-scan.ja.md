# `sigma-scan`

Sigma ルールで IIS の Web ログをスキャンします。ライブのシステムとオフラインの証拠の両方に対応します。

Kumade は `collect` と同じ方法で IIS ログを探します。`applicationHost.config` で別の場所に移されたログフォルダーも対象です。見つけたログの各 Web リクエストを Sigma ルールと照合します。ログはコピーせず、その場で読み取ります。入力オプションを指定しない場合、Windows ネイティブ版は稼働中のシステムの固定ボリュームをスキャンします。IIS のログフォルダーを読み取れるように、管理者として実行してください。

```powershell
.\kumade.exe sigma-scan -o E:\SigmaScan
.\kumade.exe sigma-scan --volume D: -o E:\SigmaScan
.\kumade.exe sigma-scan -d F:\Mounted\C --computer WEB01 -o E:\SigmaScan
.\kumade.exe sigma-scan --image E:\Case\WEB01.E01 --computer WEB01 -o E:\SigmaScan
.\kumade.exe sigma-scan --logs E:\Case\IISLogs --format jsonl -o E:\SigmaScan
```

Kumade の収集結果をスキャンする場合、ホストのフォルダー全体を指定するには `--logs`、その中のドライブフォルダー（例：`C`）を指定するには `-d` を使います。

マウントした Windows ボリュームや収集済みのドライブフォルダーには `-d`、RAW の DD ファイルや物理 E01 セグメントセットには `--image`、単一の `.log` ファイルやログフォルダーには `--logs` を使います。Kumade は、標準の IIS ログ名（`u_ex*.log`）のファイルと、`W3SVC<n>` フォルダー内の `.log` ファイルを検索します。それ以外の `.log` ファイルは、先頭 4 KiB に W3C のフィールド宣言が必要です。FTP、SMTP、NNTP のログはスキップします。

IIS のアクセスログには `cs-uri-stem` を含む `#Fields:` ヘッダーが必要です。フィールドの順序が変わった場合にも正しく解析できるよう、ヘッダーを残してください。

Kumade は、`#Fields:` ヘッダーに `cs-uri` と `s-reason` がある HTTP.sys のエラーログにも対応しています。既定の保存先は `Windows/System32/LogFiles/HTTPERR` です。`LogType` を `HTTPERR` に絞り、`ErrorReason` と `QueueName` を確認してください。IIS に届く前にエラーが記録されることがあります。ステータスが空欄なら、応答の有無は判断できません。単一レコードの Sigma ルールを適用し、IIS の相関分析からは除外します。

`LoggedURI` には HTTP.sys が記録した `cs-uri` の値全体が入ります。記録時にデコードや切り詰めが行われている場合があるため、最初の `?` を境に分けた `URIStem` と `URIQuery` は目安です。

HTTPERR のレコードが独自の相関ルールの参照先に一致すると、スキャンごとに 1 回、抑制されたアラートの件数を含む警告が表示されます。個別のアラートを残すには、Sigma の `correlation` 内に `generate: true` を指定します。HTTPERR は引き続き相関分析の対象外です。

HTTPERR の NemesIIS ペイロード検知では、URI 全体から `#End ExternalSource` と `Response.Write` などのコードの特徴を組み合わせて探します。ディレクティブだけなら、ドキュメントの検索にも現れます。IIS の成功応答や遅いエラー応答を判定するルールは、サイトのアクセスログだけに適用します。

標準名 `httperr1.log` などのファイルでは、ヘッダーが先頭 4 KiB より後にあっても読み取ります。ヘッダーのないログには対応していません。`ScannedLogs` では、アクセスログの件数は `Requests`、HTTP.sys のエラー件数は `HTTPERRRecords` に分けて表示します。

相関分析では、ログの `s-computername` を優先し、記録がなければライブ環境のコンピューター名またはオフライン入力の `--computer` で指定した名前を使います。名前が不明な場合は、同じフォルダー内でローテーションされたログをまとめ、別の収集元のログとは区別します。`--computer` はすべての入力が同じコンピューターのものである場合にのみ指定してください。パスに UTF-8 として解釈できないバイトが含まれる場合、`SourceFile` には先頭に `escaped:` を付けて、バイトをエスケープしたパスを表示します。

Kumade は SigmaHQ の汎用 Web サーバールール 13 件に加え、NemesIIS（CVE-2026-142748）と IIS2Bleed（CVE-2026-145705）の痕跡も検知します。IIS2Bleed の相関ルールは、8.3 形式の短いファイル名へのリクエスト後、5 分以内に同じサイトから同じクライアントに部分コンテンツを返した場合に検知します。

[共通の IIS ルール](https://github.com/Yamato-Security/iis-sigma-rules)は、デコードした URI から SQL インジェクション、クロスサイトスクリプティング、OS コマンドインジェクション、パストラバーサル、サーバーサイドリクエストフォージェリを検知します。ペイロードを調べる 6 件のルールは通常の `404` 応答を除外します。ただし、`404.5`、`404.11`、`404.18`、`404.19` は IIS の要求フィルターが攻撃をブロックした可能性があるため、ペイロードが一致した場合に限り検知します。ログのエクスポート時には `sc-substatus` を残してください。標準の W3C ログには POST の本文が記録されません。

IIS ログから Exchange の ProxyShell に特徴的なルーティング、Exchange の静的ファイルへの不審な POST、SharePoint の ToolShell の痕跡、ワイルドカードを使った 8.3 形式の短いファイル名の探索、F5 iControl の Bash エンドポイントへの POST も検知します。記録されている場合は `cs-uri-query` と `cs(Referer)` も残してください。

このほか、機密ファイルへのリクエスト、強制ブラウジング、アップロード用フォルダー内のスクリプトへのアクセス、スキャナーのユーザーエージェントも検知します。`304` 応答にファイルの内容は含まれません。スクリプトのパスへの `PUT` が成功した場合は、WebDAV の `MOVE` や `COPY` よりも優先して調査します。移動先やコピー先はファイル操作の記録で確認してください。パスワード推測のルールは、同じクライアントから同じサイトへの IIS ログオンが 5 分以内に 20 回以上失敗すると検知します。

独自の Web サーバールール（相関ルールを含む）は `--rules` で追加できます。ほかのログソース向けのルールはスキップします。内蔵ルールごとの出典とライセンスは `kumade sigma-scan --rule-notices` で確認できます。

CVE-2026-105519 のルールは、`cs-uri-stem` と `cs-uri-query` を結合し、パスとクエリの境界に現れるトラバーサルのパターンを検知します。サーバーがエラーを返した試行も検知対象です。`200` 応答だけでは認可の回避に成功したとは判断できません。

IIS2heal を基にしたルールでは、次の 3 種類のリクエストに着目して調査の優先順位を決めます。

- **NemesIIS の兆候**。ペイロードの断片や不自然なパス構造を探します。`NEMESIIS` という単語だけを検索してもペイロードのアラートは出ません。兆候があり、応答が 202 や 207 を含む 2xx なら、重要度は `high` です。別のルールで、所要時間が 50 ミリ秒以上または不明なリダイレクトやエラーの一部も検知します。ステータスや所要時間だけではコード実行を断定できません。ASP.NET のイベントやワーカープロセス、ファイルの変更を確認してください。
- **Web シェルや出力ファイルの可能性があるパス**。ファイル名が一致し、応答が 200 または 206 なら重要度は `high` です。304 や 500 など、それ以外のステータスやステータス不明の場合は `low` です。ファイルの存在と内容は別途確認してください。
- **CVE-2026-105519 による認可回避の可能性**。同じサイトで、同一クライアントが 302、401、403 のいずれかを受け取った後、30 分以内に同じページを別の不自然な表記で要求して 200 を受け取った場合を検知します。元の `cs-uri-stem` が異なる必要があり、クエリだけの変更は対象外です。別のルールでは、不自然なパスへの 200 応答を単独でも検知します。どちらも 200 応答の `cs-username` に `-` が記録されていることが条件です。列自体がなければユーザー名は不明です。IIS とは別にアプリケーションが認証している場合もあります。

`cs-uri-query`、`c-ip`、`sc-status`、`time-taken`、`cs(User-Agent)` を記録してください。クエリは別の攻撃の兆候を区別するために使います。中央集中型 W3C ログでは `s-sitename` を有効にしてください。番号のない `W3SVC` フォルダーでサイト名が判別できない場合、サイト単位の相関分析をスキップします。サイト別のログをコピーするときは、異なるサイトのリクエストが混在しないようにフォルダー構成を維持してください。

結果ディレクトリには、次の 2 つの表を出力します。

| ファイル | 内容 |
|---|---|
| `SigmaAlerts.csv` | ルールに一致するごとに 1 行です。リクエストの内容と、ルールのタイトル、ID、レベル、作成者、出典を記録します。1 つのリクエストに複数のルールが一致することがあります。相関ルールのアラートは、単一リクエストのアラートの後に続きます。 |
| `ScannedLogs.csv` | 読み取った各ログの状態（`Scanned`、`Partial`、`ReadError`、`NotWeb`、`UnsupportedFormat`）、リクエスト数、不正な行の数を記録します。探索時のエラー（`Failed` または `Unsupported`）には、対象のパスと理由を記録します。 |

`--format jsonl` を指定すると、同じ表を `.jsonl` ファイルとして出力します。ルールに一致しただけでは終了コードは変わりません。

- `0` は探索が完了し、見つかった Web ログをすべて読み取れたことを示します。
- `3` は探索または読み取りが不完全だったことを示します。Web ログを 1 件も読み取れなかった場合も含みます。読み取れたログの結果は保存されます。アクセスできなかったフォルダーやパーティションなどの詳細は `ScannedLogs` で確認してください。
- `2` は入力パスの誤りなどのエラー、または探索が正常に完了しても IIS の Web ログが見つからなかったことを示します。

一致は調査の手がかりであり、侵害の証明ではありません。ログを証拠として保全するには、`collect`（`windows.iis` アーティファクト系統）で収集してください。

## HTML レポートで調べる { #review-sigma-alerts }

```powershell
.\kumade.exe sigma-scan --logs E:\Case\IISLogs -o E:\SigmaScan -H E:\Reports\Sigma.html
```

`-H`（`--html-summary`）を付けると、CSV または JSONL に加えて、単体で開ける HTML レポートを作成します。**All levels** で重要度を選び、**All log types** で IIS と HTTPERR を切り替えます。**Open rule** から同梱の YAML を、**Upstream** から元の検出ロジックを確認できます。

レポートは暗号化されません。URL やクエリ文字列などの機密情報を含む場合があります。[収集時の自動解析と表示上限](../output/html-summary.md#review-sigma-alerts)も確認してください。

## コマンドヘルプ全文 { #full-command-help }

`kumade 1.3.0` 時点のスナップショットです。別のソースやリリースのリビジョンを使う場合は、お使いのバイナリの `--help` を確認してください。

??? info "ヘルプ全文を表示"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.3.0

    Scan IIS web logs with Sigma rules, live or from offline evidence

    Usage: kumade sigma-scan [OPTIONS]

    Options:
      -q, --quiet  Suppress progress and routine console messages
      -h, --help   Print help

    Input:
      -d, --source <DIR>               Offline Windows volume or directory tree to scan (repeatable)
      -i, --image <FILE>               Scan a raw DD file or physical E01 segment set
          --map-drive <LETTER=VOLUME>  Assign an image drive letter, e.g. D=Volume-3 (repeatable)
      -D, --volume <VOLUME>            Live volume to scan, such as C: (repeatable; default: all fixed volumes)
      -l, --logs <PATH>                IIS W3C or HTTPERR .log file or folder of logs with #Fields headers
      -c, --computer <COMPUTER>        Computer name for offline evidence, used when a log does not record one
          --code-page <CODE_PAGE>      Windows ANSI code page for log lines that are not UTF-8 [default: 1252]

    Sigma Rules:
      -r, --rules <PATH>  Also load webserver Sigma rules from a YAML file or directory
          --rule-notices  Print the sources and licenses of the built-in rules

    Output:
      -o, --output <DIR>         New result directory (existing directories are refused)
      -H, --html-summary <FILE>  Save a standalone, filterable HTML report of the Sigma results
      -t, --format <FORMAT>      Result table format [default: csv] [possible values: csv, jsonl]
    ```

[ヘルプのテキスト版をダウンロード](help/sigma-scan.txt)。
