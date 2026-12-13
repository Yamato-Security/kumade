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

マウントした Windows ボリュームや収集済みのドライブフォルダーには `-d`、RAW の DD ファイルや物理 E01 セグメントセットには `--image`、ログファイルや任意の構成のログフォルダーには `--logs` を使います。`--logs` は、標準の IIS ログ名（`u_ex*.log`）のファイルと `W3SVC<n>` フォルダー内のファイルを必ず読み取ります。それ以外の `.log` ファイルは、先頭 4 KiB に W3C のフィールド宣言がある場合だけ読み取ります。FTP、SMTP、NNTP のログはスキップします。

IIS2Bleed の相関分析では、ログの `s-computername` を優先し、記録がなければライブ環境のコンピューター名またはオフライン入力の `--computer` で指定した名前を使います。名前が不明な場合は、同じフォルダー内でローテーションされたログをまとめ、別の収集元のログとは区別します。`--computer` はすべての入力が同じコンピューターのものである場合にのみ指定してください。パスに UTF-8 として解釈できないバイトが含まれる場合、`SourceFile` には先頭に `escaped:` を付けて、バイトをエスケープしたパスを表示します。

内蔵ルールは、CVE-2026-142748（NemesIIS）と CVE-2026-145705（IIS2Bleed）のリクエストを検知します。このほかに、SigmaHQ の汎用 Web サーバールールを 13 件含みます。相関ルールは、IIS2Bleed の短い名前（8.3 形式）へのリクエストに続いて、5 分以内に同じクライアントへ部分コンテンツの応答があった場合に報告します。独自の Web サーバールール（相関ルールを含む）は `--rules` で追加できます。ほかのログソース向けのルールはスキップします。内蔵ルールごとの出典とライセンスは `kumade sigma-scan --rule-notices` で確認できます。

IIS2heal の侵害調査スクリプトのログチェックを Sigma に移植したルールでは、次の内容も検知します。

- NemesIIS のペイロードの断片を単独で検知し、攻撃リクエストの結果も判定します。IIS が 2xx のステータスで応答した場合はコードが実行されたため `critical` です。それ以外のエラーやリダイレクトを 50 ミリ秒以上かけて返し、そのコードが害を及ぼしうる場合は `high` です。拒否されたリクエスト（400、403、404）は、リクエスト単位のルールのレベルのままです。
- NemesIIS の侵入で残される Web シェルやコマンド出力ファイルへのリクエスト（IIS が応答した場合は `high`）と、NemesIIS スキャナーからの通常のリクエストを検知します。
- CVE-2026-105519 は、ASP.NET のフォーム認証のアクセス規則を回避できる、実際に悪用されている IIS のパス等価性の脆弱性です。相関ルールは、あるページで拒否されたクライアントが、30 分以内にサインインしないまま、同じページの別の表記で 200 を受け取った場合に報告します。単一リクエストのルールは、ページの通常と異なる表記に 200 で応答した場合に報告します。この CVE の侵害の痕跡はまだ公開されていないため、これらのアラートは調査の手がかりとして扱ってください。

これらのチェックは、`cs-uri-stem`、`cs-uri-query`、`c-ip`、`sc-status` に加えて、`cs-username`、`time-taken`、`cs(User-Agent)` を読み取ります。いずれも IIS が既定で記録するフィールドです。`cs-username` を記録しないサイトでは、すべてのリクエストがサインインしていないように見えます。

結果ディレクトリには、次の 2 つの表を出力します。

| ファイル | 内容 |
|---|---|
| `SigmaAlerts.csv` | ルールに一致するごとに 1 行です。リクエストの内容と、ルールのタイトル、ID、レベル、作成者、出典を記録します。1 つのリクエストに複数のルールが一致することがあります。相関ルールのアラートは、単一リクエストのアラートの後に続きます。 |
| `ScannedLogs.csv` | 読み取った各ログの状態（`Scanned`、`Partial`、`ReadError`、`NotWeb`、`NotW3C`）、リクエスト数、不正な行の数を記録します。探索時のエラー（`Failed` または `Unsupported`）には、対象のパスと理由を記録します。 |

`--format jsonl` を指定すると、同じ表を `.jsonl` ファイルとして出力します。ルールに一致しただけでは終了コードは変わりません。

- `0` は探索が完了し、見つかった Web ログをすべて読み取れたことを示します。
- `3` は探索または読み取りが不完全だったことを示します。Web ログを 1 件も読み取れなかった場合も含みます。読み取れたログの結果は保存されます。アクセスできなかったフォルダーやパーティションなどの詳細は `ScannedLogs` で確認してください。
- `2` は入力パスの誤りなどのエラー、または探索が正常に完了しても IIS の Web ログが見つからなかったことを示します。

一致は調査の手がかりであり、侵害の証明ではありません。ログを証拠として保全するには、`collect`（`windows.iis` アーティファクト系統）で収集してください。

## コマンドヘルプ全文 { #full-command-help }

`kumade 1.0.0` 時点のスナップショットです。別のソースやリリースのリビジョンを使う場合は、お使いのバイナリの `--help` を確認してください。

??? info "ヘルプ全文を表示"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.0.0

    Scan IIS web logs with Sigma rules, live or from offline evidence

    Usage: kumade sigma-scan [OPTIONS]

    Options:
      -q, --quiet  Suppress progress and routine console messages
      -h, --help   Print help

    Input:
      -d, --source <DIR>           Offline Windows volume or directory tree to scan (repeatable)
          --image <FILE>           Scan a raw DD file or physical E01 segment set
          --volume <VOLUME>        Live volume to scan, such as C: (repeatable; default: all fixed volumes)
          --logs <PATH>            IIS W3C log file, or a folder searched for IIS logs in any layout
          --computer <COMPUTER>    Computer name for offline evidence, used when a log does not record one
          --code-page <CODE_PAGE>  Windows ANSI code page for log lines that are not UTF-8 [default: 1252]

    Sigma Rules:
          --rules <PATH>  Also load webserver Sigma rules from a YAML file or directory
          --rule-notices  Print the sources and licenses of the built-in rules

    Output:
      -o, --output <DIR>     New result directory (existing directories are refused)
          --format <FORMAT>  Result table format [default: csv] [possible values: csv, jsonl]
    ```

[ヘルプのテキスト版をダウンロード](help/sigma-scan.txt)。
