# `hunt-persistence`

永続化のエントリを洗い出し、疑わしさを評価して CSV に保存します。

`hunt-persistence` は、Windows がプログラムを自動的に起動する場所を調べます。Run キー、サービス、スケジュールされたタスク、スタートアップフォルダー、WMI イベントサブスクリプション、COM ハイジャック、Winlogon、Image File Execution Options、LSA パッケージ、Office アドインなど、合計 136 種類のチェックがあります。各エントリは Juntei の `persistence-hunter` を基にしたチェックと許可リストで評価します。これらは Hexastrike の PyrsistenceSniper を基にしています。[`collect`](collect.md) も既定で同じ調査を行い、エントリそのもののファイルやエントリが起動するファイルを収集します。

## 入力の選択 { #choose-the-input }

稼働中のシステムを調べるには、ネイティブ版の Windows ビルドを管理者として実行し、結果は別のドライブに保存します。ロックされたレジストリハイブ、イベントログ、WMI リポジトリは NTFS から直接読み取ります。Kumade の専用プロセスが COM を介してローカルの WMI サービスに直接問い合わせ、アクセス可能な各名前空間のイベントサブスクリプションを取得します。この問い合わせには PowerShell は不要です。`--no-wmi-query` を指定するか、プロファイルで `wmi_event_subscription` を無効にすると、稼働中の WMI への問い合わせを省略します。対象のボリュームを限定するには `--volume` を指定します。複数指定も可能です。

```powershell
.\kumade.exe hunt-persistence -o E:\IR\Persistence
.\kumade.exe hunt-persistence --volume C: --min-severity medium -o E:\IR\Review
```

オフラインの証拠では、マウントした Windows ボリュームを `-d` で、RAW イメージ（`.dd`）または先頭の `.E01` ファイルを `--image` で指定し、`--computer` でコンピューター名を指定します。オフラインの入力では稼働中の WMI への問い合わせは行いませんが、WMI リポジトリは調べます。

```bash
./kumade hunt-persistence -d /mnt/windows/C --computer HOST01 -o ./persistence
./kumade hunt-persistence --image HOST01.E01 --computer HOST01 -o ./persistence
```

## エントリの評価 { #how-entries-are-rated }

疑わしい項目だけを見るには、`Disposition` が `Alert` の行に絞り込みます。判定理由は `TriageReason` で確認できます。コンソールでは、同じファイルを指すと確認できたアラートをまとめて表示します。結果の表には個々の登録が残ります。

| 分類 | 意味 |
|---|---|
| `Alert` | Windows のプロセス名を装ったスクリプトを起動するタスクなど、具体的な兆候があると Medium のアラートになります。ブロックルールへの一致や別の証拠による裏付けがあれば High になります。 |
| `Review` | プロファイルに該当しない、またはファイルの検出結果を精査する必要がある項目です。パス、引数、署名者を確認します。重要度は Medium ですが、アラート件数には含めません。 |
| `Inventory` | 標準的な設定や優先度の低い項目です。ほかに不審な兆候があればファイル自体を調べます。 |

`ProfileSeverity` にプロファイルの元の評価が残ります。許可条件への完全一致は `INFO`、部分一致は `LOW`、該当なしは `MEDIUM`、ブロックルールへの一致は `HIGH` です。`Severity` には追加の判定も反映されます。サマリーの `Alerts`、`NeedsReview`、`Inventory` は絞り込み前の件数です。

組み込みプロファイルは、登録内容、コマンド、解決後のパス、PE の元のファイル名を照合して、一部のグループポリシー拡張機能と Windows Media Center のタスクを識別します。これだけではファイルが正規のものかどうかは判断できません。範囲の広い許可条件に一致しても、パスが疑わしい場合はアラートになることがあります。

Windows 7 と Windows Server 2008 R2 のビルド 7600、7601 では、TaskCache ツリー全体で各タスクの `SD` 値が存在しない場合があります。証拠のハイブから OS のバージョンと複数のタスクの登録の対応を確認し、ツリーに矛盾がなく全件で値が存在しない場合は記録のみとします。値が空の場合、一部のタスクだけ値がない場合、OS のバージョンが不明な場合は引き続き調査の対象になります。タスクが実行する処理や対応する登録の欠落は別途調べます。

Run キーとサービスなど、異なる種類の疑わしい登録が同じファイルを指すと重要度が High になります。コンピューター、`TargetSourceId`、解決後のパス、SHA-256 がすべて一致する必要があります。同じ種類の登録が繰り返されても重要度は上がりません。

- エントリが起動するプログラムやスクリプトは、その場所でハッシュを計算し、埋め込まれた署名から署名者を読み取ります。埋め込みの署名がない組み込みのプログラムは、Windows のカタログから署名者を特定します。証明書チェーンは検証しません。プログラムを実行したり読み込んだりすることはありません。
- 対象ファイルを直接開けず、サイズが不明または 512 MiB を超える場合、一時コピーを作らずストリームからハッシュを計算します。この場合、`SignerStatus` は `streamed_hash_only` になります。
- `--profile` は、組み込みの許可・ブロックプロファイルを独自の YAML プロファイルに置き換えます。`--min-severity` は、それより低いエントリを結果の表から除きます。サマリーにはすべてのエントリが集計されます。
- 変更日時は System、Security、Task Scheduler、Sysmon のイベントログから特定します。512 MiB を超えるログは読み取りません。`--no-timeline` を指定すると、この処理を省略します。Windows x86 版は `hayabusa-evtx` を使ってイベントログの時刻をマイクロ秒単位で読み取ります。64 ビット版は記録されていれば小数点以下 7 桁目まで保持します。稼働中の調査ではファイルシステムのリダイレクトを避けるため、Windows のアーキテクチャ（x86、x64、ARM64）に合ったバイナリを使ってください。

### 過去の登録と実行前の配置を確認する { #check-historical-and-staged-activity }

- **ドメインポリシー**。SYSVOL 内の `scripts.ini` と `psscripts.ini` を調べます。署名を確認できない EXE が配置され、ポリシーから参照されていれば要確認です。カタログの不足にも注意します。実行の有無はポリシーのリンク、バージョン、スクリプト拡張の登録、クライアントのログで確認します。
- **ASP.NET ページ**。IIS の既定の Web ルートで、HTTP 要求の入力、シェルの起動、出力のリダイレクトがそろうページを探します。ルートアプリケーションのコンパイルキャッシュに同じ仮想パスがあれば優先度を上げます。キャッシュが古い場合もあるため、実際の利用は IIS とプロセスのログで確認します。サイズが不明な入力や 2 MiB を超える入力はスキップし、調査範囲の表に記録します。
- **過去に登録されたサービス**。英大文字と小文字が混在する短いサービス名と、Windows 直下で特定の命名パターンを持つ実行ファイルの組み合わせは、一時的なサービスの手がかりです。System イベント 7045 と SYSTEM ハイブの削除済みキーを照合します。`--no-timeline` ではイベントを読みません。登録の記録だけでは実行や現在の永続化は証明できません。

## 結果の読み方 { #read-the-results }

| 出力 | 確認する項目 |
|---|---|
| `Persistence.csv` | エントリごとに 1 行です。チェックと ATT&CK ID、レジストリの値またはファイル、設定されたコマンド、評価とその理由、起動するプログラムとその SHA-256・署名者・LOLBin かどうか、変更日時とその根拠を確認できます。`-t jsonl` を指定すると代わりに `Persistence.jsonl` を出力します。 |
| `PersistenceCoverage.csv` | 各チェックが完了したか、一部だけ実行できたか、読み取る対象がなかったかを確認します。エントリがない場合も、存在しないと判断する前にここを確認します。 |
| `WmiSubscriptions.txt` | WMI のイベントフィルター、コンシューマー、バインディング、タイマーを、すべてのプロパティとともに名前空間ごとに記録します。Windows が作成する SCM Event Log のサブスクリプション以外のサブスクリプションが稼働中の問い合わせで見つかった場合に保存します。 |
| `Summary.json` | 評価ごとの件数、チェックの状態ごとの件数、WMI への問い合わせの結果、読み取った入力の数を確認します。入力元は `RunStarted.json` に記録されます。サマリーがない場合、処理は完了していません。 |

終了コード `0` は対象範囲内での調査完了、`3` は一部未完了、`2` は設定またはコマンドのエラーを示します。一部未完了の場合は読み取り不能、入力の破損、有効な入力がない状態、WMI の問い合わせ中断、チェックの失敗などを確認してください。任意のアーティファクトが `not_collected` でも、それだけでは一部未完了になりません。アラートの有無は終了コードに影響しません。実行の有無や意図は他の証拠と照合してください。

## ファイルの収集 { #collect-the-files }

重要度にかかわらず特定の[起動ファイルや設定](../collection/persistence.md#how-collection-and-hunting-work-together)を保全するには `collect --startup-files` を使います。たとえば、組み込みプロファイルでは `VbaProject.OTM` を `INFO` として記録します。マクロの内容は別途確認してください。

`collect` で任意の [YARA スキャン](../output/html-summary.md#investigate-alerts)を実行すると、検出結果を照合できます。ファイルの場合は、重要度が Medium 以上で、コンピューター、収集元、パス、SHA-256 がすべて一致するものを使います。オフラインの場合は、収集時のラベルと、その調査で SYSTEM ハイブから読み取ったコンピューター名を対応付けます。この場合も収集元 ID、ファイルのパス、SHA-256 の一致が必要です。記録のみの項目に Medium の一致だけが加わると、要確認に移ります。それ以外の条件を満たす一致では重要度が High になります。プロセスメモリの一致で重要度が上がるのは、同じ稼働端末で実行ファイルの絶対パスが一致し、すでにアラートになっている場合に限ります。複数のサービスをホストするプロセスのメモリには無関係なデータも含まれます。

永続化に関連するファイルの選択は照合前に行います。後から重要度が変わっても再選択は行いません。ファイルスキャンには独自の収集設定があります。

`collect` は、選択したアーティファクトを保存した後に永続化を調査します。収集済みの検証されたコピーがあれば、それを読み取ります。続いて、評価が `LOW` 以上のエントリについて、エントリそのもののファイルやエントリが起動するファイルをすべて収集します。プログラム、スクリプト、タスクの定義、スタートアップの項目、PowerShell のプロファイルなどが対象です。収集済みのファイルは重複してコピーしません。収集結果の `ScanResults` フォルダーには `Persistence.csv`、`PersistenceCoverage.csv`、`PersistenceSummary.json` も保存し、WMI による永続化が見つかった場合は `WmiSubscriptions.txt` も保存します。これらはすべて収集結果とともに封印されます。

```powershell
.\kumade.exe collect -w -o E:\Evidence
.\kumade.exe collect -w --persistence-min-severity medium -o E:\Evidence
.\kumade.exe collect -w --no-persistence-files -o E:\Evidence
```

収集するファイルの基準は `--persistence-min-severity` で変更し、独自のプロファイルは `--persistence-profile` で指定します。`--no-persistence-files` を指定するとこの処理を行いません。`collect-test` はこの処理を一覧に表示しますが、レジストリハイブをコピーするため実行はしません。エントリを事前に確認するには `hunt-persistence` を実行します。

## コマンドヘルプ全文 { #full-command-help }

`kumade 1.2.0` 時点のスナップショットです。別のバージョンでは、お使いのバイナリの `--help` を確認してください。

??? info "Windows 版のヘルプを表示"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.2.0

    Find persistence entries, rate how suspicious they are and save them as CSV

    Usage: kumade.exe hunt-persistence [OPTIONS]

    Options:
      -b, --background   Run without stdout and wait for completion
      -q, --quiet        Suppress progress and routine messages
          --list-checks  List the persistence checks and exit
      -h, --help         Print help

    Input:
      -d, --source <DIR>               Mounted Windows volume directory; repeat for additional volumes
      -i, --image <FILE>               Read a raw .dd image or the first .E01 segment without mounting it
          --map-drive <LETTER=VOLUME>  Assign an image drive letter, e.g. D=Volume-3 (repeatable)
      -D, --volume <VOLUME>            Select a live Windows volume such as C: (repeatable, default: local fixed volumes)
      -c, --computer <COMPUTER>        Computer name for offline evidence

    Analysis:
          --profile <FILE>               Replace the built-in allow/block profile with a YAML profile
          --min-severity <MIN_SEVERITY>  Lowest severity written to the findings table [default: info] [possible values: info, low, medium, high]
          --no-timeline                  Skip dating changes from event logs
          --no-wmi-query                 Do not query the running WMI service for event subscriptions
      -T, --threads <THREADS>            Worker threads [default: 4]

    Output:
      -o, --output <DIR>              New result directory (its parent must exist)
      -t, --format <FORMAT>           Findings table format [default: csv] [possible values: csv, jsonl]
      -X, --allow-same-volume-output  Permit writing the results on a live volume being hunted
    ```

[Windows 版のヘルプ](help/hunt-persistence.txt) · [Linux 版（オフライン収集）のヘルプ](help/hunt-persistence-linux.txt)。
