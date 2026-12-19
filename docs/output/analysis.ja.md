# Kumade の収集を解析・検証する { #analyze-and-validate-a-kumade-collection }

Kumade は、保持したバイトが記録と一致することを検証します。Juntei と Hayabusa が答えるのは別の問い、つまり、解析者がそのバイトからレコードを読み取れるかどうかです。たとえば、Kumade は途中で切れたイベントログを忠実にコピーし、検証できます。元の証拠は保持し、解析結果はすべて別のケースディレクトリに書き出してください。

## ディレクトリの収集から始める { #start-with-a-directory-collection }

以下の PowerShell の例では、`kumade`、`juntei`、`hayabusa` が PATH にあることを前提としています。バージョン番号付きのリリース実行ファイルを使う場合は、そのフルパスに置き換えてください。Hayabusa のパッケージは、`rules` と `config` のディレクトリが実行ファイルの隣に残るよう、全体を展開してください。この検証スクリプトは、[Juntei v1.2.0](https://github.com/Yamato-Security/juntei/releases/tag/v1.2.0) と、公開済みの最新の Hayabusa でテストしています。Windows の互換性ジョブは、実行ごとに Juntei のコミットと Hayabusa のバージョンを表示します。

収集元の Windows システムで、管理者として外部ドライブに収集する場合は、たとえば次のようになります。

```powershell
kumade collect -w -o E:\Evidence
```

解析用のマシンで、実際の実行ディレクトリと、新しい解析用ディレクトリのパスを設定します。

```powershell
$collection = 'E:\Evidence\HOST01_2026-12-06_09-00-00'
$analysis = 'D:\Cases\HOST01-analysis'
New-Item -ItemType Directory -Path $analysis -ErrorAction Stop | Out-Null
kumade verify $collection
```

実行ルートには、収集したドライブごとのフォルダー、`client_info.json`、`Manifest.jsonl`、`Coverage.csv`、`Seal.json` を含む `Kumade` フォルダーが含まれます。永続化の調査やスキャンを実行した場合は、`ScanResults` フォルダーも含まれます。典型的なパスには、`C/Windows/System32/config/SYSTEM`、`C/Windows/System32/winevt/Logs/System.evtx`、`C/$MFT` があります。実際に保存された名前は、マニフェストの `RelativeOutputPath` で確認してください。レジストリのトランザクションログ、ESE の復旧用ファイル、SQLite の WAL ファイルは、主ファイルの隣に置いたままにしてください。欠けている証拠や部分的な証拠がないか、取得時の終了コードと `Kumade/Coverage.csv` を確認してください。

```powershell
juntei auto-parse -d $collection -o "$analysis\Juntei" -t csv
hayabusa dfir-timeline -d $collection -w -U -p verbose -t jsonl -o "$analysis\Hayabusa.jsonl"
```

Juntei はホストの目印を使って、出力をコンピューターごとにまとめます。各パーサータスクの状態、出力パス、診断ログは、`Juntei/manifest.csv` で確認してください。Hayabusa は EVTX ファイルを再帰的にスキャンします。UTC の JSONL タイムラインには、ルールに一致した結果が含まれます。読み取り可能なイベントログでも、検知が 0 件のことがあります。[Takajo](https://github.com/Yamato-Security/takajo) でその JSONL を後処理すると、ログオン、プロセスの親子関係、スクリプトブロックを調査できます。

## Kumade の VHDX から始める { #start-with-a-kumade-vhdx }

上記と同じように `$analysis` を設定し、両方のパーサーにイメージを指定します。

```powershell
$image = 'E:\Evidence\HOST01_2026-12-06_09-00-00.vhdx'
juntei auto-parse --vhdx -d $image -o "$analysis\Juntei" -t csv
hayabusa dfir-timeline --vhdx -f $image -w -U -p verbose -t jsonl -o "$analysis\Hayabusa.jsonl"
```

どちらのツールも、イメージを読み取り専用で開きます。Juntei は選択したファイルを解析用マシンにステージングします。その領域は `--temp-dir <DIR>` で指定できます。シールの検証や後述のファイルごとの CSV のためには、**証拠の** VHDX を読み取り専用でマウントし、`Manifest.jsonl` を含む内部の実行フォルダーを、ディレクトリ用のコマンドに指定してください。コンテナーのファイルシステム自体の MFT を、取得した収集元の MFT として使わないでください。[Kumade の VHDX の構成と検証](../vhdx-output.md)

## SFTP の転送から始める { #start-with-an-sftp-delivery }

信頼できる受信サーバーで、アップロード用の認証情報を失効させ、実行中のアップロードセッションを終了します。収集ツールが表示した転送名と、別途記録しておいた SHA-256 を使います。`$collection` を、元の収集と同じ名前の**新しい**復元先ディレクトリに設定してから、次を実行します。

```powershell
$collection = 'E:\Restored\HOST01_2026-12-06_09-00-00'
$incoming = 'E:\Receiver\incoming'
$delivery = Read-Host 'Delivery object name (UUID-delivery.json)'
$sha = Read-Host 'Delivery SHA-256 from the collector'
kumade verify-delivery --incoming $incoming --delivery $delivery --delivery-sha256 $sha --uploader-revoked --receipt "$analysis\DeliveryReceipt.json" --restore $collection
```

復元先の親ディレクトリは、事前に作成してください。復元では、ドライブのフォルダーとマニフェストを `$collection` の直下に再構成します。読み戻しが成功したら、そこで 2 つの**ディレクトリ用**のパーサーコマンドを実行します。転送の受領記録は保管してください。リモートのマニフェストは `Transferred` のままの場合があります。この入力には `verify-delivery` を使ってください。復元では、通常のファイルについて、収集元のタイムスタンプや ACL は再現されません。S3 については、別の [S3 の検証と復元のガイド](../S3.md)を参照してください。

## ファイルごとの構造の検証 { #per-file-structural-validation }

Kumade のソースをチェックアウトした環境から、検証済みのディレクトリに対して、任意の検証スクリプト（Python 3.10 以降）を実行します。このスクリプトは、指定したパーサーのバイナリを呼び出します。互換性ジョブの実行を再現するには、Juntei v1.2.0 のリリース実行ファイルと、Windows のジョブが表示した Hayabusa のバージョンを使ってください。収集したファイルを実行することはありません。出力先には、解析用ディスク上の、新しい非公開のディレクトリを指定してください。単一ファイルに対するパーサーの CSV のうち、最大のものが収まる容量が必要です。

```powershell
python scripts/validate_collection.py $collection --output "$analysis\Validation" --juntei juntei --hayabusa hayabusa
```

`Validation/Validation.csv` には、`Manifest.jsonl` の観測ごとに 1 行が記録されます。`ObservationId` で結合してください。取得のステータス、収集元と保存先のパス、パーサー名、レコード数、最初に報告された問題も含まれます。スクリプトはファイルを 1 つずつ処理し、パーサーの一時出力を削除します。EVTX とレジストリハイブでは、保存されたファイルが、ヘッダーで宣言されたチャンクやハイブビンより短くないかも確認します。MFT では、最初の FILE ヘッダーからレコードサイズを読み取り、最後のレコードが収まるかどうかを確認します。途中で切れたファイルでも、読み取れる先頭部分からレコードが得られることがあります。

| ファミリー | パーサーのコマンド | 件数の意味 |
|---|---|---|
| レジストリ | Juntei `parse-registry read` | Amcache ハイブを含む、一般的なシステムハイブとユーザーハイブから出力されるキーと値の行です。利用できるトランザクションログは付随ファイルとして扱います。 |
| MFT | Juntei `parse-ntfs mft` | ファイル名とストリームの CSV 行です。1 つの MFT エントリーから複数の行が出ることがあります。 |
| LNK | Juntei `parse-file lnk` | 解析した単体のショートカットのレコードです。 |
| Prefetch | Juntei `parse-file prefetch` | 解析した Prefetch ファイルの数です。ファイル内に保存された実行回数とは関係ありません。 |
| EVTX | Hayabusa `eid-metrics` | チャネルごと、イベント ID ごとの合計を足し合わせたイベント数です。ルールの一致は必要ありません。 |

| 結果 | 解釈 |
|---|---|
| `Parsed` | パーサーがレコードを出力し、検証スクリプトが構造上の問題も既知の診断メッセージも検出しなかったことを示します。`--require` の対象として数えます。 |
| `Review` | 詳細と、復旧された行を確認してください。たとえば、トランザクションログを適用できなかったダーティなハイブ、不完全な最後の MFT レコード、部分的な取得などです。 |
| `Failed` | 主ファイルが 0 バイトである、パーサーが失敗した、または出力が使えないことを示します。0 バイトの主ファイル `config/SYSTEM` や `Security.evtx` はここに分類されます。 |
| `Empty` | `Windows/System32/config/RegBack` 配下にある標準の 0 バイトのシステムハイブのバックアップ、または既知の EVTX チャネルのうち、ファイルとチャンクのヘッダーが正常でアクティブなレコードがないことを示し、Hayabusa も 0 件のイベントを報告したものです。どちらも `--require` の対象には数えません。EVTX のスラック領域には、過去のデータが残っている可能性があります。 |
| `NoRecords` | パーサーが行を返さず、検証スクリプトも想定どおりの空ファイルであることを確認できなかったことを示します。証拠を調べてください。 |
| `NotAcquired` / `NotChecked` | ペイロードが利用できなかったか、そのアーティファクトのファミリーがこの検証プロファイルの対象外であることを示します。 |

対応するファイルが失敗した場合、確認が必要な場合、または 0 件の結果を説明できない場合、スクリプトは 0 以外の終了コードで終了します。正常に解析できたファイルが 1 つもない場合や、明示的に必須としたファミリーに該当するファイルがない場合も、0 以外で終了します。たとえば、`--require EVTX` では、イベントを解析できた EVTX が少なくとも 1 つ必要です。正常な空のチャネルがあっても、読み取り可能でイベントのあるログが別にあれば合格します。マニフェストに行が作られなかった取得の欠落は、`Coverage.csv` で確認してください。パーサーが成功しただけでは、収集元が完全だったことは証明できません。

[Windows の互換性ワークフロー](https://github.com/Yamato-Security/kumade/actions/workflows/analysis-pipeline.yml)は、固定した v1.2.0 のリリースコミットから、そのロックファイルを使って Juntei をビルドし、Hayabusa のリリースパッケージのダイジェストを検証します。ランナーの SYSTEM ハイブ、MFT、System イベントログを収集し、生成したショートカットと既知の Prefetch のテスト用ファイルを使って、5 つのファミリーすべてを確認します。別のテストでは、ダーティな入力、途中で切れた入力、破損した入力、空であることが想定される入力を使い、ファイルごとの結果と終了ステータスを検証します。
