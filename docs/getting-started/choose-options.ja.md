# 収集方法を選ぶ { #choose-a-collection }

## よくある作業 { #common-jobs }

| 目的 | 基本のコマンド | ガイド |
|---|---|---|
| 通常の無人のアーティファクト収集 | `collect --no-wizard -o E:\Evidence` | [初めての収集](first-collection.md) |
| 質問も標準出力もなしでスクリプトから実行する | `collect -b -o E:\Evidence` | [スクリプトから実行する](../collection-wizard.md#running-from-a-script) |
| 現在のホストの状態のみ | `live-info -o E:\Live-Inventory` | [稼働中のシステム情報](../live-info.md) |
| ディスク上のファミリーを 1 つだけ選択 | `collect --no-wizard --artifact windows.prefetch -o E:\Evidence` | [カタログ](../collection/catalogue.md) |
| 対象を絞ったディスクの選択に休止状態ファイルを追加 | `collect --no-wizard --hibernation -o E:\Evidence` | [休止状態ファイル](../hibernation-acquisition.md) |
| スナップショットから選択したアーティファクトを読み取る | `collect --no-wizard --create-vss-snapshot --volume C: -o E:\Evidence` | [VSS](../vss.md) |
| 選択した各ボリュームの最新の既存スナップショットから収集 | `collect --no-wizard --vss-snapshots newest -o E:\Evidence` | [過去の VSS スナップショット](../vss-existing.md) |
| 新たに RAM と使用中のページファイルを取得 | `collect --no-wizard --memory --dumpit E:\Tools\DumpIt -o E:\Evidence` | [RAM](../memory-acquisition.md) |
| ネイティブの NTFS コンテナ | `collect --no-wizard --vhdx E:\Evidence` | [VHDX](../vhdx-output.md) |
| 圧縮されたフォレンジックコンテナ | `collect --no-wizard --e01 E:\Evidence` | [E01](../e01-output.md) |
| リモートの証拠サーバーにストリーミング転送 | `collect --sftp SERVER ...` | [SFTP](../SFTP.md) |
| `E:` 上の保護された作業領域を使って S3 バケットに転送 | `collect --no-wizard --s3 s3://example-ir-evidence/cases/IR-042/ --s3-hybrid-dir E:\Evidence` | [S3 の認証情報と復旧](../S3.md) |
| プロセスメモリのハンティングを追加 | `collect --no-wizard --scan-processes -o E:\Evidence` | [YARA](../yara-process-scan.md) |
| YARA に一致するファイルを収集 | `collect -w --scan-files -o E:\Evidence` | [ファイルスキャン](../commands/scan-files.md) |
| 収集せずに永続化のエントリを評価 | `hunt-persistence -o E:\IR\Persistence` | [永続化の調査](../commands/hunt-persistence.md) |
| パックされた可能性のある PE バイナリを収集 | `collect --no-wizard --high-entropy -o E:\Evidence` | [エントロピー](../high-entropy.md) |
| 論理パーティション全体をコピー | `forensic-copy -s C: -o E:\Evidence` | [パーティションのイメージ取得](../forensic-copy.md) |

これらは `kumade.exe` に渡す引数の例です。SFTP の行は省略形です。一時的な認証情報と固定したホスト鍵については、完全なセットアップガイドを参照してください。ディスクのアーティファクトを絞って選択した場合も、無効にしない限り稼働中のシステム情報は取得されます。

## 処理量が大きく増えるオプション { #options-that-add-substantial-work }

RAM とページファイルの取得では、一時保存のための収集元への書き込みと、大きなデータの転送が発生します。エントロピーによる検出は、選択した収集元のドライブを走査します。YARA はプロセスメモリ、ディスク上のファイル、またはその両方をスキャンできます。ファイルスキャンでは選択した収集元の対象ファイルをすべて読み取ります。既定で行う `collect` の永続化の調査では、レジストリハイブをコピーし、永続化のエントリが起動するプログラムを読み取ります。`--no-persistence-files` で無効にできます。E01 では、圧縮とコンテナの読み戻しが加わります。リモート転送では、ネットワーク転送と独立した読み戻しが加わります。S3 の全体保存による復旧には、収集結果全体を保存できるローカルの空き容量も必要です。機能を組み合わせると、個別に測った時間の合計より長くかかることがあります。

[ベンチマーク](../benchmarks/index.md)には、個別のオプションと、組み合わせた実行の両方の結果があります。

## 組み合わせられないモード { #modes-that-cannot-be-combined }

ディレクトリ出力（`-o`）、[`--zip`](../output/zip.md)、`--vhdx`、`--e01`、`--sftp`、`--s3` から保存先を選びます。VHDX または E01 の出力には [ZIP 化と暗号化](../output/zip.md#packaging-images)を追加できます。SFTP は VHDX をアップロードするのではなく、個々のオブジェクトをストリーミング転送します。`forensic-copy` は、パーティションのイメージ取得用の別コマンドです。オフラインのディレクトリ収集では、解析者のマシンで RAM の取得、VSS、稼働中のプロセスメモリのスキャンを実行しません。
