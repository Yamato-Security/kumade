# よくある使い方 { #common-use-cases }

稼働中の Windows では、管理者として PowerShell を開き、端末のアーキテクチャに合った Kumade を使う。以下の例では、`E:` は証拠保存用の外付けドライブ、`E:\Evidence` は作成済みのディレクトリを指す。実際の環境に合わせて読み替える。ディスクイメージを直接指定するには、`collect -h` に `--image` が表示されるビルドが必要になる。古いバイナリを使っている場合は[ソースからビルド](build.md)する。

[短縮オプション一覧と使用例](#short-options)

## 1. Windows のアーティファクトを USB ドライブに収集する { #usb }

**ウィザードを使う場合。** 保存形式に応じて次のいずれかを実行する。RAM 取得の質問では、ディスク上のアーティファクトと稼働中のシステム情報を収集する場合は **No**、先に物理メモリも取得する場合は **Yes** を選ぶ。RAM を選択するには、対応する DumpIt ツールキットを Kumade と同じ場所の `tools/DumpIt/` に配置しておく。

```powershell
.\kumade.exe collect -o E:\Evidence
```

```powershell
.\kumade.exe collect --vhdx E:\Evidence
```

**ウィザードを使わない場合。** 次の表から一つ選ぶ。ディレクトリ出力ではホスト名と収集開始時刻（UTC）でケースフォルダが作成される。`--vhdx` にディレクトリを指定すると、コンテナにも同じ命名規則が適用される。トリアージ用 VHDX に入るのは選択した証拠ファイルである。パーティションを全セクタ取得する場合は次の手順を使う。

| USB への出力 | RAM 取得 | PowerShell コマンド |
|---|---|---|
| フォルダ | なし | `.\kumade.exe collect -w -o E:\Evidence` |
| フォルダ | あり | `.\kumade.exe collect -w -m --dumpit E:\Tools\Comae-Toolkit -o E:\Evidence` |
| [暗号化 ZIP](../output/zip.md#post-quantum-encryption) | なし | `.\kumade.exe collect -w --zip E:\Evidence -Z .\encryption-key.pub` |
| [VHDX の暗号化](../output/zip.md#packaging-images) | なし | `.\kumade.exe collect -w --vhdx E:\Evidence -Z .\encryption-key.pub` |
| [E01 の全セグメントを ZIP にまとめる](../output/zip.md#packaging-images) | なし | `.\kumade.exe collect -w --e01 E:\Evidence --zip` |
| [1 GiB ごとに分割した ZIP](../output/zip.md#split-archives) | なし | `.\kumade.exe collect -w --zip E:\Evidence --zip-split-mib 1024` |
| VHDX | なし | `.\kumade.exe collect -w --vhdx E:\Evidence` |
| VHDX | あり | `.\kumade.exe collect -w -m --dumpit E:\Tools\Comae-Toolkit --vhdx E:\Evidence` |

`-m` を指定すると、DumpIt の実行中に使用中のページファイルと Windows のスワップファイルの取得も試みる。RAM に加えてこれらを保存できる空き容量を確保する。[物理 RAM の取得](../memory-acquisition.md) · [VHDX 出力](../vhdx-output.md)

**ZIP を暗号化する場合**は分析用の端末で [`create-encryption-keys`](../commands/create-encryption-keys.md) を実行し、USB ドライブには `encryption-key.pub` だけをコピーする。収集後は分析用の端末で `private-encryption-key` を指定して [`decrypt`](../commands/decrypt.md) を実行する。[3 つのコマンドの使用例](../output/zip.md#post-quantum-encryption)を参照。

**絞り込みの確認とレポートの保存。** 最初のコマンドで、対応する収集定義から `Sensitive`、`PotentiallyMalicious`、`Large` のいずれかのタグが付いた対象を外した計画を確認する。計画を確認してから 2 番目のコマンドを実行する。[フィルター](../collection/policy.md)が適用されるのはディスク上のアーティファクトで、ライブ情報には個人情報が残ることがある。別ファイルの [HTML レポート](../output/html-summary.md)は暗号化されないため、アクセスを制限した場所に毎回新しい名前で保存する。

```powershell
.\kumade.exe collect-test -A --exclude-sensitivity Sensitive,PotentiallyMalicious,Large -o E:\Plans\HOST01
.\kumade.exe collect -w -A --exclude-sensitivity Sensitive,PotentiallyMalicious,Large --zip E:\Evidence --html-summary E:\Evidence\HOST01.html
```

## 2. SFTP 経由でパーティションを DD または E01 として保存する { #partition-over-sftp }

**アナリスト側の 64 ビット Linux または macOS** で、収集元から到達できる IP アドレスを指定して受信を開始する。受信用のバイナリに PATH を通し、証拠の保存先にはアクセスを制限した既存のディレクトリを使う。認証情報の有効期間は想定転送時間に合わせる。既定の上限は収集元ごとに、圧縮後の保存容量が 100 GiB、検証時の非圧縮データ量が 1,024 GiB。この例では 512 GiB のパーティションを想定し、圧縮で容量がほとんど減らなくても転送できるよう、両方を 550 GiB にしている。既定値で足りる項目は指定を省略できる。

```sh
kumade receive-sftp --listen 192.0.2.10:2222 -o /srv/evidence --expires 8h --max-stored-gib 550 --max-uncompressed-gib 550
```

**収集元の Windows** で、例の IP アドレス、ユーザー名、ホスト鍵フィンガープリントを受信側の担当者から受け取った値に置き換える。一時パスワードは入力内容が表示されないプロンプトで入力する。収集元にイメージファイルを作らず、`C:` の全セクタを転送する。稼働中のパーティションは読み取り中にも変化する。新しい Windows シャドウコピーから取得するには `--create-vss-snapshot` を追加する。

```powershell
.\kumade.exe forensic-copy -s C: --sftp 192.0.2.10 --sftp-port 2222 --sftp-user 'RECEIVER_USERNAME' --sftp-host-key 'SHA256:RECEIVER_FINGERPRINT'
```

**受信側に戻り**、アップロード用の認証情報が失効し、読み戻し検証が終わるまで待つ。次の変数に、受信側の実際の受信ディレクトリ、収集元に表示された **Delivery** のオブジェクト名と **Delivery SHA256** を設定する。取得したパーティションのハッシュはこれとは別の値である。エクスポートは受信ディレクトリの外にある書き込み可能なケースディレクトリで実行する。

```sh
incoming='/srv/evidence/RECEIVER_SESSION/incoming'
delivery='UUID-delivery.json'
digest='COLLECTOR_DELIVERY_SHA256'
```

**RAW（DD）** で保存するには、新しいディレクトリに復元する。Windows のドライブ文字 `C:` を指定した場合は `C.dd` と `ForensicCopy.json` が生成される。

```sh
kumade verify-delivery --incoming "$incoming" --delivery "$delivery" --delivery-sha256 "$digest" --uploader-revoked --receipt ./dd-receipt.json --restore ./restored --max-uncompressed-gib 550
```

**圧縮 E01** で保存するには、同じ転送結果から受信側で直接書き出す。Kumade はセグメント一式を再度開き、展開後のメディアの SHA-256 が取得時のハッシュと一致することを確かめる。全セグメントは一緒に保管する。一度の転送から両形式を書き出せる。受信側に作業ファイルと最終出力のための空き容量を確保する。[パーティションの取得](../forensic-copy.md) · [受信と読み戻し検証](../SFTP-Receiver.md)

```sh
kumade verify-delivery --incoming "$incoming" --delivery "$delivery" --delivery-sha256 "$digest" --uploader-revoked --receipt ./e01-receipt.json --e01 ./HOST01-C.E01 --max-uncompressed-gib 550
```

## 3. スクリプトからトリアージ結果を S3 に送る { #background-s3 }

一時的な STS 認証情報を使って、収集プロセスの環境変数 `AWS_ACCESS_KEY_ID`、`AWS_SECRET_ACCESS_KEY`、`AWS_SESSION_TOKEN` を設定する。保存先のバケット、ケースのプレフィックス、バケットのリージョンを指定する。既定のハイブリッドモードには、収集元と異なる証拠保存ボリュームにアクセスを制限した書き込み可能な作業場所が必要になる。フェーズごとの URI、検証用ハッシュ、エラーが記録される標準エラーのログもケースと一緒に保管する。

```powershell
.\kumade.exe collect --background --s3 s3://example-ir-evidence/cases/IR-042/ --s3-region ap-northeast-1 --s3-hybrid-dir E:\Evidence 2> E:\Evidence\IR-042-s3-stderr.txt
$LASTEXITCODE
```

`--background` は質問と標準出力を抑制し、[低優先度](../collection-wizard.md#low-priority)で最大 2 ワーカーを使う。呼び出し元のスクリプトは完了を待つ。終了コード `0` は完了、`3` は部分取得、`2` はエラーを示す。標準エラーのログには実行ごとに新しい名前を付け、検証が終わるまで復旧用の作業ディレクトリを保管する。[S3 の設定、復旧、検証](../S3.md)

## 4. YARA ルールを更新し、実行中のプロセスだけをスキャンする { #yara-only }

ネットに接続できる端末で最新の Core パックをダウンロードする。より広いルールセットには `extended` または `full` を選ぶ。Windows 端末では、更新時に表示された ZIP のパスをスキャナーに渡す。オフライン端末へは USB で ZIP を持ち込める。結果の出力には新しいディレクトリを使う。

```powershell
.\kumade.exe update-rules --ruleset core -o E:\Rules
```

```powershell
$rules = Read-Host 'Path to the downloaded rules ZIP on this host'
.\kumade.exe scan-processes --rules "$rules" -o E:\Evidence\HOST01-YARA
```

一致したルールは `YaraDetections.csv`、部分的にしか読み取れなかったプロセスを含むスキャン範囲は `YaraProcesses.csv` で確認する。通常のアーティファクトも収集する場合は、`collect` に `-p --yara-rules` と ZIP のパスを追加する。[プロセススキャン](../yara-process-scan.md)

[ファイルスキャン](../commands/scan-files.md)にも同じ ZIP を使えます。最初のコマンドは指定したディレクトリの一致を報告します。次のコマンドは選択したボリューム全体で一致したファイルを通常の証拠と一緒に収集します。

```powershell
.\kumade.exe scan-files -d C:\Users\Public --rules "$rules" -o E:\Evidence\HOST01-Files
.\kumade.exe collect -w --scan-files --yara-rules "$rules" -o E:\Evidence
```

## 5. 稼働中のシステム情報だけを取得する { #live-only }

プロセス、ネットワーク接続、DNS キャッシュ、アカウントなど、稼働中の状態を記録するには専用コマンドを実行する。新しいディレクトリにデータセットごとの CSV が保存される。通常のライブ収集では `collect` が既定でこの情報も取得する。

```powershell
.\kumade.exe live-info -o E:\Evidence\HOST01-LiveInfo -t csv
```

対象をネットワーク調査に絞る場合は、プロセスと TCP 接続のテーブルだけを選択できる。[ライブインベントリとデータセット](../live-info.md)

```powershell
.\kumade.exe live-info --dataset Processes --dataset TcpConnections -t jsonl -o E:\Evidence\HOST01-Network
```

## 6. DD または E01 イメージからトリアージ用の証拠を抽出する { #offline-images }

分析端末で入力形式に応じたコマンドを選択する。Kumade はイメージ内の NTFS ボリュームを読み取り専用で開き、カタログに一致する証拠を出力先にコピーする。元のイメージをマウントしたり E01 を RAW に変換したりする必要はない。収集元のホスト名が分かっていれば指定する。

```powershell
.\kumade.exe collect -w --image D:\Images\HOST01.dd --computer HOST01 -o E:\Evidence
```

```powershell
.\kumade.exe collect -w --image D:\Images\HOST01.E01 --computer HOST01 -o E:\Evidence
```

分割 E01 では先頭の `.E01` を指定し、後続のセグメントは元の名前のまま同じディレクトリに置く。RAW 入力には単一の DD ファイルを使う。BitLocker ボリュームは先に復号する。表示された収集先で `Kumade/Manifest.csv` と `Kumade/Errors.csv` を確認する。Linux と macOS では `./kumade` と各 OS のパス表記で同じオプションを使う。[オフラインイメージと対応ファイルシステム](../collection/offline.md)

## 短縮オプション一覧 { #short-options }

短縮オプションは大文字と小文字を区別する。従来の長い形式も引き続き使える。利用できるオプションは OS とコマンドによって異なるため、手元のバイナリで `kumade <COMMAND> -h` を確認する。

例えば、Windows イベントログと Prefetch だけを選び、ライブインベントリと永続化の調査を省略する場合は、まず CSV で収集計画を確認し、次に ZIP に保存する。

```powershell
.\kumade.exe collect-test -D C: -a windows.eventlogs -a windows.prefetch -L -P -t csv -o E:\Plans\HOST01
.\kumade.exe collect -w -D C: -a windows.eventlogs -a windows.prefetch -L -P -z E:\Evidence
```

**`-x` と `-X` は別の指定。** `-x` は VHDX 出力を選ぶ。`-X` は収集元と同じボリュームへの書き込みを許可する。復元できる証拠を上書きするおそれがあるため、原則として別のボリュームを使う。

| 用途 | 短縮形と長い形式 | 対象コマンド |
|---|---|---|
| ドライブ指定 | `-D`, `--volume` | `collect`, `collect-test`, `list-vss`, `scan-files`, `hunt-persistence`, `sigma-scan` |
| マウント済みディレクトリから読み込む | `-d`, `--source` | `collect`, `collect-test`, `hunt-persistence`, `sigma-scan` |
| ディスクイメージの読み取り | `-i`, `--image` | `collect`, `collect-test`, `hunt-persistence`, `sigma-scan` |
| オフラインのホスト名指定 | `-c`, `--computer` | `collect`, `collect-test`, `hunt-persistence`, `scan-files`, `sigma-scan` |
| カタログ指定 | `-C`, `--catalog` | `collect`, `collect-test`, `list-artifacts` |
| アーティファクトの選択（複数指定可） | `-a`, `--artifact` | `collect`, `collect-test` |
| 全タグのうち収集元に対応するすべての定義を選択 | `-A`, `--all-artifacts` | `collect`, `collect-test` |
| 収集ウィザードを省略 | `-w`, `--no-wizard` | `collect` |
| DPAPI の鍵と保存済みの資格情報を含める（既定では無効） | `-k`, `--dpapi` | `collect`, `collect-test` |
| ライブインベントリを省略 | `-L`, `--no-live-info` | `collect`, `collect-test` |
| 永続化の調査と関連ファイルの収集を省略 | `-P`, `--no-persistence-files` | `collect`, `collect-test` |
| 同一ボリュームへの出力を許可 | `-X`, `--allow-same-volume-output` | `collect`, `collect-test`, `scan-files`, `hunt-persistence` |
| 計画の出力形式 | `-t`, `--plan-format` | `collect-test` |
| [HTML サマリーを保存する](../output/html-summary.md) | `-H`, `--html-summary` | `collect` |
| ZIP 出力 | `-z`, `--zip` | `collect`, `verify-delivery` |
| age の公開鍵で ZIP を暗号化 | `-Z`, `--zip-recipient` | `collect`, `verify-delivery` |
| VHDX または E01 出力 | `-x`, `--vhdx`<br>`-E`, `--e01` | `collect`, `verify-delivery` |
| DumpIt で RAM を取得 | `-m`, `--memory` | `collect`, `collect-test` |
| RAM の圧縮（`-m` が必要） | `-M`, `--memory-compress` | `collect`, `collect-test` |
| 新規スナップショットから読み取る | `-S`, `--create-vss-snapshot` | `collect`, `forensic-copy` |
| 全ボリュームのスナップショットを表示 | `-a`, `--all` | `list-vss` |
| 過去のスナップショットも対象にする | `-s`, `--vss-snapshots` | `collect`, `collect-test` |
| YARA で実行中のプロセスをスキャン | `-p`, `--scan-processes` | `collect`, `collect-test` |
| YARA でファイルをスキャン | `-f`, `--scan-files` | `collect`, `collect-test` |
| YARA ファイルスキャンの質問を省略 | `-Y`, `--no-yara-file-scan` | `collect`, `collect-test` |
| エントロピーの高い PE ファイルの候補を収集 | `-e`, `--high-entropy` | `collect`, `collect-test` |
| 実行ファイルの署名を確認 | `-u`, `--unsigned-pe` | `collect`, `collect-test` |
| ローカルの YARA ルールまたは Forge パッケージの選択 | `-r`, `--yara-rules`<br>`-R`, `--yara-ruleset` | `collect`, `collect-test` |
| ローカルルールの指定 | `-r`, `--rules` | `scan-files`, `scan-processes`, `sigma-scan` |
| Forge パッケージの選択 | `-R`, `--ruleset` | `scan-files`, `scan-processes`, `update-rules` |
| プロセスの指定（複数指定可） | `-p`, `--pid` | `scan-processes` |
| IIS または HTTPERR ログの読み取り | `-l`, `--logs` | `sigma-scan` |
| 結果の出力形式 | `-t`, `--format` | `sigma-scan`, `hunt-persistence`, `scan-files`, `scan-processes`, `live-info`, `list-vss` |
| データセットの一覧表示または指定 | `-l`, `--list`<br>`-d`, `--dataset` | `live-info` |
| SFTP の待ち受けアドレス指定 | `-l`, `--listen` | `receive-sftp` |
| SFTP サーバーの指定 | `-F`, `--sftp` | `collect`, `forensic-copy` |
| S3 URI の指定 | `-B`, `--s3` | `collect`, `resume-s3`, `verify-s3` |
