# 収集ウィザード { #collection-wizard }

収集には出力先の指定が必要です。`-o DIR`、または `--zip`、`--vhdx`、`--e01`、`--sftp`、`--s3` のいずれかを指定します。出力先を指定すると、`collect` はウィザードを起動します。ウィザードは、収集する証拠と使用するオプション機能を尋ね、転送する論理サイズの見積もりを表示し、スナップショット、エントロピー解析、プロセスのスキャン、証拠の出力を始める前に確認を求めます。`collect` だけを実行するとヘルプが表示されます。`collect-test` は、引き続き対話なしで計画を作成するコマンドです。

```powershell
# The wizard:
.\kumade.exe collect -o E:\Evidence

# Scripted collection: the defaults and explicit command-line options, without the wizard:
.\kumade.exe collect -w -o E:\Evidence
.\kumade.exe collect -w --paging --vhdx E:\Evidence

# Optional process scan. The standard binary defaults to Core, bundled binaries to their embedded pack:
.\kumade.exe collect --no-wizard --scan-processes -o E:\Evidence
.\kumade.exe collect --no-wizard --scan-processes --yara-ruleset extended -o E:\Evidence
.\kumade.exe collect --no-wizard --scan-processes --yara-rules .\local.yar -o E:\Evidence
```

`-w`（`--no-wizard`）を指定すると、質問を省略します。指定していない機能は既定値のままで、明示した収集フラグが反映されます。標準入力をリダイレクトした場合もウィザードは起動し、回答を標準入力から読み取ります。EOF、`q`、または最後の確認での拒否では、収集を開始せずに終了します。yes/no や数値の回答が無効な場合は、再入力を求めます。`--quiet` と `--sftp-password-stdin` には `--no-wizard` が必要です。

## 既定値 { #defaults }

表の行は、Kumade が証拠を取得する順序に従っています。スワップファイル、休止状態ファイル、既存のダンプは、最後のディスクのグループでまとめてコピーします。各手順の詳細は、[取得順序](acquisition-order.md)を参照してください。

| 機能 | 既定値 |
|---|---|
| 新たな物理 RAM の取得 | 無効。`--memory` には別途用意した DumpIt ツールキットが必要です |
| 新たな RAM と同時に取得するページングファイルとスワップファイル | `-m` を指定するとどちらも有効です。`--no-memory-pagefile` または `--no-memory-swapfile` で個別に省略できます。 |
| 稼働中のシステム情報 | ライブ収集では有効で、クエリのワーカーは最大 2 つです。高速なクエリは RAM の直後に、時間のかかるクエリは更新頻度の高いディスク上のアーティファクトの後に実行します。 |
| 新しい VSS スナップショット | 無効。`--create-vss-snapshot` で有効にします。 |
| 既存の VSS スナップショット | 無効。選択した各ボリュームの最新のスナップショットには `--vss-snapshots newest` を、すべてのスナップショットには `--vss-snapshots all` を使います。 |
| ネイティブの読み取りと NTFS の直接読み取りによるロック中のファイルの取得 | 対応している環境では有効。整合性と引き換えに省略できるオプションではありません |
| 取得ワーカー | 利用可能な論理 CPU 数（上限 4）。`-T` には 1～128 を指定できます |
| 稼働中のプロセスメモリの YARA スキャン | 無効。`-p` または `--scan-processes` で有効にします。更新頻度の高いディスク上のアーティファクトの後に実行します。既定では 2 つのワーカーと同梱のルールセットを使い、標準のバイナリでは Core を使います。 |
| ディスク上のスワップファイル（`swapfile.sys`） | 有効。`--no-swapfile` で無効にします。 |
| 休止状態ファイル（`hiberfil.sys`） | 有効。`--no-hibernation` で無効にします。 |
| 既存のクラッシュダンプ（`Windows/MEMORY.DMP`） | 有効。`--no-crash-dump` で無効にします。 |
| 既存のミニダンプ（`Windows/Minidump`） | 有効。`--no-minidumps` で無効にします。 |
| ドライブ全体の PE エントロピー検出 | 無効。`-e` または `--high-entropy` で有効にします。 |
| SHA-256 と保存先での読み戻し | ローカルのコピーは収集ツールが確認します。リモートの読み戻しには、SFTP の受信サーバー、または解析用端末での `verify-s3` を使います。 |
| 保存先 | 既定はディレクトリ出力です。Windows では ZIP、VHDX、E01 も選べます。SFTP や S3 は、接続オプションを明示して選択します。 |
| パーティション全体のイメージ取得 | 無効。`forensic-copy` を使う別のガイド付きモードです |

ディスク上の各ファミリーには、ウィザードでの個別の選択肢と見積もりがあります。`--artifact` で明示的に選択している場合は、`--swapfile`、`--hibernation`、`--crash-dump`、`--minidumps` で、そのファミリーだけを追加できます。`--paging` と旧 ID の `windows.paging` は、ディスク上の 4 つのファミリーをすべて選択します。旧 ID の `windows.crashdumps` は、既存のダンプの 2 つのファミリーを選択します。個別の除外指定が優先されます。`--no-swapfile` は、RAM のフェーズでのスワップファイルのコピーも無効にします。使用中のページファイルは、`-m` を指定すると RAM と並行して取得します。`--no-memory-pagefile`（別名 `--no-pagefile`）で省略できます。VSS での除外については、[休止状態ファイルの取得](hibernation-acquisition.md)を参照してください。

明示した機能フラグは、ウィザードの初期回答になります。`--zip`、`--vhdx`、`--e01`、`--sftp`、`--s3` を指定すると、出力モードが固定されます。Windows でディレクトリ出力を選んだ場合、ウィザードは VHDX、E01、ZIP も提示します。`-T` を明示した場合はその値がワーカー数の初期値となり、変更もできます。オフラインの収集元では、稼働中のシステム情報、VSS、プロセスメモリの YARA スキャンは選択肢に表示されません。バイナリがホストのネイティブアーキテクチャに対応していない場合も、ウィザードで VSS と YARA は無効になります。エントロピーのスキャンとファイルの収集はオフラインでも動作します。Windows では、オフラインの入力をコンテナにまとめることもできます。

## 質問の例 { #example-questions }

実際のカテゴリと値は、選択したカタログと収集元のメタデータから生成されます。以下の数値は表示の例です。

```text
Windows event logs (2GiB; 180 files/streams) (Y/n):
NTFS and file system artifacts (28GiB; 12 files/streams) (Y/n):
Hibernation file only (hiberfil.sys) (4GiB; 1 files/streams) (Y/n):
Disk swapfile (swapfile.sys) (256MiB; 1 files/streams) (Y/n):
Live system inventory (output size unknown; two query workers) (Y/n):
VSS (30GiB selected evidence; snapshot growth unknown) (y/N):
Process-memory YARA scan (output size unknown; two scan workers) (y/N):
High-entropy PE scan (additional transfer size unknown until analysis) (y/N):
VHDX output (30GiB input; native NTFS metadata) (y/N):
E01 output (30GiB input; compressed size unknown) (y/N):
Acquisition workers [4]:
Estimated transfer: 30GiB / 192 files/streams, plus inventory, reports, additional ADS and any entropy candidates.
Start collection (Y/n):
```

VSS スナップショットは、証拠をもう一度転送するものではありません。表示されるバイト数は、現在選択している証拠のサイズです。スナップショットがさらにどれだけ増えるかは、収集元への書き込みと収集にかかる時間に左右されるため不明です。VSS はクラッシュ整合性を持ちますが、アプリケーションのライターとは連携しません。

## サイズの見積もり { #size-estimation }

事前確認では、カタログに一致するファイルを検出し、通常のファイルシステムのメタデータからサイズを読み取ります。ロック中のファイルや、NTFS の直接読み取りでしか取得できない候補については、NTFS のメタデータを直接読み取って、ストリームの論理サイズを取得できます。質問を表示するためだけに、すべてのデータのハッシュ計算やコピーを行うことはありません。サイズが不明または読み取れない場合は、不明な項目として明示し、0 バイトの転送として表示することはありません。直接読み取りの候補が実際に存在しない場合は、0 バイトとして計算します。

1 つのファイルが複数のアーティファクトのファミリーに一致することがあるため、カテゴリごとのサイズは重複する場合があります。最終的な合計では、計画したファイルやストリームの識別子で重複を除きます。収集元のパスが異なるもの、ハードリンク、異なる場所から収集した同じ内容のファイルは、通常の取得と同様に別々の観測として扱います。

これは入力の論理サイズであり、物理的な I/O 量、ネットワークの転送量、出力の割り当てサイズを保証するものではありません。スパースファイルは論理サイズが非常に大きくなる場合があります。VHDX／E01 のヘッダー、追加した ADS、稼働中のシステム情報、レポートファイルの分だけサイズが増えます。圧縮とスパース割り当てによって、出力の物理サイズは変わります。質問を表示する時点ではエントロピーのスキャンは実行されていないため、追加されるバイナリのデータ量は不明です。事前確認から取得までの間にファイルが変化することもあります。最終的には、取得処理とコンテナの容量・空き容量の確認結果が優先されます。

## オプションのプロセスメモリのスキャン { #optional-process-memory-scanning }

`--scan-processes` は無人収集でも使えます。追加のフラグとして、`--yara-ruleset core|extended|full`、`--yara-release <TAG>`、ダウンロードせずにローカルのルールを使う `--yara-rules <FILE>` があります。ローカルのルールは、パッケージやリリースの明示的な選択とは同時に指定できません。収集に組み込まれたスキャンでは、単独実行時の既定値と同じく、2 つのプロセスワーカー、16 MiB のチャンク、プロセスごとに 60 秒の制限時間を使います。さらに細かく調整する場合や特定の PID を選ぶ場合は、単独の `scan-processes` を使ってください。

結果は、収集結果の `YaraScan/` ディレクトリに保存されます。VHDX／E01 や ZIP アーカイブの中でも同様です。これらのファイルは、外側の整合性シールの対象に含まれます。成功、一部のみのカバレッジ、失敗は、`Summary.json` の `ProcessScanStatus` に記録されます。スキャンが一部のみ、または失敗した場合は、収集全体が一部のみの結果となります。スキャンの準備やルールのコンパイルで致命的なエラーが発生した場合は、検出なしのスキャンとして黙って扱うのではなく、シールされた `YaraScan/Failure.json` を残します。`verify` は、スキャンの完了マーカーとハッシュを確認し、未完了の件数が外側のステータスと一致するかも確認します。

最初に高速なライブ情報の取得、次に更新頻度の高いディスク上のアーティファクト、その後にこの組み込みのプロセススキャンと時間のかかる設定情報の取得を行います。オプションのエントロピー解析は、選択したアーティファクトの取得が終わるまで後回しにします。各段階の区切りと、保護された初期データの一時保存については、[取得順序](acquisition-order.md)を参照してください。一致した YARA ルールはハンティングの手がかりであり、自動的なマルウェアの判定ではありません。[プロセススキャンの意味](yara-process-scan.md)を参照してください。

## パーティションのイメージ取得 { #partition-imaging }

稼働中の Windows では、アーティファクトを選択する前に、ウィザードからパーティション全体のイメージ取得に切り替えられます。これは通常のトリアージの代わりに行うもので、黙ってディスク全体のコピーを追加するものではありません。ウィザードは、選択した収集元のボリュームを推定容量とともに一覧表示し、収集元のボリューム、オプションの VSS、オプションの SHA-256 検証を尋ねてから確認を求めます。SHA-256 の検証の既定値は No です。Yes を選ぶと、保存したイメージ全体をもう一度読み取ります。これは `forensic-copy --hash` と同じです。既存の `forensic-copy` の処理が、選択した保存先の `DiskImages/` ディレクトリの下に書き込み、物理ディスク、外部の保存先、空き容量に関するルールを適用します。外部の保存先をフォーマットしたり、収集元のディスクを上書きしたりすることはありません。オフラインのディレクトリや、ZIP、VHDX、E01 のアーティファクト出力モードを明示的に選択した場合は、イメージ取得は選択肢に表示されません。単独の `forensic-copy` コマンドも引き続き使えます。
