# DumpIt による物理メモリ（RAM）の取得 { #physical-ram-acquisition-with-dumpit }

管理者として実行した**稼働中の Windows** で `collect --memory`（`-m`）を使うと、ライブレスポンスのクエリ、VSS の作成、コンテナーの準備、ディスクの取得より前に RAM を取得します。既定では無効です。ウィザードでも RAM の取得を選択でき、物理 RAM のおおよそのサイズが表示されます。計画の作成とウィザードのサイズ見積もりでは、取得の前にメタデータを読み取ります。マシン全体を一瞬で固定するスナップショットではありません。

既定のディスク収集には、既存の `hiberfil.sys`、`Windows/MEMORY.DMP`、`Windows/Minidump/` のファイルが、存在すれば含まれます。これらは過去の状態を含むファイルで、`-m` を指定しなくても、ディスクの取得フェーズで取得します。アーティファクトとボリュームの選択は、これらにも適用されます。VSS での除外については、[休止状態ファイルの取得](hibernation-acquisition.md)を参照してください。

## ベンダーのツールは別途用意する { #supply-the-vendor-tool-separately }

[Magnet DumpIt](https://www.magnetforensics.com/resources/magnet-dumpit-for-windows/) の正規のコピーを入手してください。Kumade は、その実行ファイルやドライバーを同梱、ダウンロード、再ライセンスすることは**ありません**。ベンダーのライセンスに従ってください。対応しているツールキットの構成は次のとおりです。

```text
Comae-Toolkit/
  ARM64/DumpIt.exe
  x64/DumpIt.exe
  x86/DumpIt.exe
```

このディレクトリを `--dumpit` で指定するか、同じ 3 つのアーキテクチャのディレクトリを、`kumade.exe` と同じ場所の `tools/DumpIt/` に配置します。実行ファイルのパスを直接指定することもできます。Kumade は、エミュレーションで動作している収集ツールのアーキテクチャではなく、**ネイティブの Windows** のアーキテクチャを選択して確認します。カレントディレクトリや PATH を検索することはありません。

初期設定で信頼するハッシュは、提供された 2023-01-17 リリースのものです。

| アーキテクチャ | DumpIt.exe の SHA-256 |
|---|---|
| ARM64 | `13bca00d0042748780b761fb93768754dfd96f48944e6cec75618cad93b3b5d5` |
| x64 | `6a484c1db7718949c7027abde97e164c7e7e4e4214e3e29fe48ac4364c0cd23c` |
| x86 | `f4f353821178bdaf3e29b49db6e6d80c543081ac7a4312e5fdb5583b96815839` |

別のリリースを使う場合は、その真正性と SHA-256 を独自に確認したうえで、`--dumpit` とあわせて `--dumpit-sha256 <64-hex-characters>` を指定します。信頼できないコピーから求めたハッシュを、そのコピーが本物であることの根拠にしないでください。Kumade は DumpIt の実行中、確認済みの実行ファイルを、書き込みと削除の共有を許可せずに開いたままにします。

```powershell
.\kumade.exe collect -o E:\Evidence --memory --dumpit E:\Tools\Comae-Toolkit --no-wizard
```

`-m` を指定すると、DumpIt が稼働中の RAM のイメージを書き出します。DumpIt がデータを出力し始めると、Kumade は、使用中のページングファイル用と、稼働中の Windows ボリュームにある `swapfile.sys` 用に、別々のワーカーを開始します。他のボリュームやカスタムパスにある使用中のページファイルも対象です。Windows が使用中のページファイルの一覧からスワップファイルを除外している場合でも、スワップファイル用のワーカーはシステムボリュームを使います。1 つの大きなページファイルが、スワップファイルの読み取り開始を遅らせることはありません。それぞれの読み取り期間は重なることがありますが、完全に一致するわけではありません。どの読み取りの最中にも、Windows がデータを変更する可能性があります。

| RAM 取得のオプション | 一緒に取得するファイル |
|---|---|
| `-m` | 使用中のページファイルと Windows のスワップファイル（存在する場合） |
| `-m --no-memory-pagefile` | スワップファイルのみ |
| `-m --no-memory-swapfile` | 使用中のページファイルのみ |
| `-m --no-memory-pagefile --no-memory-swapfile` | どちらも取得しない |

`-m` を指定すると、使用中のページファイルを DumpIt と並行して取得します。`--no-memory-pagefile` またはその別名の `--no-pagefile` を指定すると、ページファイルを取得しません。ディスクの計画には、既定で `swapfile.sys` が含まれます。RAM の取得フェーズでのコピーだけを省くには `--no-memory-swapfile` を、両方のフェーズで省くには `--no-swapfile` を使います。RAM と並行して取得したファイルは、稼働中のディスク上の同じ収集元と重複しないようにします。過去のスナップショットは別の収集元として扱います。オフラインの `--source` を指定した場合、解析用端末の RAM を取得することはありません。

## 出力、検証、失敗 { #output-verification-and-failures }

Kumade が作成する収集データには、次のファイルが含まれます。

- `Memory/Memory.dmp`: 非圧縮の Microsoft フルメモリダンプ。ファイルの作成後にツールが失敗した場合は、途中までのデータも保持します。マニフェストのステータスを確認してください。`--memory-compress` を指定した場合は、代わりに `Memory/Memory.zdmp` になります（[圧縮した RAM ダンプ](#compressed-ram-dumps)を参照）。
- `Memory/Swapfile.sys`: OS ボリュームにある Windows のスワップファイル（存在し、有効な場合）。
- `Memory/Pagefile0.sys`、`Pagefile1.sys`、…: 使用中のページファイル（存在する場合）。`Memory/Pagefiles.json` は両方の種類のファイルを対象とし、それぞれの元のパス、読み取り期間、サイズ、ステータス、SHA-256 を記録します。番号は取得した順序であり、**検証済みの Windows のページファイルのインデックスではありません**。探索やコピーの失敗は、マニフェストに失敗として明示的に記録します。スワップファイルがない場合は `NotPresent` として記録します。
- `Memory/Acquisition.json`: 開始・終了時刻（UTC）、プロバイダーのハッシュ、終了コード（取得できた場合）、ダンプの構造チェック、取得の記録、制約。
- `Memory/DumpIt-stdout.txt` と `DumpIt-stderr.txt`: プロバイダーの診断情報。ストリームごとに 256 KiB まで保存します。上限を超えた出力は、読み取ったうえで破棄します。
- `Manifest.jsonl` / `Manifest.csv` の最初の行: `windows.memory`。取得したバイト数、SHA-256、ステータス、パス、取得期間を記録します。`Coverage.csv` にもこの結果が反映されます。

Kumade は `/QUIET /TYPE DMP /NOCOMPRESS /NOLYTICS /NOJSON /OUTPUT <file>` を指定して DumpIt を実行します。`--memory-compress` を指定した場合は、`/NOCOMPRESS` の代わりに `/COMPRESS` を指定します。どちらのフラグも指定しないと、DumpIt は RAM が 32 GB を超えるマシンで自動的に圧縮するため、Kumade は常にどちらかを指定します。利用状況の分析と、ベンダーの JSON サイドカーは無効になります。タスクが成功となるには、正常終了、ネイティブアーキテクチャのフルダンプのヘッダー、順序どおりで重複のない物理メモリのラン、宣言されたページ数との一致、必要なサイズとファイルサイズの一致、保存したバイトの SHA-256 検証がすべて必要です。これらの構造チェックは、稼働中のすべてのページに一貫性があることや、アクセスできること、特定のメモリ解析ツールで使えることを証明するものではありません。

既定の制限時間は 1,800 秒です。`--memory-timeout <seconds>` で変更できます。Kumade は取得中に保存先の空き容量を監視し、タイムアウトしたときや予約領域が足りなくなったときは、所有するプロセスジョブを終了します。それでも、システムコールやドライバーの処理が止まったままになることがあります。プロバイダーを停止しても、カーネル側の処理がすぐに取り消されたり、ドライバーがアンロードされたりするとは限りません。プロバイダーの NtStatus が 0 以外の場合や、ダンプが失敗・切り詰め・非対応の場合は **Failed** のままです。アクセスできないページが報告された場合は **Partial** となり、可能であれば途中までのデータと診断情報を保持します。選択したその他の証拠の収集は続行します。成功したように見せかけたメモリイメージを作成することはありません。

ドライバーの読み込みは、稼働中のマシンに変更を加えます。Windows のセキュリティ機能、アーキテクチャやバージョンの制限、セキュリティ製品によって拒否されることもあります。Kumade は、これらの制御を無効にしたり、マシンを再起動したりしません。保存先を保護してください。RAM には、パスワード、セッショントークンなどの機密データが含まれる可能性があります。

## 圧縮した RAM ダンプ { #compressed-ram-dumps }

`-m` に `--memory-compress` を追加するか、ウィザードの `Compress RAM dump?` に yes と答えると、RAM を DumpIt の圧縮形式の `Memory/Memory.zdmp` として保存します。DumpIt は 64 KiB から 2 MiB のブロック単位で、Windows の LZNT1 アルゴリズムを使って圧縮します。圧縮してもサイズが小さくならないブロックは、圧縮せずに保存します。使われていないメモリや繰り返しの多いメモリはよく圧縮できるため、通常はファイルが RAM よりかなり小さくなり、保存先が遅い場合は DumpIt の処理も早く終わります。圧縮後のサイズは事前にわからないため、空き容量のチェックでは引き続き RAM の全サイズを確保します。進行状況は、割合ではなく書き込んだバイト数で表示します。

Kumade はダンプの検証時に、保存したデータと展開したデータの SHA-256 を 1 回の読み取りで計算します。ヘッダーとすべてのブロックの CRC-32 を確認し、Comae Z2Dmp と同じ Windows の関数で各ブロックを展開して、展開したデータに上記のフルダンプのチェックを適用します。いずれかのチェックに失敗した場合、タスクは **Failed** となり、保存したデータは保持します。マニフェストの SHA-256 は、保存した `.zdmp` ファイルそのものが対象です。`Acquisition.json` には `"Compressed": true` と、ブロックサイズ、ブロック数、展開後のサイズ、`DecompressedSHA256` を含む `Compression` オブジェクトを記録します。

Volatility や MemProcFS など、多くのメモリ解析ツールは `.zdmp` ファイルを読み取れません。DumpIt と同じ Comae Toolkit に含まれる `Z2Dmp.exe` を使って Windows 上で変換し、結果を `DecompressedSHA256` と比較してください。Z2Dmp では、出力ファイル名の拡張子を `.dmp` にする必要があります。

```powershell
E:\Tools\Comae-Toolkit\x64\Z2Dmp.exe Memory\Memory.zdmp E:\Analysis\Memory.dmp
(Get-FileHash E:\Analysis\Memory.dmp -Algorithm SHA256).Hash -eq '<DecompressedSHA256>'
```

## ステージング、コンテナー、リモート転送 { #staging-containers-and-remote-delivery }

DumpIt には、シーク可能な出力ファイルが必要です。Kumade は、指定した出力の隣、または `--memory-staging-dir <DIR>` の下に、保護された `.kumade-volatile-<UUID>` ステージングディレクトリを作成します。RAM のデータは、稼働中のシステム情報のプロバイダーを実行する前に、ここでシールします。可能な限り外部ストレージを使ってください。便利だからという理由だけで、収集元のディスクを選ばないでください。最初に確保する容量は、物理 RAM と使用中のページファイルの合計サイズに、64 MiB の余裕と `--reserve-mib` を加えたものです。実行中の予約領域のチェックも引き続き行います。

ディレクトリ出力では、RAM サイズの領域を 2 回確保しないように、同じボリューム上で `Memory/Memory.dmp`（または `Memory/Memory.zdmp`）へのハードリンクを試みます。この場合の容量チェックでは、ダンプと同じサイズの領域を追加で求めず、メタデータと残りのディスク上のアーティファクトの分を確保します。ハードリンクに失敗した場合（ボリュームをまたぐ場合や、ハードリンクに対応していないファイルシステムの場合など）、Kumade は保存先にダンプを作成する前に、追加でコピーする全サイズと予約領域を確認し、上限付きで、ハッシュを確認しながらコピーします。VHDX/E01 出力では、RAM のデータを NTFS コンテナーにコピーします。RAM のサイズは、容量、最大ファイルサイズ、E01 のステージングの見積もりに含まれます。早期に取得したコピーは、収集データのシール、VSS のクリーンアップ、コンテナーの最終処理と検証が完了するまで残ります。失敗した場合はコピーを保持し、その場所を表示します。

SFTP で稼働中のマシンの `--memory` を使う場合は、明示的な `--memory-staging-dir` が**必須**です。メタデータだけを置くステージング領域で、数 GiB のローカル書き込みが知らないうちに発生しないようにするためです。たとえば、ホスト鍵を固定した既存の SFTP 収集コマンドに `--memory --dumpit E:\Tools\Comae-Toolkit --memory-staging-dir E:\RamStage` を追加します。ステージングしたダンプは、VSS やディスクの収集より前に、SFTP へ直接ストリーミング転送されます（`--sftp-no-compression` を指定しない限り gzip で圧縮します。`.zdmp` はすでに圧縮されているため、そのまま送信します）。メタデータのステージングツリーにはコピーしません。リモートのマニフェストは `Early/Memory/Memory.dmp`（または `Memory.zdmp`）を指し、信頼できるサーバーで読み戻して検証するまで、ステータスは **Transferred**、`Verified=false` です。早期にアップロードしたデータは再利用し、2 回送信することはありません。公開に失敗した場合は、元のステージングデータを保持します。最終的な転送記述子は、正常終了時のステージングのクリーンアップより前に公開されます。この記述子の SHA-256 を控えておき、[SFTP による転送](SFTP.md)の説明に従って、信頼できるサーバーで `verify-delivery` を実行してください。

S3 のハイブリッドモードまたはフルリカバリーモードでは、保護された作業領域に、RAM の取得データと対になるページファイルを保持します。解析担当者は、案件全体が届く前に、公開済みの `memory` フェーズを `verify-s3` で確認できます。S3 に直接転送する場合、稼働中のマシンの RAM を取得するには、明示的な `--memory-staging-dir` が必要です。[S3 のモードと復旧](S3.md)を参照してください。

完了して保持された早期取得ディレクトリは、`kumade verify <early-directory>` で個別に検証できます。これは早期取得データのシールされたバイトと、記録された取得結果を検証するものです。収集全体の完了を検証するものではありません。

## 形式の参考資料 { #format-references }

- [Microsoft: 完全メモリダンプ](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/complete-memory-dump)
- [Volatility Foundation: クラッシュダンプのレイヤー](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/layers/crash.py)
- [32 ビットの構造体定義](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/symbols/windows/crash.json)
- [64 ビットの構造体定義](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/symbols/windows/crash64.json)
- [Z2Dmp: 圧縮した `.zdmp` の構造](https://github.com/MagnetForensics/Z2Dmp)

これらの形式のドキュメントは、構造の参考資料として利用しています。Kumade には、ベンダーの実行ファイル、ドライバー、サードパーティーの実装のソースコードは含まれていません。

## 対応するページファイルとあわせて RAM を解析する { #analyze-ram-with-a-matching-pagefile }

[MemProcFS](https://github.com/ufrisk/MemProcFS/wiki/_CommandLine) では、`-pagefile0 <file>` でページファイルを指定できます。使用中の既定のページングファイルが 1 つだけのマシンでは、次のようにします。

```text
MemProcFS -device Memory/Memory.dmp -pagefile0 Memory/Pagefile0.sys
```

MemProcFS は、取得した `Memory/Swapfile.sys` も受け付けます。`-pagefile1 Memory/Swapfile.sys` は、収集元の Windows システムがスワップファイルにインデックス 1 を割り当てていた場合にだけ使ってください。

収集した入力ファイルの特定には、`Pagefiles.json` に記録された元のパスを使います。使用中のファイルが複数ある場合は、`-pagefile1` などを指定する前に、Windows のページングファイルのインデックスを確認してください。ファイル名やドライブの順序だけからインデックスを推測しないでください。A/B 比較を行う場合は、同じ RAM ダンプと解析ツールの設定を使い、ページファイルの引数だけを省いて比較します。ページファイルを使うと、RAM だけでは得られない、ページアウトされたプロセスメモリを復元できることがあります。ただし、プロセスやアラートが増えない場合もあり、すべてのイメージで結果が改善するとは限りません。無関係なページファイルや古いページファイルを使うと、誤解を招くデータが得られる可能性があります。
