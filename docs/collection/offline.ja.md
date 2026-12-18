# オフラインのディレクトリとディスクイメージから収集する { #collect-from-offline-directories }

## ディスクイメージ { #disk-images }

物理 E01 イメージの最初のセグメント、または単一の raw DD ファイルを `--image` で指定します。分割 E01 は元の名前のまますべて同じディレクトリに置きます。Kumade はイメージを読み取り専用で開き、マウントや raw ディスク全体の一時コピーを行わず、カタログに一致するデータを読み出します。

```sh
kumade collect-test --image workstation.E01 -o plan
kumade collect -w --image workstation.E01 --computer HOST01 -o evidence
kumade collect -w --image partition.dd --artifact windows.ntfs.mft --zip mft.zip
```

単一の NTFS パーティションまたは MBR・GPT ディスク内の NTFS ボリュームを対象に、割り当て済みのファイルを収集します。ドライブ文字を特定できた場合や手動で指定した場合は `D` などのフォルダーに、それ以外の場合は `Volume-1` などの番号付きフォルダーに保存します。元のドライブ文字が不明でも、`Plan.json` のバイトオフセットと長さから元のボリュームを識別できます。カタログで指定すれば、`$MFT` や `$Extend/$UsnJrnl:$J` などの NTFS メタデータや名前付きストリームも、存在する場合は収集できます。

イメージをマウントせずに[署名のない EXE ファイルの候補](../commands/collect.md#collect-unsigned-exe-files)を調べるには、`kumade collect-test --image workstation.E01 -u -o plan` を実行します。候補を取得するには `kumade collect -w --image workstation.E01 -u -o evidence` を使います。

保存先にはディレクトリ、ZIP、SFTP、S3 を指定できます。マニフェストには収集したバイト数、SHA-256、取得できた NTFS タイムスタンプを記録します。ファイルの ACL や、カタログで指定していない代替データストリームは対象外です。高エントロピーファイルを探す場合は、ボリュームを読み取り専用でマウントして `-d` で指定します。BitLocker で暗号化されたボリュームと ReFS ボリュームは読み取れません。見つかったボリュームはそれぞれ検出エラーとして記録し、収集結果は `Partial` になります。BitLocker ボリュームには復号済みイメージを使用してください。

パーティションが欠落している場合やイメージが途中で切れている場合は、その範囲を報告し、読み取れる証跡を収集します。論理セクターが 4 KiB の NTFS にも対応します。

### Windows のドライブ文字の特定 { #mapping-windows-drive-letters }

たとえば、NTDS のデータベースが `D:`、ログが `E:` にある場合があります。イメージ内に Windows が 1 つだけある場合、Kumade は必要に応じてハイブのトランザクションログを再生し、`SYSTEM\MountedDevices` を調べます。GPT ではパーティション GUID、MBR ではディスク署名と開始バイトオフセットを照合し、一意に対応するドライブ文字だけを採用します。イメージに含まれないデバイスもレジストリには記録されている場合があります。

まず `collect-test` を実行し、`Sources.csv` でオフセット、`ImageDriveLetter`、`ImageDriveLetterSource` を確認します。`Plan.json` では、各ソースの `Image` にある `DriveLetter` と `DriveLetterSource` が対応します。割り当ての根拠は `MountedDevices` または `Manual` です。特定できないボリュームは番号で表示します。

別の証跡から、読み取れる NTFS ボリュームの 3 番目が `D:` だと確認できた場合は、`--map-drive D=Volume-3` を指定します。番号は 1 から始まり、読み取れないパーティションや NTFS 以外のパーティションは数えません。上書きする前にバイトオフセットを確認してください。他のボリュームも指定するにはオプションを繰り返します。同じ文字やボリュームは重複して指定できません。手動指定は自動判定より優先されます。イメージを対象にした `hunt-persistence` と `sigma-scan` でも使用できます。

1 つのイメージに Windows が 2 つインストールされている場合、それぞれが自分のボリュームを `C:` としていることがあります。`C=Volume-1` を指定すると、Kumade は 1 番目の Windows の IIS と NTDS の設定に従います。2 番目の Windows の設定から 1 番目のボリュームを参照する場合は、ドライブを特定できないため、その旨を検出時の問題として記録します。両方の環境を調べるには、割り当てを切り替えて `collect-test` を個別に実行し、ボリュームのオフセットを比較してください。共有のデータ用パーティションは引き続き手動で指定できます。

```sh
kumade collect-test --image dc.E01 -t csv -o plan
kumade collect-test --image dc.E01 --map-drive D=Volume-3 -o checked
kumade collect -w --image dc.E01 --map-drive D=Volume-3 -o evidence
```

### 圧縮ファイルと再解析ポイント { #compressed-files-and-reparse-points }

DD または E01 イメージ内の NTFS では、再解析ポイントの種類に応じて処理が異なります。

- Windows Overlay Filter（WOF）で圧縮され、同じファイルの `WofCompressedData` にデータがある場合、XPRESS4K、XPRESS8K、XPRESS16K、LZX を必要な範囲だけ展開します。ファイルの収集、ハッシュ計算、設定の検出、`-u` による署名検査には展開後の論理データを使います。無名ストリームだけを読むと、空のスパースファイルに見える場合があります。
- カスタムカタログの `RawPaths` で再解析ポイントの名前付きストリームを指定すると、`_KumadeStreams/` の下に別途保存します。展開後のファイルと元の `WofCompressedData` ストリームを同時に収集できます。
- OneDrive でダウンロード済みのファイルや OneDrive のフォルダーなど、他のプロバイダーのファイルやフォルダーでもデータがすべてボリューム上にある場合は、通常のファイルやフォルダーと同じように読み取ります。プロバイダーは呼び出しません。オンライン専用のファイルにはローカルのデータがないため、収集せずに報告します。
- カタログの収集対象となったアプリ実行エイリアスは、マニフェストに `ImageAppExecLink` と元のパスを記録し、再解析データを `ReparsePoints/<id>.appexeclink.bin` に保存します。論理サイズがゼロでも、保存したメタデータには長さがあります。署名のない EXE の候補からは除外します。
- ジャンクション、シンボリックリンク、マウントポイントはたどりません。収集対象のファイルで未対応のプロバイダー、ボリューム上にないデータ、圧縮データの欠落、展開エラーが見つかった場合は報告し、収集結果が `Partial` になることがあります。リンク先へのアクセスや外部からのデータ取得は行いません。

LZNT1 圧縮ファイルでも、NTFS の初期化済みデータ長を超える範囲は Windows から見える論理データと同じくゼロとして読み取ります。ディスク上の割り当てや圧縮ストリームも調べる場合は、元のディスクイメージを保管してください。

## マウントしたボリューム { #mounted-volumes }


オフラインモードには、マウントした Windows ボリュームのルートを指定します。このディレクトリには、その収集元ボリュームの `Windows`、`Users`、`ProgramData` などのパスが含まれている必要があります。任意の親フォルダーを指定して、イメージが自動で見つかることを期待しないでください。

```powershell
.\kumade.exe collect --no-wizard -d D:\Case\C --computer HOST01 -o E:\Evidence
```

重複しない複数のボリュームルートを指定するには、`--source` / `-d` を繰り返します。選択した収集元の中にある標準以外のプロファイルパスには、`--profile-root` を使います。

```sh
./kumade collect-test -d /cases/HOST01/C --computer HOST01 -o /cases/plans/HOST01
./kumade collect --no-wizard -d /cases/HOST01/C --computer HOST01 -o /cases/collected
# Replace the example directory with the one reported by collect.
./kumade verify /cases/collected/HOST01_2026-11-25_09-00-00
```

Linux では、静的リンクされた `linux-x64-musl` または `linux-aarch64-musl` のリリースパッケージを使います（[Kumade のインストール](../getting-started/index.md)を参照）。証拠のボリュームを読み取り専用でマウントし、そのマウントポイントを `-d` で指定します。`./kumade --help` で [Linux 版のコマンド一覧](../commands/help/kumade-linux.txt)を、`./kumade collect -h` で[オフライン収集のオプション](../commands/help/collect-linux.txt)を確認できます。パーティションをバイト単位でそのままイメージ化するには、収集元をマウントせずに [Linux での forensic-copy](../forensic-copy.md#linux-live-boot) を使います。保存先には別の外部ドライブを使うか、[SFTP 受信サーバーへストリーミング転送](../forensic-copy.md#stream-directly-to-an-analyst-workstation)してください。macOS では、[Apple Silicon 版または Intel 版のパッケージ](../getting-started/index.md#macos-packages)を使います。オフラインモードでは、解析用端末自身の Windows のストアを自動で読み取ったり、その RAM を取得したりすることはありません。稼働中のシステム情報、VSS、稼働中のプロセスに対する YARA スキャンは、オフラインのアーティファクト解析機能ではありません。エントロピーの高いファイルの探索では、オフラインの PE ファイルも調べられます。

収集時に直接 VHDX/E01 に書き出す機能は Windows 向けです。macOS や Linux の受信側では、[検証済みの SFTP 転送データを VHDX に書き出す](../SFTP-Receiver.md#export-a-verified-delivery-to-vhdx)ことも、[E01 に書き出す](../SFTP-Receiver.md#export-a-verified-delivery-to-e01)ことができます。

既存の保存先、収集元と重なる保存先、収集元の中にある保存先は、オフライン収集では拒否されます。元の証拠は変更せず、新しい出力ディレクトリを使ってください。
