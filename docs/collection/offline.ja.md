# オフラインのディレクトリとディスクイメージから収集する { #collect-from-offline-directories }

## ディスクイメージ { #disk-images }

物理 E01 イメージの最初のセグメント、または単一の raw DD ファイルを `--image` で指定します。分割 E01 は元の名前のまますべて同じディレクトリに置きます。Kumade はイメージを読み取り専用で開き、マウントや raw ディスク全体の一時コピーを行わず、カタログに一致するデータを読み出します。

```sh
kumade collect-test --image workstation.E01 -o plan
kumade collect -w --image workstation.E01 --computer HOST01 -o evidence
kumade collect -w --image partition.dd --artifact windows.ntfs.mft --zip mft.zip
```

単一の NTFS パーティションまたは MBR・GPT ディスク内の NTFS ボリュームを対象に、割り当て済みのファイルを収集します。ボリュームごとに `Volume-1` などのフォルダーが作られます。元のドライブ文字が不明でも、`Plan.json` のバイトオフセットと長さから元のボリュームを識別できます。カタログで指定すれば、`$MFT` や `$Extend/$UsnJrnl:$J` などの NTFS メタデータや名前付きストリームも、存在する場合は収集できます。

イメージをマウントせずに[署名のない EXE ファイルの候補](../commands/collect.md#collect-unsigned-exe-files)を調べるには、`kumade collect-test --image workstation.E01 -u -o plan` を実行します。候補を取得するには `kumade collect -w --image workstation.E01 -u -o evidence` を使います。

保存先にはディレクトリ、ZIP、SFTP、S3 を指定できます。マニフェストには収集したバイト数、SHA-256、取得できた NTFS タイムスタンプを記録します。ファイルの ACL や、カタログで指定していない代替データストリームは対象外です。高エントロピーファイルを探す場合は、ボリュームを読み取り専用でマウントして `-d` で指定します。BitLocker で暗号化されたボリュームと ReFS ボリュームは読み取れません。見つかったボリュームはそれぞれ検出エラーとして記録し、収集結果は `Partial` になります。BitLocker ボリュームには復号済みイメージを使用してください。

パーティションが欠落している場合やイメージが途中で切れている場合は、その範囲を報告し、読み取れる証跡を収集します。論理セクターが 4 KiB の NTFS にも対応します。収集対象のファイルが再解析ポイントの場合、計画に `Unsupported` と記録し、収集結果を `Partial` とします。ディレクトリのジャンクションはスキップし、リンク先はたどりません。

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
