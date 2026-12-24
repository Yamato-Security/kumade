# Kumade のインストール { #install-kumade }

## リリースパッケージのダウンロード { #download-a-release-package }

ダウンロード例には **Kumade v1.2.0 — 冬リリース** を使います。本ガイドには開発版の機能も含まれます。[GitHub のリリースページ](https://github.com/Yamato-Security/kumade/releases)で、対応するバージョンを探してください。公開前のビルドを使う場合は、成功した [Release packages ワークフローの実行結果](https://github.com/Yamato-Security/kumade/actions/workflows/release.yml)から使用するプラットフォーム用のアーティファクトをダウンロードし、`kumade --version` でバージョンを確認してください。

**v1.2.0 から移行する場合**　v1.2.0 の `-H` は過去の VSS スナップショットを指定します。このビルドでは `-H` が HTML レポートの出力、`-s` が過去のスナップショットの指定です。既存のスクリプトでは `--vss-snapshots` を使用してください。HTML レポートを使う前に、`kumade collect --help` に `--html-summary` があることを確認してください。

| コンピューター | パッケージ名 |
|---|---|
| 64 ビットの Intel／AMD 版 Windows | `win-x64` |
| 64 ビット版 Windows 7 SP1、8.1、Server 2008 R2、2012 R2 | `win-x64-legacy` |
| ARM64 版 Windows | `win-aarch64` |
| 32 ビット版 Windows | `win-x86` |
| 32 ビット版 Windows 7 SP1、8.1 | `win-x86-legacy` |
| 64 ビットの Intel／AMD 版 Linux | `linux-x64-musl` |
| ARM64 版 Linux | `linux-aarch64-musl` |
| Apple Silicon の Mac | `macos-aarch64` |
| Intel の Mac | `macos-x64` |

各プラットフォームには、単体の実行ファイル（Windows では `.exe`）と、その実行ファイルだけを含む ZIP があります。`LICENSES.txt` は別のリリースアセットとして提供しています。Kumade を実行するコンピューターのアーキテクチャに合ったものを選んでください。`win-x64`、`win-aarch64`、`win-x86` の各パッケージには、Windows 10 または Windows Server 2016 以降が必要です。ネイティブの 32 ビット環境でのライブ取得は、パッケージのビルドに成功していても、さらにテストが必要です。

オプション：ダウンロードしたファイルを `SHA256SUMS.txt` の該当する行と照合します。

```powershell
Get-FileHash .\kumade-1.2.0-win-x64.exe -Algorithm SHA256
```

このサイトの例に合わせて、実行ファイルの名前を `kumade.exe` に変更してください。収集ツール本体には、Python や .NET ランタイムのインストールは不要です。オプションの RAM 取得ツールは別途必要です。[RAM の取得の準備](../memory-acquisition.md)に従ってください。

### 古いバージョンの Windows { #older-windows-versions }

64 ビット版 Windows 7 では `win-x64-legacy` を使ってください。検証した仮想マシンでは、WOW64 で動かした x86 版はネイティブの Windows イベントログ、レジストリハイブ、スケジュールタスクを見落としました。プロセスメモリのスキャンと VSS にもネイティブ版が必要です。リモートで収集する前に、[Windows 7 での検証結果](../testing.md#windows-7-live-validation)を確認してください。

PowerShell で `Get-FileHash` を使えない場合は、次のコマンドで SHA-256 を計算し、`SHA256SUMS.txt` の該当する値と一致することを確認してから Kumade を実行してください。

```powershell
certutil.exe -hashfile .\kumade-1.2.0-win-x64-legacy.exe SHA256
```

Rust の標準の Windows 向けターゲットには Windows 10 が必要なため、Kumade は同じソースコードから Rust の Windows 7 向けターゲットで `win-x64-legacy` と `win-x86-legacy` の各パッケージをビルドしています。対応対象は Windows 7 SP1、Windows 8.1、Windows Server 2008 R2、Windows Server 2012 R2 です。Windows は存在しない関数をインポートするプログラムを起動しないため、Windows 7 での動作を確認していない Windows の関数をどちらかの実行ファイルがインポートしている場合、リリースのビルドは失敗します。

- VHDX と E01 への出力には Windows 8 または Windows Server 2012 が必要です。Windows 7 と Server 2008 R2 でこれらを選ぶと、Kumade は何も収集せずに停止します。代わりにディレクトリ、ZIP、SFTP、S3 への出力を使ってください。
- 稼働中のシステム情報の取得には Windows PowerShell 3.0 以降が必要です。Windows 8.1 と Server 2012 R2 には 4.0 が含まれています。標準の PowerShell 2.0 を使っている場合は、調査対象のソフトウェアを変更せず、`collect` に `-L`（`--no-live-info`）を付けてシステム情報の取得を省略してください。
- 旧バージョンの Windows 向けの Kumade は、収集ごとに 1 回だけ PowerShell のバージョンを確認します。確認には `collect --live-info-timeout` または `live-info --timeout` で指定した制限時間を適用します。バージョンが古い場合や確認に失敗した場合は、各データセットの取得をスキップし、原因を `LiveInfo/Manifest.csv` に記録します。`collect` はディスクからの収集を続けます。
- 収集対象のコンピューター上の SMB 共有を出力先にする場合、Kumade は収集元と出力先のボリュームを比較します。デフォルトでは、別のボリュームであることを確認できない場合は書き込み前に停止します。別のドライブをドライブ文字で指定するか、別のコンピューターの共有を選んでください。
- PowerShell が新しくても、ネットワーク、SMB、スケジュールタスク、ストレージ、ファイアウォール、Defender の各データセットには、Windows 8 と Windows Server 2012 以降のコマンドレットが必要です。コマンドレットがない場合は未対応として報告します。
- どちらのパッケージも Windows Server 2025 での自動テストに合格しています。32 ビット版 Windows、Windows 8.1、Server 2008 R2、Server 2012 R2 では、稼働中の環境での検証がまだ必要です。
- Windows Vista 以前には対応していません。

### Linux 版パッケージ { #linux-packages }

Linux 版の実行ファイルは musl で静的リンクしているため、ライブラリをインストールせずにどのディストリビューションでも動作します。[E01、DD イメージ、マウントした Windows ボリュームからの収集](../collection/offline.md)、[マウントしていないパーティションのイメージ取得](../forensic-copy.md#linux-live-boot)、収集結果の検証、[SFTP 受信サーバー](../commands/receive-sftp.md)、S3 の検証に使えます。稼働中の Windows からの取得、稼働中の Windows ボリュームの NTFS 直接読み取り、VSS、VHDX／E01 への直接の収集には Windows が必要です。Linux の受信側では、[検証済みの SFTP 転送データを VHDX に書き出す](../SFTP-Receiver.md#export-a-verified-delivery-to-vhdx)ことも、[E01 に書き出す](../SFTP-Receiver.md#export-a-verified-delivery-to-e01)ことができます。

```sh
sha256sum kumade-1.2.0-linux-x64-musl
chmod +x kumade-1.2.0-linux-x64-musl
mv kumade-1.2.0-linux-x64-musl kumade
./kumade --version
```

### macOS 版パッケージ { #macos-packages }

実行権限を保つため、お使いの Mac 用の ZIP をダウンロードして展開してください。たとえば、Apple Silicon では次のようにします。

```sh
unzip kumade-1.2.0-macos-aarch64.zip
./kumade-1.2.0-macos-aarch64 --version
```

単体の実行ファイルをダウンロードした場合は、先に `chmod +x` を実行してください。`SHA256SUMS.txt` とハッシュを照合するには、`shasum -a 256 <filename>` を使います。Mac では、[SFTP で証拠を受信して検証](../SFTP-Receiver.md)したり、[E01、DD イメージ、マウントした Windows ボリュームから収集](../collection/offline.md)したりできます。

## 収集の前にバイナリを確認する { #check-the-binary-before-collecting }

ライブ取得や NTFS の直接読み取りを行うには、PowerShell を管理者として実行します。

```powershell
.\kumade.exe --version
.\kumade.exe check-support
.\kumade.exe collect --help
```

続いて、[最初の収集](first-collection.md)に進んでください。
