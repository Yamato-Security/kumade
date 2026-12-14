# Kumade のインストール { #install-kumade }

## リリースパッケージのダウンロード { #download-a-release-package }

この手順は **Kumade v1.0.0 — 正式リリース** を対象としています。[GitHub のリリースページ](https://github.com/Yamato-Security/kumade/releases)で、対応するバージョンを探してください。公開前のビルドを使う場合は、成功した [Release packages ワークフローの実行結果](https://github.com/Yamato-Security/kumade/actions/workflows/release.yml)から使用するプラットフォーム用のアーティファクトをダウンロードし、`kumade --version` でバージョンを確認してください。

| コンピューター | パッケージ名 |
|---|---|
| 64 ビットの Intel／AMD 版 Windows | `win-x64` |
| 64 ビット版 Windows 8.1、Windows Server 2012 R2 | `win-x64-2012r2` |
| ARM64 版 Windows | `win-aarch64` |
| 32 ビット版 Windows | `win-x86` |
| 64 ビットの Intel／AMD 版 Linux | `linux-x64-musl` |
| ARM64 版 Linux | `linux-aarch64-musl` |
| Apple Silicon の Mac | `macos-aarch64` |
| Intel の Mac | `macos-x64` |

各プラットフォームには、単体の実行ファイル（Windows では `.exe`）と、その実行ファイルだけを含む ZIP があります。`LICENSES.txt` は別のリリースアセットとして提供しています。Kumade を実行するコンピューターのアーキテクチャに合ったものを選んでください。`win-x64`、`win-aarch64`、`win-x86` の各パッケージには、Windows 10 または Windows Server 2016 以降が必要です。ネイティブの 32 ビット環境でのライブ取得は、パッケージのビルドに成功していても、さらにテストが必要です。

オプション：ダウンロードしたファイルを `SHA256SUMS.txt` の該当する行と照合します。

```powershell
Get-FileHash .\kumade-1.0.0-win-x64.exe -Algorithm SHA256
```

このサイトの例に合わせて、実行ファイルの名前を `kumade.exe` に変更してください。収集ツール本体には、Python や .NET ランタイムのインストールは不要です。オプションの RAM 取得ツールは別途必要です。[RAM の取得の準備](../memory-acquisition.md)に従ってください。

### Windows 8.1 と Server 2012 R2 { #windows-81-and-server-2012-r2 }

Rust の標準の Windows 向けターゲットには Windows 10 が必要なため、Kumade は同じソースコードから Rust の Windows 7 向けターゲットで `win-x64-2012r2` パッケージをビルドしています。Windows は存在しない関数をインポートするプログラムを起動しないため、Windows 8.1 での動作を確認していない Windows の関数を実行ファイルがインポートしている場合、リリースのビルドは失敗します。

- 64 ビット版 Windows 専用です。32 ビット版 Windows 8.1 用のパッケージはありません。
- 稼働中のシステム情報の取得には Windows PowerShell 3.0 以降が必要です。Windows 8.1 と Server 2012 R2 には 4.0 が含まれています。Server 2012 R2 の Defender 関連のデータセットのように、必要なコマンドレットがない場合は未対応として報告します。
- このパッケージは Windows Server 2025 で Kumade のテストに合格していますが、稼働中の Windows 8.1 や Server 2012 R2 ではまだテストしていません。
- Windows 7 と Server 2008 R2 には対応していません。VHDX と E01 への出力には Windows 8 が、稼働中のシステム情報の取得に使うコマンドレットの多くには Windows 8 または Server 2012 が必要です。

### Linux 版パッケージ { #linux-packages }

Linux 版の実行ファイルは musl で静的リンクしているため、ライブラリをインストールせずにどのディストリビューションでも動作します。[E01、DD イメージ、マウントした Windows ボリュームからの収集](../collection/offline.md)、[マウントしていないパーティションのイメージ取得](../forensic-copy.md#linux-live-boot)、収集結果の検証、[SFTP 受信サーバー](../commands/receive-sftp.md)、S3 の検証に使えます。稼働中の Windows からの取得、稼働中の Windows ボリュームの NTFS 直接読み取り、VSS、VHDX／E01 への直接の収集には Windows が必要です。Linux の受信側では、[検証済みの SFTP 転送データを VHDX に書き出す](../SFTP-Receiver.md#export-a-verified-delivery-to-vhdx)ことも、[E01 に書き出す](../SFTP-Receiver.md#export-a-verified-delivery-to-e01)ことができます。

```sh
sha256sum kumade-1.0.0-linux-x64-musl
chmod +x kumade-1.0.0-linux-x64-musl
mv kumade-1.0.0-linux-x64-musl kumade
./kumade --version
```

### macOS 版パッケージ { #macos-packages }

実行権限を保つため、お使いの Mac 用の ZIP をダウンロードして展開してください。たとえば、Apple Silicon では次のようにします。

```sh
unzip kumade-1.0.0-macos-aarch64.zip
./kumade-1.0.0-macos-aarch64 --version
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
