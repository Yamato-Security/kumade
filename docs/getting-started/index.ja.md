# Kumade のインストール { #install-kumade }

## リリースパッケージのダウンロード { #download-a-release-package }

この手順は **Kumade v1.0.0 — 初回リリース** を対象としています。[GitHub のリリースページ](https://github.com/Yamato-Security/kumade/releases)で、対応するバージョンを探してください。公開前のビルドを使う場合は、成功した [Release packages ワークフローの実行結果](https://github.com/Yamato-Security/kumade/actions/workflows/release.yml)から使用するプラットフォーム用のアーティファクトをダウンロードし、`kumade --version` でバージョンを確認してください。

| コンピューター | パッケージ名 |
|---|---|
| 64 ビットの Intel／AMD 版 Windows | `win-x64` |
| ARM64 版 Windows | `win-aarch64` |
| 32 ビット版 Windows | `win-x86` |
| 64 ビットの Intel／AMD 版 Linux | `linux-x64-musl` |
| ARM64 版 Linux | `linux-aarch64-musl` |

各プラットフォームには、単体の実行ファイル（Windows では `.exe`）と、その実行ファイルだけを含む ZIP があります。`LICENSES.txt` は別のリリースアセットとして提供しています。収集対象のコンピューターのアーキテクチャに合ったものを選んでください。ネイティブの 32 ビット環境でのライブ取得と古いバージョンの Windows は、パッケージのビルドに成功していても、さらにテストが必要です。

オプション：ダウンロードしたファイルを `SHA256SUMS.txt` の該当する行と照合します。

```powershell
Get-FileHash .\kumade-1.0.0-win-x64.exe -Algorithm SHA256
```

このサイトの例に合わせて、実行ファイルの名前を `kumade.exe` に変更してください。収集ツール本体には、Python や .NET ランタイムのインストールは不要です。オプションの RAM 取得ツールは別途必要です。[RAM の取得の準備](../memory-acquisition.md)に従ってください。

### Linux 版パッケージ { #linux-packages }

Linux 版の実行ファイルは musl で静的リンクしているため、ライブラリをインストールせずにどのディストリビューションでも動作します。[マウントした Windows ボリュームからの収集](../collection/offline.md)、[マウントしていないパーティションのイメージ取得](../forensic-copy.md#linux-live-boot)、収集結果の検証、[SFTP 受信サーバー](../commands/receive-sftp.md)、S3 の検証に使えます。稼働中の Windows からの取得、NTFS の直接読み取りによるアーティファクトへのアクセス、VSS、VHDX／E01 出力には Windows が必要です。

```sh
sha256sum kumade-1.0.0-linux-x64-musl
chmod +x kumade-1.0.0-linux-x64-musl
mv kumade-1.0.0-linux-x64-musl kumade
./kumade --version
```

## 収集の前にバイナリを確認する { #check-the-binary-before-collecting }

ライブ取得や NTFS の直接読み取りを行うには、PowerShell を管理者として実行します。

```powershell
.\kumade.exe --version
.\kumade.exe check-support
.\kumade.exe collect --help
```

続いて、[最初の収集](first-collection.md)に進んでください。
