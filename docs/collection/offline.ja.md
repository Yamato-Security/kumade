# オフラインのディレクトリから収集する { #collect-from-offline-directories }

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

Kumade は現在、VHDX/E01 を**入力**として扱う CLI を提供していません。適切な読み取り専用のフォレンジック手順でイメージをマウントまたはエクスポートし、そのボリュームルートを指定してください。収集時に直接 VHDX/E01 に書き出す機能は Windows 向けです。macOS や Linux の受信側では、[検証済みの SFTP 転送データを VHDX に書き出す](../SFTP-Receiver.md#export-a-verified-delivery-to-vhdx)ことも、[E01 に書き出す](../SFTP-Receiver.md#export-a-verified-delivery-to-e01)ことができます。

既存の保存先、収集元と重なる保存先、収集元の中にある保存先は、オフライン収集では拒否されます。元の証拠は変更せず、新しい出力ディレクトリを使ってください。
