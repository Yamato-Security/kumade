# 休止状態ファイルの取得 { #hibernation-file-acquisition }

Kumade は、ディスクの取得時に既定で既存の `hiberfil.sys` を収集します。収集するアーティファクトを絞り込んだ場合にこのファイルを追加するには、**`--hibernation`** を使います。Kumade は保存されているバイトをコピーするだけです。休止状態を有効・無効にしたり、高速スタートアップの設定を変えたり、コンピューターをスリープさせたり、ファイルのサイズを変えたり、新しい休止状態イメージを作成したりすることはありません。

## 収集または計画 { #collect-or-plan }

ライブ取得は、管理者として実行したネイティブの Windows ターミナルから行います。証拠の保存先には、外部ストレージをおすすめします。

```powershell
# Normal disk collection includes hibernation and existing crash dumps:
.\kumade.exe collect -w --volume C: -o E:\Evidence

# Just the hibernation family, without live-system inventory:
.\kumade.exe collect --no-wizard --volume C: --artifact windows.hibernation --no-live-info -o E:\Evidence

# Inspect the scope before copying any payload:
.\kumade.exe collect-test --volume C: --artifact windows.hibernation -o E:\Plans\Hibernation

# An existing hibernation file in an offline Windows volume directory:
.\kumade.exe collect --no-wizard -d D:\Case\C --artifact windows.hibernation -o E:\Evidence
```

`--hibernation` は、通常の既定値または明示的な `--artifact` の範囲に、このファミリーを追加します。範囲の広い収集を 1 つのファイルだけに絞り込むものではありません。独自の `--catalog` を使う場合、このフラグを機能させるには、カタログに `windows.hibernation` を定義しておく必要があります。

ウィザードには、**Hibernation file only (hiberfil.sys)**（休止状態ファイルのみ）という独立した質問があり、推定の論理バイト数と、ファイル・ストリームの数が表示されます。通常のディスク収集の範囲では、既定値は Yes です。`--paging` と `--artifact windows.paging` は、`hiberfil.sys` を含む、ディスク上のメモリ関連の 4 つのファミリーを選択します。このファイルだけを除外するには `--no-hibernation` を使います。`--paging` と組み合わせることもできます。

## 取得と出力 { #acquisition-and-output }

このファイルは通常、Windows の OS ボリュームのルートにあります。Kumade は大文字と小文字を区別せずに名前を照合し、通常の検証付きコピーの手順で取得します。通常の読み取りが拒否された場合は、可能であれば、読み取り専用の NTFS の直接読み取りに切り替えます。直接読み取りには、管理者権限と、読み取り可能で対応形式の NTFS ストリームが必要です。読み取れない収集元は失敗として報告し、空のファイルで代用することはありません。

ディレクトリ出力では、ドライブからの相対パスを保持します（例: `<HOST>_<DATE>/C/hiberfil.sys`）。このファミリーは、NTFS 形式の VHDX、圧縮 E01、SFTP、S3 への転送でも、同じ取得処理を使います。出力のメタデータには、収集元、取得方法、バイト数、タイムスタンプ、SHA-256、結果が含まれます。`Manifest.csv` / `Manifest.jsonl`、`Coverage.csv`、エラーを確認してから、出力を検証してください。リモートでの読み戻しには、SFTP 受信サーバーまたは解析担当者の [`verify-s3`](S3.md) を使います。

## 解釈と制約 { #interpretation-and-limitations }

- 休止状態ファイルは過去に保存された状態であり、稼働中の RAM を取得したものではありません。その状態が保存された後に、データが変化したり、使えなくなったりしている可能性があります。
- **フル**の休止状態ファイルは休止状態のために使われ、ユーザーとカーネルの状態を含むことがあります。**縮小**版のファイルは高速スタートアップのために使われ、ユーザーセッションのログオフ後にカーネルの状態を保存します。すべてのファイルにユーザープロセスのメモリが含まれているとは限りません。また、割り当てられたサイズのすべてが、意味のある保存済みメモリだとは考えないでください。
- Kumade は、ファイルを見つけたときの状態のまま保存します。展開したり、サイズから種類を推測したり、特定のメモリ解析ツールで解析できることを保証したりはしません。
- **VSS は `hiberfil.sys` を除外します。`--create-vss-snapshot` を指定しない実行で収集してください。** スナップショットからの取得では、除外されたファイルのために、黙って稼働中のボリュームに切り替えることはありません。スナップショットにないからといって、稼働中のマシンにもないとは限りません。
- ファイルがない場合や失敗した場合の報告を確認してください。休止状態に対応していないシステムもあり、休止状態を無効にするとファイルが削除されることがあります。Kumade は、証拠を得るためにその設定を変更することはありません。

[Microsoft: 電源の状態と休止状態ファイルの種類](https://learn.microsoft.com/en-us/windows/win32/power/system-power-states) ·
[Microsoft: 休止状態ファイルの場所と動作](https://learn.microsoft.com/en-us/troubleshoot/windows-client/setup-upgrade-and-drivers/disable-and-re-enable-hibernation) ·
[稼働中の RAM と対になるページファイル](memory-acquisition.md) ·
[VSS による取得](vss.md)
