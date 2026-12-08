# ZIP アーカイブ { #zip-archive }

収集を 1 つのファイルで受け渡すには、ZIP を使います。アーカイブには、ホスト名と UTC の開始時刻を名前にしたフォルダーが 1 つ含まれます。その下に、`C/`、`D/` などの収集元のフォルダーが、マニフェストやレポートと並んで配置されます。

```powershell
# Create HOSTNAME_YYYY-MM-DD_HH-MM-SS.zip under E:\Evidence
.\kumade.exe collect --no-wizard --zip E:\Evidence

# Choose a filename
.\kumade.exe collect --no-wizard --zip E:\Evidence\case-017.zip
```

値を付けずに `--zip` を指定すると、実行ファイルと同じ場所にある `Kumade-Results` を使います。十分な空き容量のある外部の証拠用の保存先を選んでください。Kumade は既存のアーカイブを置き換えません。Deflate 圧縮と ZIP64 により、大きなメンバー、大きなアーカイブのオフセット、多数のエントリーに対応します。ZIP64 に対応した展開ツールと、最大のファイルを格納できるファイルシステムの保存先を使ってください。

## 取得と検証 { #acquisition-and-verification }

Kumade は、通常のディスク上のファイルと NTFS の RAW ストリームを、1 メンバーずつ保存先のアーカイブにストリーミングします。収集元のドライブとスナップショットのパスは、マニフェストに別に記録されます。収集元の変更、失敗、見つからないアーティファクトは、通常の収集と同じように記録されます。収集元の読み取りが途中で止まった場合、Kumade はその読み取りで得たバイトを `NAME.OBSERVATIONID.partial` として残します。この接尾辞によってファイル名がファイルシステムの上限を超える場合は、`_KumadePartial/` の下に置きます。正確な場所は `RelativeOutputPath` に記録されます。ZIP ヘッダーを置き換える間、Kumade はそのメンバーの圧縮済みの先頭部分 1 つ分の一時領域を、保存先に使います。マニフェストには、収集元のエラー、`Failed` のステータス、バイト数、残した先頭部分の SHA-256 が記録されます。

生成するレポートや、DumpIt など実ファイルを必要とするプロバイダーには、引き続きステージング用の領域が必要です。これらのオプションを有効にする場合は、アーカイブに加えて、ステージングする RAM とそれに対応するページングファイルの容量も見込んでください。最終処理が中断または失敗した場合は、Kumade が表示する一時作業領域のパスを確認してください。作業領域には、検証の前に、ディスクから取得した個々の結果が `ZipPending.jsonl` に記録されます。`.zip.partial` で終わるファイルには、セントラルディレクトリがないことがあります。

Kumade は、マニフェストをシールする前に、アーカイブしたディスクのペイロードを読み戻します。その後、完成した ZIP を開き直してメンバーを展開し、サイズと SHA-256 ハッシュを収集の記録と照合してから、指定したファイル名で公開します。検証済みのアーカイブでも、収集が部分的な場合があります。`Summary.json`、`Errors.csv`、`DiscoveryIssues.csv` を確認してください。

輸送した後に別のコピーを検証するには、新しいディレクトリに展開し、展開したホストのフォルダーを `verify` に指定します。

```powershell
Expand-Archive -LiteralPath E:\Evidence\case-017.zip -DestinationPath E:\Restored
.\kumade.exe verify E:\Restored\HOST01_2026-12-05_09-00-00
```

## Windows の元のメタデータ { #original-windows-metadata }

収集元での観測結果には、`Manifest.jsonl` または `Manifest.csv` にある UTC のタイムスタンプとファイルの識別情報を使ってください。Windows では、`NTFS-Metadata.jsonl` と `NTFS-Metadata.csv` に、取得できた追加の収集元メタデータと、取得時の制限が記録されます。検出された名前付きストリームは、`_KumadeStreams/` の下に別のメンバーとして格納されます。展開ツールは通常のファイルを作成し、タイムスタンプとアクセス許可は独自の方法で扱います。ZIP の更新タイムスタンプは精度が限られています。

利用できる場合は、収集した `$MFT` を使って NTFS の元のタイムスタンプ属性を調べてください。取得したメタデータと名前付きストリームを、再構成した NTFS ボリューム上で調べるには、[VHDX](../vhdx-output.md) または [E01](../e01-output.md) を選んでください。
