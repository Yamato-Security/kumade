# ZIP アーカイブ { #zip-archive }

収集を 1 つのファイルで受け渡すには、ZIP を使います。通常のファイル収集では、アーカイブにホスト名と UTC の開始時刻を名前にしたフォルダーが 1 つ含まれます。その下に、`C/`、`D/` などの収集元のフォルダーが、マニフェストやレポートと並んで配置されます。

```powershell
# Create HOSTNAME_YYYY-MM-DD_HH-MM-SS.zip under E:\Evidence
.\kumade.exe collect --no-wizard --zip E:\Evidence

# Choose a filename
.\kumade.exe collect --no-wizard --zip E:\Evidence\case-017.zip
```

値を付けずに `--zip` を指定すると、実行ファイルと同じ場所にある `Kumade-Results` を使います。十分な空き容量のある外部の証拠用の保存先を選んでください。Kumade は既存のアーカイブを置き換えません。Deflate 圧縮と ZIP64 により、大きなメンバー、大きなアーカイブのオフセット、多数のエントリーに対応します。ZIP64 に対応した展開ツールと、最大のファイルを格納できるファイルシステムの保存先を使ってください。

## 耐量子暗号による ZIP の暗号化 { #post-quantum-encryption }

`--zip` と一緒に `-Z` または `--zip-recipient` を指定すると、ファイル名、マニフェスト、レポートを含む ZIP 全体が暗号化されます。ML-KEM-768 と X25519 を組み合わせたハイブリッド方式の公開鍵を 1 つ指定します。既定では ZIP は暗号化されません。

**1. 分析用の端末で鍵を作成します。** 信頼できる暗号化済みの作業ディレクトリで [`create-encryption-keys`](../commands/create-encryption-keys.md) を実行します。鍵の作成、暗号化、復号はすべて Kumade だけで行えます。ファイル形式は [age](https://github.com/FiloSottile/age) 1.4 と互換性があります。

```powershell
.\kumade.exe create-encryption-keys -o .\keys
```

`keys` には新しいディレクトリを指定します。Kumade は保存した鍵の組み合わせが正しいことを確認し、公開鍵のフィンガープリントを表示します。**収集用のメディアには `encryption-key.pub` だけをコピーしてください。** 収集時に表示されるフィンガープリントと一致することを確認してください。

`private-encryption-key` とそのバックアップは分析側で厳重に保管してください。秘密鍵ファイル自体は暗号化されていません。このファイルを入手した人はアーカイブを復号できます。すべてのコピーを紛失すると復号できなくなります。Windows では NTFS を使ってください。exFAT などアクセス権を保持できないボリュームでは鍵を作成できません。

**2. 調査対象の端末で収集します。** 暗号化は Kumade が行います。パスワード、秘密鍵、追加の実行ファイルは不要です。

```powershell
.\kumade.exe collect -w --zip E:\Evidence\case-017.zip -Z .\encryption-key.pub
```

出力ファイル名は `case-017.zip.age` です。この名前を直接指定することも、保存先のディレクトリを指定することもできます。暗号化後のファイル名とサイズは外部から見えます。ホスト名や収集時刻を伏せたい場合は、案件番号などをファイル名に指定してください。

公開鍵には `age1pq1…` で始まる文字列、または公開鍵を 1 つ記載した 8 KiB 以下の UTF-8 ファイルを指定します。空行と `#` で始まるコメント行も使用できます。無人実行時にファイルが見つからない場合や、秘密鍵または従来の X25519 公開鍵を指定した場合は処理を中止します。表示される SHA-256 フィンガープリントは末尾の改行を除いた公開鍵の文字列から計算します。[収集ウィザード](../collection-wizard.md)でも暗号化を選択できます。[カスタムショートカット](../commands/custom-collector.md)には公開鍵そのものが保存されます。

**3. 分析用の端末で復号します。** アクセスを制限した作業ディレクトリで [`decrypt`](../commands/decrypt.md) を実行します。秘密鍵ファイルのパスと、平文の ZIP を保存する新しいファイル名を指定してください。Kumade は認証タグを検証し、ZIP のディレクトリ情報を読み取れることを確認してからファイル名を確定します。元の暗号化ファイルは変更しません。復号に成功したら ZIP を展開します。最後のコマンドでは実際のホストフォルダー名を指定してください。

```powershell
.\kumade.exe decrypt -f E:\Evidence\case-017.zip.age -k .\keys\private-encryption-key -o .\case-017.zip
Expand-Archive -LiteralPath .\case-017.zip -DestinationPath .\Restored
.\kumade.exe verify .\Restored\HOST01_2026-12-05_09-00-00
```

収集時は Kumade が ZIP を生成しながら age 形式で暗号化し、出力を確定する前にメモリ上の一時鍵で読み戻して検証します。平文の ZIP 全体をディスクに書き出すことはありません。通常のファイル収集では、読み取りが途中で失敗した場合にも正しいファイル名を付けられるよう、圧縮後のデータを 1 ファイルずつ一時保存します。1 MiB を超えると保存先に暗号化して書き出すため、圧縮後の最大ファイルに相当する空き容量を追加で確保してください。

**作業領域も保護してください。** 復号中は出力先と同じ親フォルダーにアクセスを制限した一時ディレクトリを作り、平文の ZIP を書き込みます。異常終了すると一時データが残る場合があります。 一時レポート、復旧用の記録、DumpIt などが作成するファイルには平文が含まれる場合があり、処理に失敗すると残ることがあります。暗号化された保存先を使用し、別の一時保存先を指定した場合はそちらも保護してください。`.zip.age.partial` ファイルは不完全な場合があります。暗号化だけでは証拠の収集者を証明できません。

## イメージを ZIP にまとめる { #packaging-images }

Windows では管理者としてシェルを開き、イメージ形式を 1 つ選びます。ファイル名または保存先のフォルダーは 1 回だけ指定してください。通常の ZIP を作るには `--zip`（`-z`）を、暗号化するには `--zip-recipient`（`-Z`）と公開鍵を指定します。どちらのイメージ形式でも `-Z` を指定すると `--zip` も有効になります。両方とも省略すると、イメージをそのまま保存します。

```powershell
.\kumade.exe collect -w --vhdx E:\Evidence\case-017.vhdx --zip
.\kumade.exe collect -w --vhdx E:\Evidence\case-018.vhdx -Z .\encryption-key.pub
.\kumade.exe collect -w --e01 E:\Evidence\case-019.E01 --zip
.\kumade.exe collect -w --e01 E:\Evidence\case-020.E01 -Z .\encryption-key.pub
```

| 出力ファイル | 展開後の内容 |
|---|---|
| `case-017.vhdx.zip` | Deflate で圧縮した VHDX が 1 つ |
| `case-018.vhdx.zip.age` | 復号して展開すると VHDX が 1 つ |
| `case-019.E01.zip` | E01 の全セグメントと `case-019.E01.json` |
| `case-020.E01.zip.age` | 復号して展開すると全セグメントとレポート |

ウィザードと `custom-collector` では、選んだイメージを ZIP にまとめるかどうかを確認し、次に暗号化するかどうかを尋ねます。既定の回答はどちらも No です。フォルダーを指定すると、通常どおりホスト名と UTC の収集開始時刻がイメージ名に使われます。暗号化後も外側のファイル名は見えます。

**NTFS のドライブを使用してください。** ZIP にまとめない `--vhdx` と `--e01` の出力は、exFAT でフォーマットした USB ドライブにも保存できます。イメージを ZIP にまとめる場合は、保存先のドライブを NTFS でフォーマットしてください。exFAT や FAT32 などアクセス権を保持できないドライブでは、暗号化しない ZIP であっても、Kumade は収集を始める前に処理を中止します。

**VHDX の場合は 2 倍の空き容量が必要です。** Kumade は ZIP の書き込みと検証が終わるまで、完成した VHDX を残します。そのため VHDX を ZIP にまとめるには、収集サイズの 2 倍以上の空き容量に加えて、`--reserve-mib` で指定した予備の容量が必要です。E01 の場合は ZIP を書き込む前に一時的な NTFS ディスクを削除するため、その領域を ZIP に使えます。

**一時保存先も保護してください。** BitLocker で保護した NTFS ドライブなど、アクセス権を保持できる暗号化済みのローカルボリュームを使用します。Kumade はアーカイブと同じ場所にアクセスを制限した一時フォルダーを作り、そこに暗号化前のイメージを作成します。イメージの完成後は age で逐次暗号化するため、平文の ZIP や暗号化アーカイブの複製は作りません。処理が中断したり失敗したりすると、平文のデータが残る場合があります。ドライブを引き渡す前に、Kumade が表示したパスを確認してください。

圧縮済みの E01 セグメントは再圧縮せずに格納します。Kumade は各セグメントの SHA-256 を E01 作成時の値と照合し、ZIP 内の全ファイルを読み戻して検証してからアーカイブを確定します。収集が一部しか完了しなかった場合も、元の収集状態が維持されます。

**イメージを開く手順。** 暗号化した場合は、まず分析用の端末で次のコマンドを実行します。

```powershell
.\kumade.exe decrypt -f E:\Evidence\case-020.E01.zip.age -k .\keys\private-encryption-key -o .\case-020.zip
```

ZIP64 対応のツールで ZIP 全体を展開します。VHDX は読み取り専用で開いてください。E01 は全セグメントを同じフォルダーに置き、最初のセグメントを開きます。ローカルで収集したトリアージデータの場合は、マウントした NTFS ボリューム内のホストフォルダーに対して `kumade verify` を実行します。SFTP 経由のデータについては[受信側の手順](../SFTP-Receiver.md#package-a-receiver-image)を参照してください。

## 分割アーカイブ { #split-archives }

`--zip-split-mib` を指定すると、指定した MiB 以下の番号付きファイルに分けてアーカイブを保存します。FAT32 のドライブ、アップロードのサイズ制限、リムーバブルメディアに合わせる場合に使います。通常の ZIP、暗号化した ZIP、イメージの ZIP のいずれにも使えます。`--vhdx` または `--e01` と一緒に指定すると、`--zip` も有効になります。

```powershell
.\kumade.exe collect -w --zip E:\Evidence\case-021.zip --zip-split-mib 1024
.\kumade.exe collect -w --zip E:\Evidence\case-022.zip -Z .\encryption-key.pub --zip-split-mib 1024
.\kumade.exe collect -w --vhdx E:\Evidence\case-023.vhdx --zip-split-mib 4095
```

| 出力ファイル | 内容 |
|---|---|
| `case-021.zip.001`、`case-021.zip.002`、… | 1 つの ZIP を 1,024 MiB ごとに分割したもの |
| `case-022.zip.age.001`、`case-022.zip.age.002`、… | 暗号化したアーカイブを 1,024 MiB ごとに分割したもの |
| `case-023.vhdx.zip.001`、`case-023.vhdx.zip.002`、… | VHDX の ZIP を 4,095 MiB ごとに分割したもの |

最後のファイル以外は、すべて指定したサイズちょうどになります。Kumade は分割したファイルを直接書き込むため、収集中も保存先のファイルが上限を超えることはありません。保存を確定する前にすべてのファイルを読み戻して検証し、既存のファイルは上書きしません。同じ名前の分割ファイルが残っている場合、新しい収集は開始しません。FAT32 では 1 ファイルの上限が 4 GiB から 1 バイトを引いたサイズのため、`4095` 以下を指定してください。イメージの ZIP には引き続き NTFS のドライブが必要です。

**分割したアーカイブを開く手順。** すべてのファイルを同じフォルダーに置きます。7-Zip では `case-021.zip.001` をそのまま開けます。他のツールで扱うには、番号順に連結して通常の ZIP にします。

```powershell
cmd /c copy /b case-021.zip.001 + case-021.zip.002 + case-021.zip.003 case-021.zip
```

```bash
cat case-021.zip.0?? > case-021.zip
```

暗号化したアーカイブは、最初のファイルを [`decrypt`](../commands/decrypt.md) に指定します。残りのファイルを番号順に読み込み、欠けているファイルや別のアーカイブのファイルがある場合は処理を中止します。

```powershell
.\kumade.exe decrypt -f E:\Evidence\case-022.zip.age.001 -k .\keys\private-encryption-key -o .\case-022.zip
```

ウィザードと `custom-collector` では分割について質問しません。コマンドラインで `--zip-split-mib` を指定してください。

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
