# 初めての収集 { #your-first-collection }

空き容量が十分にある証拠の保存先を用意してください。例では `E:` を使っていますが、実際の保存先に置き換えてください。調査対象のコンピューターへの書き込みを減らすため、外部ディスクを使ってください。

## 1. ホストとカタログを確認する { #1-check-the-host-and-catalogue }

```powershell
.\kumade.exe check-support
.\kumade.exe list-artifacts --builtin
```

`check-support` は利用可能な機能を表示します。保護されたすべてのファイルやメモリページを読み取れることを保証するものではありません。

## 2. ウィザードを開始する { #2-start-the-wizard }

```powershell
.\kumade.exe collect -o E:\Evidence
```

アーティファクトのカテゴリと、転送サイズの見積もりを確認します。既定では、対応するカタログのファミリーと稼働中のシステム情報を収集します。ページングファイル、RAM の取得、VSS、エントロピーによる検出、YARA はオプションです。`-w`（`--no-wizard`）を指定するとウィザードを省略し、既定の設定に指定したオプションを加えて収集します。

ウィザードを省略して既定の設定で収集するには、次のコマンドを実行します。

```powershell
.\kumade.exe collect -w -o E:\Evidence
```

対象のボリュームを `C:` に限定するには、次のようにします。

```powershell
.\kumade.exe collect --no-wizard --volume C: -o E:\Evidence
```

`--volume` を指定しない場合、ライブ収集ではローカルの固定ボリュームとマウントポイントを検出して確認します。Windows の回復パーティション（WinRE）からも収集するには、`--include-recovery-partitions` を追加します。自動探索では、保存先にした追加ドライブは除外されます。保存先が収集対象のボリュームと一致する場合、Kumade は書き込み前に停止します。別のドライブを使うか、リスクを承知のうえで `--allow-same-volume-output` を指定してください。[ディレクトリ出力](../output/directory.md)を参照してください。

## 3. 収集できなかった部分も含めて結果を確認する { #3-read-the-result-including-gaps }

新しい実行フォルダーの名前は、コンピューター名と UTC の開始時刻から付けられます（例：`HOST01_2026-11-25_09-00-00`）。既存の実行ディレクトリは再利用しないでください。

`Kumade/Summary.json` と `Kumade/Coverage.csv` を開き、続いて `Kumade/DiscoveryIssues.csv` と `Kumade/Errors.csv` を確認します。終了コード `3` は、一部のみの結果を意味します。保存したファイルの検証に成功していても、読み取り中に収集元が変化している場合があります。`ScanResults/Persistence.csv` の永続化の調査結果と、同じフォルダーにあるオプションのスキャンのレポートも確認してください。保存先の全体像は[ディレクトリ構成](../output/directory.md)で確認できます。

## 4. オプション：収集結果を検証する { #4-optional-verify-the-collection }

```powershell
.\kumade.exe verify E:\Evidence\HOST01_2026-11-25_09-00-00
```

マニフェスト、シール、復旧用の付随ファイル、元のデータは一緒に保管してください。成功のメッセージをカバレッジの証明として扱う前に、[検証の意味](../output/verification.md)を読んでください。その後、[収集結果を解析](../output/analysis.md)します。
