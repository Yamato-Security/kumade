# Windows の実行履歴とコマンド履歴 { #windows-execution-and-command-history }

まず、記録から何が分かるのかを整理します。ショートカットからはリンク先、スケジュールされたジョブの定義からは設定内容が分かります。保存された結果からは、特定の実行が成功したかを判断できる場合があります。調査目的に応じて収集対象を選んでください。

## 収集範囲の選択 { #choose-the-scope }

| 追加オプション | 定義数 | 収集対象 |
|---|---|---|
| [`--execution-traces`](catalogue.md#execution-traces) | 13 | CLR 使用状況ログ、互換性レポート、一部のアプリや検索の索引、デスクトップとスタートメニューのショートカット、PowerShell ジョブ定義、特定のライブラリの配置場所と最近の操作記録。 |
| [`--command-history`](catalogue.md#command-history) | 4 | シェルやコンソールの履歴、WSL 1 の履歴ファイル、対象ディレクトリにある Git の設定と参照の更新履歴。 |
| [`--command-output`](catalogue.md#command-output) | 3 | PowerShell のトランスクリプトとスケジュールされたジョブの結果、特定の場所と名前に一致する一時出力ファイル。 |
| [`--clipboard`](catalogue.md#clipboard) | 3 | ディスクに保存された Windows のクリップボード履歴と Clipboard Master の記録・バックアップ・画像。 |

いずれのグループも既定では無効です。`--execution-traces` は通常の収集に追加し、`-a windows.execution-traces` はディスク上の収集対象をそのグループに絞ります。複数の定義に一致したファイルは 1 回だけコピーします。[ウィザード](../collection-wizard.md)では収集前に容量の目安を確認できます。[custom-collector](../commands/custom-collector.md) でも同じ項目を選択できますが、対象端末の容量は表示されません。

## 通常の収集対象の確認 { #check-the-standard-selection-first }

Prefetch、Amcache、PCA、SRUM、Windows イベントログ、最近使ったファイルのショートカット、ジャンプリスト、ISE の自動保存ファイル、UserAssist や BAM を含むレジストリハイブは通常の収集対象です。ハイブに目的のキーが残っているとは限りません。プログラムの実行を判断する際は、元の記録を確認し、時刻、アカウント、実行ファイルのパスを照合します。

通常の `windows.powershell` と `windows.developer` にはユーザーの PSReadLine 履歴、`.bash_history`、`.python_history` が含まれます。`--command-history` が無効でもこれらは収集されます。ショートカット以外の Office の最近使った項目や Dropbox の同期・利用履歴は、[ファイル操作](files.md)と `--file-activity` を参照してください。

```powershell
.\kumade.exe collect-test -w --execution-traces --command-history -o E:\Plan
.\kumade.exe collect -w --execution-traces --command-history -o E:\Evidence
```

ユーザー、サービス、システムの各プロファイルでは、.NET Framework は `AppData\Local\Microsoft\CLR_*\UsageLogs` にプロセスごとのログを記録します。`UsageLogs\Tool.exe.log` などを確認します。CLR のバージョン別ディレクトリ直下のログも収集します。例えば `ngen.log` はネイティブイメージの生成に関する記録です。これだけでは、特定のプログラムが実行されたとは判断できません。

## ジョブ定義と実行結果の比較 { #compare-a-job-with-its-results }

1 行目は PowerShell のジョブ定義だけを取得します。実行結果も保全するには 2 行目を使用します。ここではライブ情報（`-L`）と永続化の調査（`-P`）を省き、ディスク上の対象を指定した定義に限定します。

```powershell
.\kumade.exe collect -w -L -P -a windows.execution-traces.scheduled-jobs -o E:\Definitions
.\kumade.exe collect -w -L -P -a windows.execution-traces.scheduled-jobs -a windows.command-output.scheduled-jobs -o E:\Jobs
```

同じプロファイル、同じジョブの `ScheduledJobDefinition.xml` と `Output` ディレクトリを対応付け、実行ごとに状態と結果のファイルを確認します。古い結果はすでに削除されている場合があります。トランスクリプトは記録されていない場合や、独自の保存先に出力されている場合があります。Windows 診断用の `EventTranscript.db` は PowerShell のトランスクリプトとは別のものです。

`--command-output` を選ぶと、`Windows\Temp\__output`、`Windows\Temp\execute.bat`、`AppData\Local\Temp\execute.bat` など、短時間で消える可能性のあるファイルを優先してコピーします。これらのファイル名は正規の処理でも使われます。内容と時刻をプロセスやログオンのイベントと照合してください。

## 機密情報の収集範囲 { #limit-sensitive-data }

履歴、ジョブの引数、トランスクリプト、リポジトリの URL、クリップボードの記録には機密情報が含まれることがあります。許可された範囲だけを収集し、結果を保護してください。画像を含める前に収集計画を確認します。`--clipboard` はディスクに保存されたファイルのみを読み、稼働中のクリップボードにはアクセスしません。

```powershell
.\kumade.exe collect-test -w -P -a windows.clipboard -o E:\ClipboardPlan
.\kumade.exe collect -w -L -P -a windows.command-history.wsl -o E:\ShellHistory
```

WSL の指定では初期の Windows 10 の配置を含め、展開された WSL 1 のパスを読み取ります。WSL 2 のディスクは[ストレージの収集](storage.md)を参照してください。Git は `source/repos` や `Documents/GitHub` などの所定の作業フォルダー内で `.git/config` と `.git/logs` 以下の参照の更新履歴を探します。ベアリポジトリ、リンクされた作業ツリー、独自の保存先には別のカタログが必要な場合があります。参照の更新履歴には参照の変更が記録されます。シェル履歴にコマンドがあっても、処理が完了したとは限りません。

## 参考資料 { #references }

Michael Abbassat 氏の [Windows Execution](https://artefacts.sh/#windows?section=execution)（2026 年 12 月 20 日、[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)）をもとに、対象パスを絞り込み、任意のグループに分類しました。別の保存先やテスト用の架空のパスも追加しています。

- [Microsoft の PowerShell スケジュールジョブ](https://learn.microsoft.com/en-us/powershell/module/psscheduledjob/about/about_scheduled_jobs)
- [PowerShell トランスクリプト](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.host/start-transcript)
- [Windows のクリップボード履歴](https://support.microsoft.com/en-us/windows/apps/using-the-clipboard)
- [Git リポジトリの構成](https://git-scm.com/docs/gitrepository-layout)
