# Windows の診断ログ { #windows-diagnostic-logs }

サービスが停止した時刻をイベントログで調べたら、その直前に更新プログラムの適用、管理エージェントの処理、再起動がなかったか確認します。まずは通常のイベントログとセットアップログを確認し、経緯が分からない場合は該当する時間帯のトレースを調べます。

## 収集範囲の選択 { #choose-the-scope }

| 追加オプション | 定義数 | 収集対象 |
|---|---|---|
| [`--system-logs`](catalogue.md#system-logs) | 6 | 再起動時のファイル操作、WMI のテキストログ、検索の収集ログ、Configuration Manager クライアント、Azure VM エージェント、Office の診断ログ。 |
| [`--system-traces`](catalogue.md#system-traces) | 7 | 保存済みの ETW トレース、パフォーマンスログ、SleepStudy、Windows Update、ユーザー別トレースの一部。 |
| [`--wer-content`](catalogue.md#wer-content) | 1 | Windows エラー報告（WER）の添付ファイルとクラッシュダンプの一部。メモリ内の機密情報が含まれる場合があります。 |

いずれのグループも既定では無効です。`--system-logs` は通常の収集に追加し、`-a windows.system-logs` はディスク上の収集対象をそのグループに絞ります。複数の定義に一致したファイルは 1 回だけコピーします。[ウィザード](../collection-wizard.md)では収集前に容量の目安を確認できます。[custom-collector](../commands/custom-collector.md) でも同じ項目を選択できますが、対象端末の容量は表示されません。

通常の収集には `windows.eventlogs`、システムのレジストリハイブ、`windows.logs` のセットアップログ、検索データ、WER のレポートとミニダンプ（`windows.wer`）が含まれます。一部のファイルは追加グループにも一致します。Windows Update の履歴データベースとトランザクションログには [`--software`](software.md) を追加します。Windows XP と Server 2003 で使われていた `.evt` は対象外です。

Windows Search のログは収集中にローテーションすることがあります。`GatherLogs` は、プロセスのスキャンより先に、使用中のデータベースと同じ段階でコピーします。既定の端末全体の Search データと `--system-logs` で追加したログの両方が対象です。ログが見つからなくなった場合は、`Manifest.csv` の[再試行回数と結果](../output/verification.md#source-read-retries-and-file-errors)を確認してください。

## 予期しない再起動の調査 { #investigate-an-unexpected-restart }

追加のログとトレースを含めて見積もりを作成します。`Plan.json` で対象ファイルを確認してから別のドライブに収集します。

```powershell
.\kumade.exe collect-test -w --system-logs --system-traces -o E:\Plan
.\kumade.exe collect -w --system-logs --system-traces -o E:\Evidence
```

1. シャットダウンや起動のイベントを、`PFRO.log` や Configuration Manager の `AppEnforce.log` などと照合します。前世代のログは拡張子が `.lo_` の場合があります。
2. `Windows\Logs\WindowsUpdate` の Windows Update ETL ファイルを確認します。`Windows\Logs` と `Windows\Panther` は通常の収集対象です。これらのフォルダーで `--system-traces` にも一致したファイルには ID が追加され、コピーは 1 回だけ行われます。このオプションでは、`ProgramData\USOShared\Logs` にある `UpdateSessionOrchestration.etl` や `.etl.001` などのローテーション済みの WMI・WDI トレースも収集します。ETL の収集時にトレースを新たに開始したり、イベントをデコードしたりすることはありません。
3. WER レポートのアプリケーション、レポート ID、障害時刻を照合します。添付ファイルだけではクラッシュの原因を断定できません。

## 追加収集の範囲を絞る { #limit-a-second-collection }

稼働中の Windows で WER のレポートと添付ファイルだけを保全する場合は、ライブ情報の収集（`-L`）と永続化関連ファイルの探索（`-P`）を省きます。添付ファイルの収集前に、メモリの内容を扱う許可を得てください。

```powershell
.\kumade.exe collect -w -L -P -a windows.wer -a windows.wer-content -o E:\Crash
```

`ReportArchive`、`ReportQueue`、`Temp` を確認します。追加の収集対象はこれらのフォルダー内の `.dmp`、`.hdmp`、`.cab`、`.etl`、`.werhdmp`、`.werdump`、`.tmp` です。Windows がすでに削除した添付ファイルは復元できません。保存済みの WER ファイルの収集とライブ RAM の取得は別の処理です。トレースを絞り込むには `-a windows.system-traces.wdi` のように ID を指定します。

## 参考資料 { #references }

Michael Abbassat 氏の [Windows Logs](https://artefacts.sh/#windows?section=logs)（2026 年 12 月 20 日、[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)）をもとに、対象パスを絞り込み、任意のグループに分類しました。別の保存先やテスト用の架空のパスも追加しています。

- [Windows Update のログファイル](https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-logs)
- [Configuration Manager のログファイル](https://learn.microsoft.com/en-us/intune/configmgr/core/plan-design/hierarchy/log-files)
- [WMI アクティビティのトレース](https://learn.microsoft.com/en-us/windows/win32/wmisdk/tracing-wmi-activity)
- [Windows エラー報告](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/windows-error-reporting)
