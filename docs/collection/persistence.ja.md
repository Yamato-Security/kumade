# Windows の永続化の証拠 { #windows-persistence-evidence }

まず通常の収集で、自動起動するように設定された項目を把握し、その参照先を保全します。アプリの削除後、ユーザープロファイルの欠損時、自動起動の登録を消された場合などは、残存ファイルの保存場所を追加で選択します。

## 収集範囲の選択 { #choose-the-scope }

| 追加オプション | 定義数 | 収集対象 |
|---|---|---|
| [`--startup-files`](catalogue.md#startup-files) | 10 | PowerShell のプロファイルと設定、Office の起動ファイル、従来版 Outlook の VBA プロジェクト、Windows Terminal の設定、一部のタスクや起動時の XML、AutoRun、WSL 1 のシェル設定（`.bash_login`、`.login` など）、ランナーの診断ログ。 |
| [`--startup-binaries`](catalogue.md#startup-binaries) | 3 | アクセシビリティツールと比較用のプログラム、特定の場所の実行ファイル、`AppData\Roaming` 直下のすべての `*.exe`、Windows ディレクトリ直下のライブラリなど 149 種類のファイル名。 |
| [`--driver-files`](catalogue.md#driver-files) | 1 | `Windows\System32\drivers` 直下の `*.sys`。どのドライバーが動作していたかはサービス登録やロードイベントと照合します。 |
| [`--wmi-backups`](catalogue.md#wmi-backups) | 1 | WMI リポジトリの世代別コピー（`Repository.001`～`Repository.009`）。`FS` サブディレクトリと `MAPPING.VER` を除きます。現在のリポジトリと区別して確認します。 |

いずれのグループも既定では無効です。`--startup-files` は通常の収集に追加し、`-a windows.startup-files` はディスク上の収集対象をそのグループに絞ります。複数の定義に一致したファイルは 1 回だけコピーします。[ウィザード](../collection-wizard.md)では収集前に容量の目安を確認できます。[custom-collector](../commands/custom-collector.md) でも同じ項目を選択できますが、対象端末の容量は表示されません。

## 収集とハンティングの連携 { #how-collection-and-hunting-work-together }

通常の収集範囲にはレジストリハイブ、スタートアップフォルダー、スケジュールされたタスク、グループポリシー、BITS のデータ、現行の WMI リポジトリが含まれます。既定では取得後に [Persistence Hunter](../commands/hunt-persistence.md) が実行されます。利用可能な場合は検証済みのコピーを使い、登録先をたどって起動対象ファイルも収集します。収集する重要度は既定で `LOW` 以上です。該当項目がない場合は `ScanResults/PersistenceCoverage.csv` で調査できた範囲を確認します。

| 調査対象 | チェック ID | 次に確認すること |
|---|---|---|
| サービスとログオンスクリプト | `windows_service_image_path`, `windows_service_dll`, `gp_scripts` | コマンドや実行主体をサービスやポリシーのイベントと突き合わせます。 |
| タスク、WMI、BITS | `scheduled_task_files`, `wmi_event_subscription`, `bits_notify_command` | 起動条件と実行ログを照合します。稼働中の WMI への問い合わせは Windows でのみ可能です。 |
| 起動ファイル | `powershell_profiles`, `office_templates`, `windows_terminal`, `accessibility_tools` | ファイルやアカウントを正常時と比較します。 |
| 従来版 Outlook | `outlook_vba` | `VbaProject.OTM` の起動処理をオフラインで調べます。組み込みのプロファイルではマクロを解析せず、存在を `INFO` として記録します。 |
| セーフモードのシェル | `safe_mode_alternate_shell` | 現在のコントロールセットで `Control\SafeBoot\AlternateShell` を調べます。組み込みのプロファイルでは、大文字と小文字を区別せず `cmd.exe` と完全一致した場合は `INFO` です。他のパスや引数がある場合は内容を調べ、実際の起動モードも別途確認します。 |

重要度によらずプロジェクトファイルやプロファイルを残すには `--startup-files` を選択します。アラートのしきい値には影響しません。`--persistence-min-severity info` ではすべてのチェックの情報レベルのファイルも収集するため、必要な範囲に絞った方が通常は容量を節約できます。

```powershell
.\kumade.exe collect-test -w --startup-files --startup-binaries -o E:\Plan
.\kumade.exe collect -w --startup-files -o E:\Evidence
.\kumade.exe collect -w -L -P -a windows.startup-files.office -o E:\Office
```

最初のコマンドはカタログに一致するファイルを見積もります。`collect-test` はハンティングを実行しないため、登録先をたどって取得するファイルの分だけ実際の容量が増える場合があります。2 番目はハンティングと併用します。3 番目はディスク上の Office 関連ファイルだけに絞り、ライブ情報（`-L`）とハンティング（`-P`）を省きます。

## 結果の解釈 { #interpreting-the-evidence }

パスの一致、起動設定、`INFO` という評価だけでは、実行や安全性は判断できません。タイムスタンプ、ハッシュ、署名者、プロセスのイベントと照合します。WMI のバックアップは過去の状態を表す場合があり、世代別コピーをハンティングで読み込むことはありません。WSL は通常のファイルとして保存されたプロファイルが対象で、WSL 2 の仮想ディスク内部は調べません。スクリプト、マクロ、ランナーのログには機密情報が含まれる場合があります。

## 参考資料 { #references }

Michael Abbassat 氏の [Windows Persistence](https://artefacts.sh/#windows?section=persistence)（2026 年 12 月 20 日、[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)）をもとに、対象パスを絞り込み、任意のグループに分類しました。別の保存先やテスト用の架空のパスも追加しています。

- [Microsoft の PowerShell プロファイル解説](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_profiles)
- [Microsoft の Outlook VBA プロジェクト解説](https://learn.microsoft.com/en-us/troubleshoot/outlook/deployment/manage-distribute-outlook-vba-project)
- [Microsoft の起動オプション解説](https://learn.microsoft.com/windows-hardware/drivers/devtest/bcdedit--set)
- [Microsoft Press の代替シェル解説](https://www.microsoftpressstore.com/articles/article.aspx?p=2201310&seqNum=2)
