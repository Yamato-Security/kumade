# Windows のメールとチャット { #windows-communications }

チャットで不審なファイルを受け取った可能性がある場合は、まずファイルが作成された時刻の前後に会話や転送の記録が残っているか調べます。そのうえで添付ファイル自体が必要かを判断すれば、大容量のメールボックスや数か月分の会議の録画をまとめてコピーする手間を省けます。

Kumade には、**通信履歴の収集定義が 19 個**、**コンテンツの収集定義が 13 個**あります。どちらのグループも既定では無効です。通信履歴にもメッセージ本文、通話履歴、連絡先が含まれる場合があります。

## 収集範囲の選択 { #choose-the-scope }

| 目的 | オプション |
|---|---|
| 現在の収集対象にメッセージのデータベース、通信履歴、ログを追加する | `--comms` |
| メールボックス、添付ファイル、ダウンロード、録画、キャッシュのうち定義に該当するものを個別に追加する | `--comms-content` |
| ディスクからの収集を通信履歴に絞る | `-a windows.comms` |
| ディスクからの収集を通信関連のコンテンツに絞る | `-a windows.comms-content` |
| 必要なクライアントとデータだけを選択する | 下表の個別 ID ごとに `-a` を指定する |

**ほかの収集対象も確認してください。** 通常の収集には `windows.outlook`、`windows.collaboration`、`windows.browsers.webcache` の履歴データベースが含まれます。`--comms-content` と[ブラウザーのキャッシュ](browsers.md)をどちらも選択しなくても、`windows.outlook` で `INetCache/Content.Outlook` 内の添付ファイルのコピーを収集します。調査と無関係なメールやチャットを除外する場合は、必要な ID だけを明示します。

**Signal**　`--comms` または `-a windows.comms.signal` を指定すると、データベースとその関連ファイルに加えて `config.json` も収集します。設定ファイルには後の解析で必要になる機密性の高い鍵情報が含まれる場合があります。データベースと一緒に厳重に管理してください。Kumade はメッセージを復号しません。設定ファイルがあっても復号できるとは限りません。`--comms-content` だけを指定した場合、Signal では添付ファイルのキャッシュのみが対象です。

**Thunderbird**　既定では収集しません。通信関連の 2 グループでは下表の履歴やメールを収集し、プロファイルの `logins.json` と `key4.db` は除外します。保存済みログイン情報を含むプロファイル全体が必要な場合は、ウィザードで専用の質問に Yes と答えるか、`-a windows.thunderbird` を明示します。Mail や `--dpapi` を選んでも、プロファイル全体の収集は有効になりません。

証拠をコピーする前に、両グループの収集計画を確認します。`Plan-Files.csv` には該当するパス、サイズ、ID が記録されます。

```powershell
.\kumade.exe collect-test -a windows.comms -a windows.comms-content --plan-format csv -o E:\Plans\Communications
```

通常の収集に通信履歴を追加するには、次のコマンドを実行します。

```powershell
.\kumade.exe collect -w --comms -o E:\Evidence
```

Zoom の録画を除き、ログとプラグインの設定だけを収集する例です。`-L` と `-P` で、稼働中のシステム情報の取得と永続化の調査で見つかったファイルの収集も無効にします。

```powershell
.\kumade.exe collect -w -L -P -a windows.comms.zoom -o E:\Evidence
```

WhatsApp でのファイル転送を調べる場合は、通信履歴に加えて端末に残っているメディアも収集できます。

```powershell
.\kumade.exe collect -w -L -P -a windows.comms.whatsapp -a windows.comms-content.whatsapp -o E:\Evidence
```

[収集ウィザード](../collection-wizard.md#defaults)には、該当するファイルがあるグループごとに推定サイズとファイル数が表示されます。`?` を入力すると収集定義を確認できます。同じファイルが複数のグループの見積もりに含まれていても、最終的な転送量には 1 回だけ加算されます。`custom-collector` でも両方のグループを選択できます。ショートカットを作成する端末のファイルは調べません。

## クライアント別の選択 { #select-a-client }

通信履歴の場合は `windows.comms.`、コンテンツの場合は `windows.comms-content.` の後に、表の ID 末尾を付けます。「—」は独立したコンテンツの収集定義がないことを表します。[通信履歴のパス](catalogue.md#communication-activity)と[コンテンツのパス](catalogue.md#communication-content)はカタログで確認できます。

| クライアントまたはサービス | ID 末尾 | 通信履歴 | コンテンツ |
|---|---|---|---|
| Cisco Jabber | `jabber` | チャットと通話のデータベース | — |
| Discord | `discord` | ローカルストレージとログ | キャッシュファイル |
| HexChat | `hexchat` | ログと過去の表示内容 | — |
| IceChat | `icechat` | 会話ログ | — |
| Mattermost | `mattermost` | IndexedDB | — |
| Microsoft Outlook | `outlook` | 個人用アドレス帳、新しい Outlook のログ | PST、OST、NST、添付ファイルの一時コピー、新しい Outlook のオフラインデータの一部 |
| Microsoft Teams | `teams` | 従来版と新版のログ、ローカルデータベース、一部の設定 | 従来版と WebView のキャッシュ |
| mIRC | `mirc` | 会話ログ | — |
| スマートフォン連携（Phone Link） | `phone-link` | メッセージ、通話、通知のインデックスデータベース | インデックス内の画像と動画の一部 |
| Session | `session` | メッセージのデータベースとログ | 添付ファイルのキャッシュ |
| Signal | `signal` | メッセージのデータベース、`config.json`、ログ | 添付ファイルのキャッシュ |
| Skype | `skype` | クラシック版、デスクトップ版、ストア版の会話データベース | デスクトップ版のキャッシュ |
| Slack | `slack` | ローカルデータベース、ダウンロード履歴、ログ | キャッシュファイル |
| SMS Router | `sms-router` | `ProgramData` 配下の Windows メッセージストア | — |
| Telegram Desktop | `telegram` | 診断ログ | ローカルにダウンロードしたファイル |
| Thunderbird | `thunderbird` | プロファイル一覧、設定、連絡先、カレンダー、インデックス、履歴 | ローカルと IMAP の受信トレイ、添付ファイルのフォルダー |
| Viber | `viber` | 設定、通話、会話のデータベース | アバター、背景、サムネイル |
| WhatsApp | `whatsapp` | デスクトップ版とストア版のデータベースとログ | 送受信したファイル、プロフィール画像、キャッシュファイル |
| Zoom | `zoom` | クライアントのログと Outlook プラグインの設定 | ローカル録画と文字起こし |

## 証拠の読み取り方 { #interpret-the-evidence }

- キャッシュにある添付ファイルは、同期や自動ダウンロードで保存された可能性があります。利用者が開いたかどうかは、ファイル名とタイムスタンプをショートカット、ジャンプリスト、アプリケーションの履歴と照合します。ログの記録だけで相手への到達を断定することもできません。
- SQLite のデータベースと `-wal`、`-shm`、`-journal` ファイルを一緒に保管します。LevelDB もディレクトリ単位で保管してください。解析には作業用コピーを使います。稼働中のデータベースは収集の途中で更新されることがあります。
- サポート対象の Windows ボリュームのディレクトリや NTFS イメージでも同じパスを使えます。Kumade は検出したプロファイルと選択したボリュームを調べます。クラウドにしかないメッセージの取得やアプリケーションのデータベースの復号は行いません。リダイレクトされたフォルダーをすべて追跡できるとは限りません。
- `Kumade/Coverage.csv` と `Kumade/Manifest.jsonl` を確認します。複数の定義に該当するファイルは 1 回だけコピーし、該当したすべての ID を記録します。レポートと収集データを保護するため、[暗号化 ZIP](../output/zip.md#post-quantum-encryption) の利用も検討してください。

## 収集範囲と制限 { #coverage-and-limits }

2026 年 12 月 19 日版の [Windows Communications の参考資料](https://artefacts.sh/#windows?section=comms)には、66 項目、74 件のパスが掲載されています。通信関連の 2 グループは、このうち 65 項目の全部または一部に対応します。残る 1 項目の Thunderbird の保存済みログイン情報は、プロファイル全体を別途選択すると収集できます。

Session、Telegram、スマートフォン連携、Slack、新しい Outlook、Teams については、参考資料が示すフォルダー内の特定の場所に絞っています。たとえば Telegram の通信履歴では診断ログを収集し、セッションの保存領域は除外します。保存場所はクライアントやバージョンによって変わります。収集範囲を絞っても機密情報が含まれる可能性があります。

パスは Michael Abbassat 氏の [artefacts.sh](https://artefacts.sh/#windows?section=comms) を [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) に基づいて加工したものです。クライアントごとに分類し、対象を絞り、プロファイルやパッケージ名の違いに対応しました。データベースの関連ファイルも含め、大容量のコンテンツは分けています。詳細は [Teams のキャッシュの場所](https://learn.microsoft.com/en-us/troubleshoot/microsoftteams/teams-administration/clear-teams-cache)、[新しい Outlook のオフラインストレージ](https://jpmessaging.github.io/blog/Offline-Cache-in-New-Outlook/)、[スマートフォン連携のデータ](https://www.researchgate.net/publication/334060412_Digital_forensic_artifacts_of_the_Your_Phone_application_in_Windows_10)を参照してください。
