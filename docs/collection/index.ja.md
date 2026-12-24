# 収集ガイド { #collection-guide }

## 既定の収集に含まれるもの { #what-default-collection-includes }

Kumade は内蔵の[アーティファクトカタログ](catalogue.md)を使い、選択したローカルの固定ボリュームとユーザープロファイルから、対応するファイルを探します。稼働中のホストでは、稼働中のシステム情報も収集します。ディスクの収集には、既定で `swapfile.sys`、`hiberfil.sys`、既存の `Windows/MEMORY.DMP`、`Windows/Minidump` 配下のファイルが含まれます。個々のスイッチについては[ウィザードの既定値](../collection-wizard.md#defaults)を参照してください。RAM を新たに取得するには `--memory` が必要です。このオプションを指定すると、RAM の取得フェーズで、使用中のページファイルと Windows のスワップファイルも読み取ります。

**範囲を確認する**　`list-artifacts --builtin` で分類ごとの既定値とオプションを確認できます。[artefacts.sh の Windows 一覧](https://artefacts.sh/#windows)を参考に、関連する証拠を分類しています。分類は対象を探すための目印です。収集の有無はグループごとに決まり、読み取り順は各ファイルの揮発性によって決まります。

任意のグループを選択しなくても、別の有効な定義で同じファイルを収集する場合があります。たとえば、AI の追加収集を選ばなくても、既定の `windows.developer` にチャットの記録が含まれることがあります。Outlook のメールボックス、ローカルのチャットデータ、SSH の秘密鍵も既定の対象に含まれ得ます。調査範囲に制限がある場合は `collect-test` でパスを確認してください。

ほかの定義にも一致するパスを収集対象から外すには、[`--exclude-category` または `--exclude-sensitivity`](policy.md#combine-selections) を使います。たとえば `Large` を除外すると、ブラウザーのプロファイル内にある小さな履歴データベースまで外れることがあります。グループを対象に残しつつ合計サイズを制限するには [`--max-size`](policy.md#limit-the-size) を使います。

既定の範囲は、コンピューター上のすべてのファイルという意味ではありません。カタログに一致したファイルは収集の候補であり、悪意のある活動があったという結論ではありません。

稼働中の Windows での検出では、WinRE を含む Windows の回復パーティションとして設定されたパーティションを除外します。回復パーティションもほかのボリュームと一緒に収集するには、`collect` または `collect-test` に `--include-recovery-partitions` を指定します。回復パーティションを 1 つだけ選ぶには、そのドライブ文字またはボリュームの GUID を `--volume` に指定します。Kumade は GPT または MBR のパーティションの種類を確認します。「Recovery」という名前のデータボリュームは対象のままです。Windows がパーティションの種類を特定できない場合も、そのボリュームは対象のままです。

`windows.gpo` は `Windows\System32\GroupPolicy\DataStore` のコンピューターポリシーのキャッシュと、
`ProgramData\Microsoft\Group Policy\History` および検出した各プロファイルの
`AppData\Local\Microsoft\Group Policy\History` にある[グループポリシー基本設定の履歴](https://learn.microsoft.com/troubleshoot/windows-server/group-policy/remove-this-item-if-it-is-no-longer-applied-option)を収集します。
ここに残るのは一部の設定だけです。収集対象を絞る場合も、ポリシーを特定するレジストリの記録を残すため、
`windows.registry.system` と `windows.registry.profiles` を併せて指定します。

`--ai` を追加すると、[AI アシスタントの利用履歴と Windows Recall のデータ](ai-assistants.md)も収集します。ディスクの収集範囲を AI グループに絞るには `-a windows.ai` を使います。

[Windows アプリケーションの利用履歴](apps.md)を追加するには `--apps`、ファイルやキャッシュの一部も収集するには `--app-content` を指定します。どちらも任意です。製品を 1 つに絞るには、たとえば `-a windows.apps.teracopy` と指定します。

[通信履歴](comms.md)を追加するには `--comms`、メールボックス、メディア、キャッシュを追加するには `--comms-content` を指定します。どちらも任意です。Outlook とコラボレーションツールは引き続き既定の収集対象です。Thunderbird のプロファイル全体を収集するには、別途選択します。ディスクからの収集を特定のクライアントに絞るには、たとえば `-a windows.comms.zoom` を指定します。

主要なブラウザーの[閲覧履歴とダウンロード履歴](browsers.md)は既定で収集します。利用履歴の追加には `--browser-activity`、キャッシュには `--browser-content`、プロファイル全体には `--browser-profiles` を指定します。

[Windows サーバーの追加収集](servers.md)では、`--server-logs` でログを、`--server-content` で設定ファイルや Web ファイル、特定のデータを選択できます。既存のサーバーの役割に関する収集は既定で有効です。

[Windows ソフトウェア](software.md)のインストール・更新履歴は `--software` で追加します。キャッシュや大容量データ（`--software-content`）とパッケージのフォルダー全体（`--appx-packages`）は個別に選択できます。すべて既定では無効です。

[Windows ストレージ](storage.md)では、`--storage` で NTFS メタデータ、ブート構成やパッケージのハイブ、同期記録を追加します。大容量のファイルは `--storage-content`、`--wsl`、`--vss-store-files` で個別に選択します。内蔵カタログは、Windows Vista および Windows Server 2008 以降の証拠の保存場所を対象とします。

[Windows のセキュリティ](security.md)では、`--security-logs` で端末のログ、スキャン記録、アプリケーション制御ポリシーを追加します。追加の隔離データ、調査対象のファイル、一部の設定は `--security-content` で個別に選択します。Defender の隔離データは引き続き既定の収集対象です。

[Windows のネットワーク](network.md)ではネットワークと VPN の追加ログ（`--network-logs`）、一部の設定（`--network-profiles`）、印刷待ちのジョブ（`--print-jobs`）、Apple デバイスのバックアップ（`--mobile-backups`）を個別に選択できます。すべて既定では無効です。

[Windows のリモートアクセス](remote.md)では接続ログとセッションデータベース（`--remote-logs`）、接続設定（`--remote-profiles`）、録画と転送ファイル（`--remote-content`）、一部のプログラムとスクリプト（`--remote-binaries`）を個別に選択できます。すべて既定では無効です。

[Windows の診断ログ](logs.md)では、管理エージェントや Office のログ（`--system-logs`）、ETW とパフォーマンスのトレース（`--system-traces`）、WER の添付ファイル（`--wer-content`）を個別に追加できます。

[Windows のアカウント活動](accounts.md)ではイベントとクライアントログ（`--account-logs`）、設定とエイリアス（`--account-profiles`）、コマンド履歴（`--account-history`）を分けて選択できます。いずれも既定では無効です。

[Windows の永続化の証拠](persistence.md)として起動ファイル、バイナリ、ドライバー、WMI バックアップを追加できます。Persistence Hunter はセーフモードのシェルと従来版 Outlook の VBA プロジェクトも確認します。

[Windows のファイル操作と転送](files.md)では、索引や転送履歴を、文書の復旧データ、画面キャプチャ、同期フォルダーの内容と分けて選択できます。

[Windows の実行履歴とコマンド履歴](execution.md)では、アプリの痕跡、シェル履歴、ジョブの結果、保存されたクリップボードの記録を個別に収集できます。

## 収集範囲を絞って計画する { #plan-a-narrower-collection }

[収集方針の一覧](policy.md)では分類、製品名、アーティファクト ID で検索し、既定の収集対象、取扱区分、収集順、対象 OS を確認できます。

```powershell
.\kumade.exe collect-test --volume C: --artifact windows.prefetch -o E:\Plans\Prefetch
.\kumade.exe collect --no-wizard --volume C: --artifact windows.prefetch -o E:\Evidence
```

`collect-test` は、ファイル本体をコピーせず、VSS スナップショットも作成せずに、新しい計画を書き出します。後で収集するまでの間に、ファイルが変わる可能性があります。ディスクの収集範囲を明示しても、稼働中のシステム情報の収集は暗黙的に無効にはなりません。

## 証拠のファミリーをまとめて保つ { #keep-evidence-families-together }

レジストリハイブには、トランザクションログが必要になることがあります。ESE や SQLite のデータベースも、復旧のために関連ファイルが必要になることがあります。そのため、カタログのパターンは通常、それらを格納するストア全体を選択し、ファイル同士の関係を保ちます。最もわかりやすいファイル名だけを選ぶのではなく、一緒に収集した関連ファイルも保持してください。

## 稼働中のデータの扱いを決める { #decide-how-to-handle-live-data }

[取得順序](../acquisition-order.md)、[ロック中のファイル](locked-files.md)、[VSS](../vss.md)、[RAM とページファイル](../memory-acquisition.md)を読んでください。収集ごとに、収集元の制約を確認してください。NTFS の直接読み取りもスナップショットも、証拠が完全であることや、構造的に正しいことを保証するものではありません。

調査の考え方やアーティファクトの解釈については、Kumade の収集レポートとあわせて [Juntei のアーティファクトガイド](https://yamato-security.github.io/juntei/)を参照してください。
