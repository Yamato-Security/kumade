# Windows アプリケーション { #windows-applications }

アプリケーションに残る履歴から、どのファイルをコピーしたか、開いたか、同期したか、バックアップしたかを調査できます。たとえば TeraCopy では、コピー元のファイルが削除された後も、ジョブに含まれていたパスが残っていることがあります。転送の成否を判断するには、ジョブの結果を確認し、パスをファイルシステムのタイムラインと照合します。

Kumade では、**82 製品について、利用履歴などの収集定義 81 個と、コンテンツの収集定義 15 個**を用意しています。どちらのグループも既定では無効です。製品によっては、履歴と大容量のファイルを別々に選択できます。

## 収集範囲の選択 { #choose-the-scope }

| 目的 | コマンドに追加するオプション |
|---|---|
| 現在の収集対象に履歴、ログ、データベース、設定を追加する | `--apps` |
| キャッシュ、録画、文書、バックアップを利用履歴とは独立して追加する | `--app-content` |
| ディスクの収集対象をアプリケーションの利用履歴などに絞る | `-a windows.apps` |
| ディスクの収集対象をアプリケーションのコンテンツに絞る | `-a windows.app-content` |
| 製品を 1 つ選ぶ、または複数の収集定義を組み合わせる | 個別の ID ごとに `-a` を指定する |

まず、収集計画を出力します。コピーを始める前に、`Plan-Files.csv` でパス、サイズ、一致する ID を確認してください。

```powershell
.\kumade.exe collect-test -a windows.apps -a windows.app-content --plan-format csv -o E:\Plans\Apps
```

通常の Windows の収集対象にアプリケーションの利用履歴を追加するには、次のように実行します。

```powershell
.\kumade.exe collect -w --apps -o E:\Evidence
```

ファイル転送を調査する場合は、TeraCopy、AzCopy、rclone の記録に絞ることもできます。この例では `-L` と `-P` で、稼働中のシステム情報と永続化に関係するファイルの収集も無効にしています。

```powershell
.\kumade.exe collect -w -L -P -a windows.apps.teracopy -a windows.apps.azcopy -a windows.apps.rclone -o E:\Evidence
```

特定のコンテンツが必要な場合は、利用履歴と併せて個別に指定します。次の例では Notepad++ のセッション情報と、未保存の編集内容のバックアップを収集します。

```powershell
.\kumade.exe collect -w -L -P -a windows.apps.notepad-plus-plus -a windows.app-content.notepad-plus-plus -o E:\Evidence
```

[ウィザード](../collection-wizard.md#defaults)と `custom-collector` では、**Additional application activity** と **Application content and caches** を別々に選べます。各質問で `?` を入力すると対象の収集定義が表示されます。対話式のウィザードでは、回答前にファイルのメタデータを確認して容量を見積もります。非対話式で実行すると、選択した収集定義だけを検索します。ID を指定して範囲を絞った場合、ウィザードで選択できるのは指定した ID だけです。オフラインのボリュームディレクトリや対応する NTFS イメージでも同じ ID が使えます。

## 調査の着眼点 { #what-to-look-for }

| 調べたいこと | 収集定義の例 | 確認のポイント |
|---|---|---|
| 転送対象に登録されたファイルは何か | `windows.apps.teracopy`、`windows.apps.azcopy` | ジョブのデータベースや転送計画と、ファイルごとの処理結果やログを照合します。 |
| 何が同期されたか | `windows.apps.proton-drive`、`windows.apps.syncthing`、`windows.apps.rclone` | フォルダーの対応関係、インデックス、監査ログ、ファイル一覧を確認します。`windows.app-content.rclone` を追加すると、端末に残るキャッシュの内容も収集します。 |
| エディターで何を開いていたか | `windows.apps.notepad`、`windows.apps.notepad-plus-plus`、`windows.apps.vscode` | 最近使ったファイル、ウィンドウの状態、セッションを確認します。チャットのインデックスは [AI アシスタント](ai-assistants.md)を参照してください。 |
| 端末にメモやタスクが残っているか | `windows.apps.sticky-notes`、`windows.apps.to-do`、`windows.apps.onenote` | ローカルのデータベースや検索履歴を確認します。OneNote のインデックスは `windows.app-content.onenote` で収集します。 |
| バックアップソフトにどのような記録があるか | `windows.apps.acronis`、`windows.apps.idrive`、`windows.apps.kopia` | ジョブの実行時刻やログを調査対象のファイルと照合します。スケジュールだけでは完了したかどうかは分かりません。 |
| スキャンツールにどのような対象が記録されているか | `windows.apps.advanced-ip-scanner`、`windows.apps.advanced-port-scanner` | ユーザー、サービス、SYSTEM の各プロファイルにある別名やお気に入りをネットワークの記録と照合します。 |
| コンテナホストで何が動作したか | `windows.apps.docker`、`windows.apps.kubernetes` | コンテナ、Pod、kubelet のログとホストのイベントログを併せて確認します。 |
| 関係する録画や同期文書はあるか | `windows.app-content.vlc`、`windows.app-content.sugarsync` | 録画や共有文書だけで収集量の大半を占める可能性があります。収集計画でサイズを確認します。 |

カタログには、[利用履歴などのパス](catalogue.md#applications)と[コンテンツのパス](catalogue.md#application-content)をすべて掲載しています。名前と ID の一覧は `list-artifacts --builtin` でも確認できます。

## 収集範囲と制限 { #coverage-and-limits }

- 2026 年 12 月 20 日時点の [Windows Apps の参考資料](https://artefacts.sh/#windows?section=apps)には 177 項目、349 件のパスがありました。Kumade では製品ごとにまとめ、一部のパスは対象を絞っています。カタログに製品名があっても、すべてのバージョン、プラグイン、独自の保存先に対応するとは限りません。
- このうち、新しいグループでは 153 項目の全部または一部に対応します。残る 24 項目は、既存のハイブに含まれる WinRAR の設定 1 項目、設定の代わりにログを収集する 2 製品の 2 項目、新たな収集定義の対象外とした 21 項目です。対象外には暗号資産関連アプリの保管領域、保存済みの接続設定、鍵や証明書、Cookie などがあります。
- `windows.registry.profiles` には、WinRAR の外部ビューアーの設定と Advanced IP Scanner の状態を記録する `NTUSER.DAT` が含まれます。Docker のイベントが記録される `Application.evtx` は `windows.eventlogs` に含まれます。これらは通常の収集対象です。収集範囲を絞る場合、プロファイルのハイブ全体やイベントログ一式が必要であれば、それぞれの ID を明示的に追加します。
- `windows.developer`、`windows.notepad`、`windows.registry.packages` は引き続き個別に既存の対象を収集します。複数の収集定義に一致するパスは 1 回だけコピーし、一致した ID をすべて記録します。`Kumade/Coverage.csv` と `Kumade/Manifest.jsonl` を確認してください。
- SQLite の一般的なジャーナル、WAL、共有メモリファイルがあれば、データベースと併せて収集します。これらを同じフォルダーに保管し、解析には作業用のコピーを使ってください。稼働中のデータベースは収集中にも更新される可能性があります。
- Salesforce Data Loader の処理結果、Seafile のインデックス、Total Commander のログなど、保存先を変更できるものは一般的なアプリケーションフォルダーを検索します。汎用的なファイル名でドライブ全体を検索したり、リモートのリンクをたどったり、Docker のレイヤー、containerd のストレージ、kubelet のボリュームを丸ごと収集したりすることはありません。
- この 2 グループにはウォレットの保管先、秘密鍵、VS Code の Cookie、一部の接続設定やプロキシ設定を含めていません。収集対象には [NetBird の接続ログ](https://docs.netbird.io/help/troubleshooting-client)、[Kopia の CLI ログ](https://github.com/kopia/kopia/blob/master/internal/logfile/logfile.go)、[Terraform の更新確認用キャッシュ](https://github.com/hashicorp/terraform/blob/main/checkpoint.go)などがあります。保存先は各製品の設定によって異なる場合があります。

**収集計画と収集結果の両方を保護してください。** 利用履歴だけでも、個人的なメモ、ソースコード、アカウント情報、アクセストークンが含まれることがあります。オプションは収集対象のパスを指定するもので、ファイルの内容はマスキングしません。収集範囲を確認し、[ZIP の暗号化](../output/zip.md#post-quantum-encryption)も検討してください。

パスは Michael Abbassat 氏の [artefacts.sh](https://artefacts.sh/#windows?section=apps) を [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) に基づいて利用しています。Kumade ではボリュームとプロファイルの相対パスに変換し、アカウントやバージョンの指定を一般化して、データベースの付随ファイルを追加し、大容量のコンテンツを分けています。
