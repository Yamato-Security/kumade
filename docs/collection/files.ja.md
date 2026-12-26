# Windows のファイル操作と転送 { #windows-file-activity-and-transfers }

ファイルのアップロードが疑われる場合は、端末を使ったアカウント、ファイルを扱ったクライアント、記録された転送状態を調べます。まず索引を確認し、文書の内容は調査に必要で、収集の許可がある場合だけ追加します。

## 収集範囲の選択 { #choose-the-scope }

| 追加オプション | 定義数 | 収集対象 |
|---|---|---|
| [`--file-activity`](catalogue.md#file-activity) | 14 | ファイル履歴のカタログ、Office の最近使った項目、ShareX の履歴、ビューアーの索引、同期クライアントのデータベース・ジャーナル・設定・ログの一部。 |
| [`--transfer-history`](catalogue.md#transfer-history) | 12 | IBM Aspera Connect、Usenet、P2P クライアントのキュー・履歴・設定・転送ログの一部。 |
| [`--file-content`](catalogue.md#file-content) | 5 | Office の復旧ファイルとキャッシュ、画面キャプチャ、AceText のクリップ、一部の P2P コンテンツ、ダウンロード途中のデータ、バックアップ、インシデントに関連する特定の保存場所。 |
| [`--sync-content`](catalogue.md#sync-content) | 4 | 既知の名前を持つ OneDrive、Dropbox、Google ドライブ、Box、Box Sync のローカルフォルダーと DriveFS のキャッシュ・未同期ファイル。稼働中の Windows ではプレースホルダーのフォルダーをスキップします。その中のダウンロード済み OneDrive ファイルは、対応する形式であれば DD または E01 イメージから収集できます。容量が非常に大きくなる場合があります。 |

いずれのグループも既定では無効です。`--file-activity` は通常の収集に追加し、`-a windows.file-activity` はディスク上の収集対象をそのグループに絞ります。複数の定義に一致したファイルは 1 回だけコピーします。[ウィザード](../collection-wizard.md)では収集前に容量の目安を確認できます。[custom-collector](../commands/custom-collector.md) でも同じ項目を選択できますが、対象端末の容量は表示されません。

## 転送の調査 { #investigate-transfers }

通常の収集には、最近使ったファイルのショートカット、ジャンプリスト、ごみ箱、サムネイルとアイコンのキャッシュ、Windows Search、OneDrive のログと設定、Google ドライブのメタデータの一部、レジストリハイブが含まれます。次のコマンドでクライアントの履歴を追加した場合の容量を確認し、通常の対象と一緒に収集できます。

```powershell
.\kumade.exe collect-test -w --file-activity --transfer-history -o E:\Plan
.\kumade.exe collect -w --file-activity --transfer-history -o E:\Evidence
```

クライアントを限定する場合は次のように個別に選びます。ここではライブ情報（`-L`）と永続化の調査（`-P`）を省きます。既知の復旧用ファイルが存在すればデータベースと同じ段階で取得します。稼働中のシステムでは読み取りの間に内容が変わる可能性があります。

```powershell
.\kumade.exe collect -w -L -P -a windows.file-activity.dropbox -o E:\Dropbox
.\kumade.exe collect -w -L -P -a windows.transfer-history.qbittorrent -o E:\Transfers
```

トレントファイルやキューに記録があっても、転送が完了したとは限りません。qBittorrent は保存方式に応じて `BT_backup` と `torrents.db` の両方を確認します。国別データベースは補助情報です。同期クライアントはローカルのメタデータ、転送完了記録、ファイルのハッシュ、サービス側の監査ログを照合します。Google ドライブの `lost_and_found` には、アップロードに失敗したファイルが残ることがあります。

## ローカルに残る内容の保全 { #preserve-local-content }

コピーする前に対象を確認します。サービスを限定する場合は `-a windows.sync-content.onedrive` または `-a windows.sync-content.google-drive` を使用します。機密ファイルが含まれることがあり、ログや設定も個人情報を含む場合があります。収集計画と収集結果の両方を保護してください。

```powershell
.\kumade.exe collect-test -w --file-content --sync-content -o E:\ContentPlan
.\kumade.exe collect -w -L -P -a windows.file-content.office -o E:\Office
```

4 グループすべてを有効にしても、ユーザープロファイル、`AppData`、`ProgramData`、一時フォルダーを丸ごと取得することはありません。独自の同期場所には別途カタログが必要な場合があります。Office の復旧ファイルには未保存の編集内容が残り、画面キャプチャには別の端末の内容が写ることもあります。利用者情報や時刻と照合します。

## 収集範囲の制限 { #check-collection-limits }

`windows.file-activity.tablacus` に一致したファイルは、内容を確認してから Tablacus Explorer との関連を判断します。他のアプリケーションも一時フォルダー内に `config\window.xml` などのファイルを作成することがあります。

Windows では再解析ポイントのディレクトリを列挙前にスキップします。ファイル オンデマンドのフォルダーでは、ダウンロード済みのファイルが含まれていても対象外となり、ウィザードの見積もりが実際より少なくなったり、ゼロになったりする場合があります。選択範囲内でスキップしたディレクトリは `Excluded` として `DiscoveryIssues.csv` に記録されます。Windows のファイル API では再解析ポイントの内容も読み取りません。[DD または E01 イメージ](offline.md#compressed-files-and-reparse-points)では、対応するダウンロード済み OneDrive ファイルやフォルダーを読み取れます。オンラインにしか存在しない内容はイメージに含まれません。存在しなかったと判断する前に、検出時の問題、マニフェスト、サービス側の記録を確認します。

`Zone.Identifier` は NTFS の代替データストリームです。Windows 上でアーカイブ出力やリモート収集を使う場合、対応ファイルシステム上の選択したファイルについてストリームを列挙できます。マニフェストでストリームの有無を確認します。通常のフォルダー出力やディスクイメージ内の一般的なファイル照合では、このストリームは自動的には保全されません。見つからなくてもダウンロードしていないとは言えません。

アクセス拒否やファイルのロックでストリームを列挙できない場合は、同じ NTFS ボリュームまたはスナップショットから名前付きデータストリームの一覧を直接取得します。どちらの方法でも列挙できない場合は、探索の警告とマニフェストにあるファイル本体の収集結果を個別に確認してください。ファイル本体の収集には成功している場合があります。

## 参考資料 { #references }

Michael Abbassat 氏の [Windows Files](https://artefacts.sh/#windows?section=files)（2026 年 12 月 20 日、[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)）をもとに、対象パスを絞り込み、任意のグループに分類しました。別の保存先やテスト用の架空のパスも追加しています。

- [Microsoft のファイル履歴](https://support.microsoft.com/en-us/windows/experience/backup-recovery/backup-and-restore-with-file-history)
- [Microsoft のエクスプローラーでの同期ファイルの扱い](https://support.microsoft.com/en-gb/sharepoint/sync/work-with-synced-files-in-file-explorer)
- [Google ドライブの同期エラー](https://support.google.com/drive/answer/2565956)
- [Nextcloud デスクトップの同期ジャーナル](https://docs.nextcloud.com/server/stable/admin_manual/desktop/troubleshooting.html)
- [qBittorrent のセッション保存方式](https://github.com/qbittorrent/qBittorrent/discussions/23385)
