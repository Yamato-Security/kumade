# Windows のブラウザー { #windows-browsers }

不審なダウンロードを調査するときは、まずブラウザーの履歴でダウンロード元の URL、保存先、時刻、完了状態を確認します。次に、ファイルシステムやプロセスの実行記録と照合します。ダウンロード履歴だけでは、ファイルの保存や実行が完了したかどうかは判断できません。

## 収集範囲の選択 { #choose-the-scope }

| 選択項目 | 既定 | 収集対象 |
|---|---|---|
| [閲覧履歴とダウンロード履歴](catalogue.md#browser-history-and-download-records) | **有効** | 下記の主要な履歴データベース、ダウンロードの記録、復旧に必要な関連ファイル。 |
| [利用履歴の追加収集](catalogue.md#browser-activity) · `--browser-activity` | 無効 | ほかの製品やリリースチャネルの履歴、ブックマーク、セッション、設定、拡張機能のメタデータ。対象は製品によって異なります。 |
| [キャッシュとサイトデータ](catalogue.md#browser-content) · `--browser-content` | 無効 | 指定されたキャッシュ、サイトデータ、拡張機能。1 つのサイトでも大量のファイルが残る場合があります。 |
| [プロファイル全体](catalogue.md#browser-profiles) · `--browser-profiles` | 無効 | 対象のプロファイルディレクトリにあるすべてのファイル。履歴、キャッシュ、Cookie、保存済みのログイン情報も含まれます。 |

各オプションは通常の収集対象にファイルを追加します。キャッシュの質問に「いいえ」と答えても、プロファイル全体を選ぶと、その中のキャッシュや利用履歴も収集します。[収集ウィザード](../collection-wizard.md)はグループごとに見積もり容量を表示し、重複したファイルは合計に 1 回だけ加算します。`custom-collector` は同じ選択内容をショートカットに保存します。作成時には調査対象の端末を読み取らないため、容量の見積もりはありません。

**プライバシーに関する注意**　小さな履歴データベースにも、個人の URL、検索語、ローカルパスが含まれる場合があります。セッションやサイトデータにはアカウントに関する情報が残ることもあります。収集範囲を広げる前に許可を確認し、出力データを適切に保護してください。Kumade は証拠としてファイルをコピーします。ブラウザーのデータを復号する処理は行いません。

`--browser-profiles` を指定すると、Kumade は Chromium 系ブラウザーの `User Data/Local State` と `Safe Browsing` 直下の `.store` ファイルおよび番号付きの `.store.*` ファイルを、使用中のデータベースと同じ段階で収集します。プロファイルの残りをコピーするまでにブラウザーがこれらのファイルを置き換えることがあるためです。通常のキャッシュは引き続き一括収集の段階でコピーします。読み取り前にファイルが消えた場合は、該当ファイルをレポートに記録します。

## 既定の収集対象 { #what-the-core-selection-includes }

| 既存の ID | 対象とファイル |
|---|---|
| `windows.browsers.chromium` | Chrome、Edge、Brave、Vivaldi、Opera の標準プロファイルにある `History`、`Archived History`、`DownloadMetadata`、`Download Metadata`。 |
| `windows.browsers.firefox` | Firefox の `places.sqlite` と旧形式の `downloads.sqlite`。Firefox はブックマークと閲覧履歴を同じデータベースに保存します。 |
| `windows.browsers.webcache` | 従来の Windows の `WebCacheV*.dat` と復旧用の関連ファイル。Cookie のメタデータなど、複数の種類の記録が含まれる場合があります。 |

SQLite の対象データベースとともに、`-wal`、`-shm`、`-journal` が付く関連ファイルも収集します。直近の閲覧記録が先行書き込みログにしか残っていない場合があるため、これらのファイルはまとめて保管してください。稼働中のブラウザーから個別にコピーした場合、すべてのファイルが同じ時点の状態である保証はありません。

ブラウザーの収集処理では、ダウンロード履歴に記録された保存先をたどってファイルをコピーすることはありません。ほかの収集定義やスキャンによって同じファイルが収集されることはあります。

**`INetCache` 内の Office ファイル**　ブラウザーのキャッシュを選択しなくても、既定では Office 関連の 3 つのフォルダーが収集対象になります。Outlook mailboxes and opened attachments（`windows.outlook`）では、従来版 Outlook が `Content.Outlook` に保存した添付ファイルのコピーを収集します。File and folder opening artifacts（`windows.office-cache`）では、`Content.MSO` にある Office 文書のキャッシュと `Content.Word` にある Word の一時ファイルを収集します。コピーが残っているだけでは、ユーザーがファイルを開いたり実行したりしたと断定できません。ブラウザーのキャッシュも選択した場合、Kumade は各ファイルを 1 回だけコピーし、一致したすべての ID を記録します。

## 使用例 { #examples }

通常の収集対象に利用履歴を追加した場合と、さらにキャッシュも追加した場合の見積もり容量を比較します。

```powershell
.\kumade.exe collect-test --browser-activity -o E:\Plans\Activity
.\kumade.exe collect-test --browser-activity --browser-content -o E:\Plans\WithCaches
```

Windows でディスクの収集対象を絞るには `-a` を指定します。次の例では `-L` で稼働中のシステム情報の取得を、`-P` で永続化の調査を無効にしています。

```powershell
.\kumade.exe collect -w -L -P -a windows.browser-activity.edge -o E:\Evidence
.\kumade.exe collect -w -L -P -a windows.browser-activity.firefox -a windows.browser-content.firefox -o E:\Evidence
```

ディスクイメージから対応するすべてのブラウザーの利用履歴を収集し、レジストリ調査用にシステムとユーザーのハイブを追加します。

```bash
./kumade collect -w -P -i case.E01 -a windows.browser-activity -a windows.registry.system -a windows.registry.profiles --zip browser-evidence.zip
```

## 既存スクリプトの更新 { #update-existing-scripts }

既定の 3 つの ID は収集範囲が狭くなりました。**プロファイル全体が必要な場合は、スクリプトの指定を変更してください。** Firefox のプロファイル全体には `-a windows.browser-profiles.firefox` を指定します。Chrome と Edge を両方収集するには `-a windows.browser-profiles.chrome -a windows.browser-profiles.edge` と指定します。従来の Windows のインターネットキャッシュだけを取得するには `-a windows.browser-content.ie` を使います。製品ごとの起点やリリースチャネルが以前のディレクトリ指定と異なる場合があるため、事前に収集計画を確認してください。

## ブラウザーの選択 { #select-a-browser }

全製品のうち特定のグループだけを収集するには、`-a windows.browser-activity`、`-a windows.browser-content`、`-a windows.browser-profiles` のいずれかを指定します。特定の製品に絞るには、末尾にピリオドと下記の接尾辞を追加します。51 種類の接尾辞は製品群や保存形式に対応し、一部は複数のリリースチャネルを含みます。各接尾辞に 3 つずつ、計 153 個の任意の収集定義があります。

| 製品・製品群 | ID の接尾辞 |
|---|---|
| Google Chrome、Microsoft Edge と各製品の Beta、Dev、Canary チャネル | `chrome`、`edge` |
| その他の主な Chromium 系ブラウザー | `brave`、`chromium`、`opera`、`vivaldi`、`arc` |
| Firefox と LibreWolf | `firefox`、`librewolf` |
| Internet Explorer、Windows WebCache、旧 Edge | `ie`、`edge-legacy` |
| その他の保存形式 | `safari`、`puffin`、`qutebrowser` |
| その他のブラウザー製品群 | `360se`、`7star`、`amigo`、`avast`、`avg`、`blisk`、`ccleaner`、`cent`、`chedot`、`citrio`、`coccoc`、`coolnovo`、`coowon`、`dragon`、`elements`、`epic`、`iridium`、`kinza`、`kometa`、`liebao`、`maxthon`、`orbitum`、`prisma`、`qip`、`qq`、`salamweb`、`sleipnir`、`slimjet`、`sputnik`、`supermium`、`torch`、`uc`、`ur`、`uran`、`wave`、`yandex`、`ziniao` |

## 対応範囲と制限 { #coverage-and-limits }

正確なパスは[アーティファクト一覧](catalogue.md)を参照してください。Kumade は検出したユーザーとサービスのプロファイルを調べます。ポータブル版、リダイレクトされたプロファイル、独自の保存先、クラウドにしか存在しないデータは対象外になる場合があります。該当ファイルがなくてもブラウザーが使われなかったとは限りません。

パスの定義には Michael Abbassat 氏の [Windows Web browsers](https://artefacts.sh/#windows?section=browsers) を [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) に基づいて利用しました。製品ごとに整理し、利用履歴、キャッシュ、プロファイル全体に分けています。2026 年 12 月 19 日版のファイル参照 944 件に対して各 1 件のテストデータを作成し、ディレクトリ、NTFS の DD イメージ、E01 イメージで検証しました。プロファイル全体を有効にするとすべての例が一致しました。同じファイルを指す参照もあります。確認したのはパスの選択とコピーです。すべてのブラウザーの全バージョンで検証したわけではありません。

残り 36 件の参照はレジストリのキーや値です。該当する `SOFTWARE` と `NTUSER.DAT` は既定のシステムおよびユーザーのハイブの収集定義に含まれます。個々の値の有無は別途ハイブを解析して確認してください。

詳しくは [Chromium のユーザーデータディレクトリ](https://chromium.googlesource.com/chromium/src/%2B/HEAD/docs/user_data_dir.md)、[Firefox のプロファイル](https://support.mozilla.org/en-US/kb/profiles-where-firefox-stores-user-data)、[SQLite の先行書き込みログ](https://www.sqlite.org/wal.html)を参照してください。
