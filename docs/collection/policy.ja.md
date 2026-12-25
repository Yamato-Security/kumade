# 収集方針と分類一覧 { #collection-policy }

`collect` と `collect-test` では、次の表の**指定名**を使って対象を選べます。`ServerRoles` は分類全体、`ServerRoles.IIS` はその中の IIS だけを指します。ウィザードと HTML レポートでは、内容が分かるように長い表示名も使います。

## 最初の収集範囲を選ぶ { #choose-a-starting-point }

| 目的 | 追加するオプション |
| --- | --- |
| 通常の証拠を収集する | 指定なし |
| 既定の範囲に追加する | `--include-category Browsers.Activity` |
| 一部を除外する | `--exclude-category Accounts.DPAPI` |
| 全 4 タグのうち対象 OS に対応した定義をすべて選ぶ | `-A` または `--all-artifacts` |
| 指定した ID だけから始める | `-a windows.iis -a windows.eventlogs` |

大量に収集する前に、計画を確認してください。2 行目は対象 OS に対応した全定義を選び、ブラウザーの収集を基本の閲覧・ダウンロード履歴に絞ります。3 行目は、既定の範囲にブラウザーの利用履歴を追加し、IIS のファイルに上限を設定します。

```powershell
.\kumade.exe list-artifacts --builtin
.\kumade.exe collect-test -A --exclude-category Browsers --include-category Browsers.Chromium,Browsers.Firefox,Browsers.WebCache -o E:\Plan
.\kumade.exe collect -w --include-category Browsers.Activity --max-size ServerRoles.IIS=512MiB -o E:\Evidence
```

!!! warning "全定義を選ぶ前に"
    `-A` では、資格情報の保存先、個人データ、大容量のファイルや悪意のある可能性があるファイルも対象になります。保管先を慎重に選んでください。RAM の取得、スナップショットの作成・過去分の収集、エントロピーの検査、署名のない EXE の検査、2 種類の YARA スキャンは引き続き既定で無効です。稼働中のシステム情報と Persistence Hunter の既定値は変わりません。

## 分類一覧 { #category-table }

**収集方針**は既定で収集するかどうか、**取扱区分**は証拠の取り扱いの目安を示します。`Default` は特別な注意区分の指定がないことを表すタグです。例えば、Windows イベントログと WinGet の設定にはどちらも `Default` が付きます。前者は既定で収集し、後者は任意で追加します。`-A` は `Default`、`Sensitive`、`PotentiallyMalicious`、`Large` の全 4 タグを対象とし、除外の指定と対象 OS の条件を適用します。

指定名の下を展開すると、アーティファクト ID と[一致するパス](catalogue.md)を確認できます。**制限なし**は、ビルドやエディションで対象を絞らないことを示します。アプリや Windows の機能が存在するとは限りません。数字は通常の[ディスク収集順](#acquisition-order)です。

<!-- generated: policy -->

## 指定の組み合わせ { #combine-selections }

- 同じオプションを繰り返すか、カンマで区切ります。大文字と小文字は区別しません。`--include-category` で対象を追加し、`--exclude-category` で他のオプションで選んだものも除外できます。
- より具体的な指定が優先されます。`--exclude-category ServerRoles --include-category ServerRoles.IIS` なら、サーバーの役割のうち IIS だけを残します。同じ指定名を追加と除外の両方に書くとエラーになります。
- `--include-sensitivity` はタグのどれかに一致するグループを追加します。`--exclude-sensitivity` はどの追加指定よりも優先されます。`Default` は特別な注意区分の指定がないもの、`Sensitive` は個人データや資格情報を含む可能性があるもの、`PotentiallyMalicious` は疑わしいファイルを含む可能性があるもの、`Large` は大容量のグループを指します。タグが複数付くこともあります。
- 明示的に除外したファイルは、他の定義や後続のスキャンで一致しても追加しません。例えば `--exclude-category Browsers.Profiles` はプロファイル内の履歴も除外します。特定の履歴を残す場合は上の例のように `Browsers` 全体を除外してから必要なサブ分類を追加します。既定で無効にしているだけなら、同じファイルを別の定義で収集する場合があります。
- `-a` と `-A` は併用できません。従来のグループ別オプションも使えます。例えば `--dpapi` は資格情報のグループを追加します。カスタムカタログでも、既知の ID には内蔵の収集方針が適用されます。対応する定義がない独自の ID はパスと取扱方法を確認してください。

```powershell
.\kumade.exe collect-test -A --exclude-category ServerRoles --include-category ServerRoles.IIS -o E:\Plan
.\kumade.exe collect-test --include-sensitivity Sensitive --exclude-sensitivity Large,PotentiallyMalicious -o E:\Plan
```

タグはディスク上の収集範囲を決める目安です。収集物に秘密情報やマルウェアが含まれないことを保証するものではありません。稼働中のシステムの照会や RAM とその関連ファイルには個別の設定があります。収集から除外しても、スキャンでは読み取って検知結果を残す場合があります。ファイルスキャン自体の対象から外すには `--yara-exclude` を使います。

## YARA Forge のルールセットを選ぶ { #choose-yara-forge-bundles }

**`-A` を使っても、どちらのスキャンも有効にはなりません。** 稼働中の Windows で、ファイルは `-f` / `--scan-files`、プロセスは `-p` / `--scan-processes` で指定します。それぞれ `core`、`extended`、`full` から選びます。ウィザードでは、有効にしたスキャンごとに選択します。`-Y` / `--no-yara-file-scan` でファイルスキャンの質問を省略できます。

```powershell
.\kumade.exe collect -w -A -f core -p extended -o E:\Evidence
.\kumade.exe collect -w -f -p -R full -o E:\Evidence
.\kumade.exe collect -w -f -p -r E:\Rules\local.yar -o E:\Evidence
```

1 行目は別々のルールセット、2 行目は共通のルールセットです。`-R` / `--yara-ruleset` は、有効にしたスキャンのうち個別指定がないものに適用されます。スキャンのオプションだけを指定すると内蔵のルールセットを使い、通常版では Core を使います。内蔵されていないルールはダウンロードすることがあります。`-r` / `--yara-rules` は両方でローカルルールを使う指定で、ルールセット名とは併用できません。

プロセススキャンには稼働中の Windows が必要です。ファイルスキャンではローカルボリュームやマウント済みのディレクトリを指定できます。`--image` で直接読み取る場合は、どちらも使えません。`collect-test` でファイルスキャンを有効にすると実際に候補を調べます。プロセススキャンは選択内容だけを記録します。

| 追加ファイルの指定名 | 検査の実行方法 | 収集方針 |
| --- | --- | --- |
| `SuspiciousFiles.YARA` | `-f core` | 任意 |
| `SuspiciousFiles.Entropy` | `-e` | 任意 |
| `SuspiciousFiles.UnsignedEXE` | `-u` | 任意 |
| `Persistence.Hunter` | Persistence Hunter。`-P` で無効化 | 既定 |

この 4 つの指定名は、カタログの収集後に**追加でコピーするファイル**に適用されます。いずれも `PotentiallyMalicious` タグの対象です。別の定義ですでに取得したファイルは残ります。コピー対象から外しても、検知結果はスキャンレポートに残ります。指定名だけでスキャンが始まることはありません。

収集計画と HTML レポートには、ファイル用とプロセス用に選択したルールの入手元が個別に表示されます。実際に読み込まれたルールセットとルール数は各スキャンのサマリーで確認してください。

## サイズを制限する { #limit-the-size }

`Large` タグで除外する単位はグループです。比較表の検証データでは、`--exclude-sensitivity Large` を指定すると、プロファイル全体の定義にも一致したため、小さなファイルである Chrome の `History` と Firefox の `places.sqlite` も外れました。グループを対象に残したい場合は、合計サイズに上限を設けます。

`--max-size NAME=SIZE` を繰り返して、分類ごと、またはその中の項目ごとに上限を設定します。正の整数をバイト単位で指定するか、`KiB`、`MiB`、`GiB`、`TiB` や対応する 10 進単位を使います。次の例ではサーバー関連の合計を 2 GiB、そのうち IIS を 512 MiB に制限します。ファイルスキャンで追加するファイルの上限は 100 MiB です。

```powershell
.\kumade.exe collect -w --max-size ServerRoles=2GiB --max-size ServerRoles.IIS=512MiB -f core --max-size SuspiciousFiles.YARA=100MiB -o E:\Evidence
```

指定名ごとの上限は、選択したスナップショットを含む全収集元で共有します。各ストリームは対象となるすべての上限に収まる場合だけ収集します。同じファイルは同じ上限に対し 1 回だけ数えます。サイズが不明な場合や残りの容量を超える場合は、途中で切り詰めずに次の候補に進みます。ライブボリュームでは、使用中のログなど計画後に大きくなったファイルを予約したサイズまで収集し、それ以降のデータを収集しなかったことを `Manifest.jsonl` の行に記録します。オフラインまたはスナップショットの証拠では、予約したサイズを超えたファイルは失敗します。コンテナーの管理領域、メタデータ、生成したレポートやライブ取得分は、この上限に含まれません。

`Plan.json` で収集方針、識別した OS と予約した容量を確認できます。除外理由は `Coverage.csv` と `DiscoveryIssues.csv` に記録されます。意図した除外だけで収集結果が一部失敗になることはありません。サイズ制限でデータベースの関連ログが欠ける場合があるため、解析前に確認してください。

## 収集順 { #acquisition-order }

有効にしている場合は、RAM と揮発性の高いシステム情報を先に取得します。ディスク上の証拠は数字が小さい順に収集します。プロファイル内の使用中のデータベースやパッケージ内のレジストリハイブなど、パスによっては通常より早く収集します。

| 段階 | 証拠 |
| --- | --- |
| 1–3 | USN ジャーナル、Windows Search の収集・クロールログと小さなコンテンツ配信キャッシュファイル、NTFS トランザクションログ、MFT とミラーの順 |
| 4–6 | Windows イベントログ、レジストリと復旧用ログ、使用中のデータベースとキューの順 |
| 7–8 | 実行履歴、その他の証拠の順 |
| 9–10 | 大容量データとキャッシュ、ページングファイル、休止状態ファイル、既存のダンプ |

段階 6 の後にプロセススキャンと時間のかかるシステム情報の取得を実行します。永続化の調査や任意のファイルスキャンで見つかったファイルはカタログの収集後に追加します。

## 収集元の OS { #source-os }

`--target-os Auto` では、稼働中の Windows のレジストリまたは収集元の `SOFTWARE` ハイブを読み取ります。エディションとビルドは別々に判断します。確認できない情報だけを理由に定義を除外することはありません。同じイメージで OS を 1 つに特定できる場合、データパーティションにもそのバージョンを適用できます。個別に指定したマウント済みのディレクトリは別々に判定します。

例えば、Windows クライアントと確認できた場合は [Windows Server のユーザーアクセスログ](https://learn.microsoft.com/en-us/windows-server/administration/user-access-logging/get-started-with-user-access-logging)やドメインコントローラーのファイルを除外します。[IIS](https://learn.microsoft.com/en-us/lifecycle/products/internet-information-services-iis) と [SQL Server](https://learn.microsoft.com/en-us/troubleshoot/sql/database-engine/install/windows/use-sql-server-in-windows) はクライアントでも動作します。[PCA のテキストファイル](https://www.sygnia.co/blog/new-windows-11-pca-artifact/)は新しいビルドが対象です。

表では古いバージョンの痕跡を見落とさないよう、最低ビルドを保守的に設定しています。一部のパスが対象になる定義は検索します。たとえば [Google Password Sync](https://knowledge.workspace.google.com/admin/users/some-user-passwords-arent-syncing) のログはドメインコントローラーに残ります。[スマートフォン連携](https://support.microsoft.com/en-us/windows/apps/phonelink/phone-link-requirements-and-setup) と [Windows 版 ChatGPT](https://help.openai.com/en/articles/9982051-using-the-chatgpt-windows-app) には Windows のバージョン要件があります。プロファイルやフォルダー全体を対象にする別の定義によって、古い痕跡が収集されることもあります。

OS を更新した端末や複数の環境の証拠が混在する場合に、古い痕跡も調べるには `--target-os Any` を指定します。手動指定はすべての収集元に適用されます。指定できる名前は `Win7`、`Win8`、`Win81`、`Win10`、`Win11`、`Server2008R2`、`Server2012`、`Server2012R2`、`Server2016`、`Server2019`、`Server2022`、`Server2025` です。特定のビルドには `Client:22631` や `Server:20348` を使います。リリース名にはその更新版も含まれます。
