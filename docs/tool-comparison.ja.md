# 収集ツールの比較 { #collector-comparison }

最初の行は、各ツールの収集対象となる Windows アーティファクトの種類数の概算です。2 行目以降はオプションを含む機能を比較しています。

<div class="km-comparison-legend" markdown>

<span class="km-support km-support-excellent" role="img" aria-label="特に優れている" title="特に優れている">◎</span> **特に優れている** &nbsp;
<span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> **良好** &nbsp;
<span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> **一部対応・間接対応** &nbsp;
<span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> **未対応**

</div>

<div class="km-comparison" markdown>

| 機能 | Kumade | ツール A | ツール B | ツール C | ツール D |
|---|:---:|:---:|:---:|:---:|:---:|
| 既定で収集するアーティファクトの種類数¹ | ≈54 | ≈20 | ≈37† | ≈13 | ≈23 |
| RAM、稼働中のシステム情報、ディスク上のアーティファクトを揮発性の高い順に自動収集² | <span class="km-support km-support-excellent" role="img" aria-label="特に優れている" title="特に優れている">◎</span> | <span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> | <span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> | <span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> |
| Windows で実行ファイル 1 つで基本収集³ | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> |
| Linux マシンを証拠の収集先にできる Linux 版バイナリ⁴ | <span class="km-support km-support-excellent" role="img" aria-label="特に優れている" title="特に優れている">◎</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> |
| 再ビルドせずに収集対象を変更 | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-excellent" role="img" aria-label="特に優れている" title="特に優れている">◎</span> | <span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> |
| ロック中のファイルの収集／NTFS の直接読み取り | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> |
| VSS を利用したアーティファクト収集 | <span class="km-support km-support-excellent" role="img" aria-label="特に優れている" title="特に優れている">◎</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> |
| 物理メモリ（RAM）取得ツールとの連携⁵ | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> |
| RAM とページファイルの同時取得⁵ | <span class="km-support km-support-excellent" role="img" aria-label="特に優れている" title="特に優れている">◎</span> | <span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> | <span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> |
| `hiberfil.sys` の取得⁶ | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> |
| 稼働中のシステム情報を構造化して出力 | <span class="km-support km-support-excellent" role="img" aria-label="特に優れている" title="特に優れている">◎</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> |
| プロセスメモリの YARA スキャン⁷ | <span class="km-support km-support-excellent" role="img" aria-label="特に優れている" title="特に優れている">◎</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> |
| ファイルの YARA スキャン⁸ | <span class="km-support km-support-excellent" role="img" aria-label="特に優れている" title="特に優れている">◎</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> |
| YARA Forge の Core／Extended／Full ルールの自動取得 | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> |
| 永続化のハンティング⁹ | <span class="km-support km-support-excellent" role="img" aria-label="特に優れている" title="特に優れている">◎</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> |
| IIS ログの収集と保全¹⁰ | <span class="km-support km-support-excellent" role="img" aria-label="特に優れている" title="特に優れている">◎</span> | <span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> |
| 内蔵ルールによる IIS 攻撃の検出（W3C ログ）¹¹ | <span class="km-support km-support-excellent" role="img" aria-label="特に優れている" title="特に優れている">◎</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> |
| エントロピーの高い PE ファイルの検出と収集 | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> |
| SFTP によるリモート転送 | <span class="km-support km-support-excellent" role="img" aria-label="特に優れている" title="特に優れている">◎</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> |
| ローカルにアーカイブを作らず SFTP でストリーミング転送 | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> |
| SFTP 受信サーバーを内蔵 | <span class="km-support km-support-excellent" role="img" aria-label="特に優れている" title="特に優れている">◎</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-excellent" role="img" aria-label="特に優れている" title="特に優れている">◎</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> |
| NTFS 形式の VHDX コンテナに出力 | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> |
| 圧縮 E01 コンテナに出力 | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> |
| 有償の調査業務で無償利用可能¹² | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> |
| 収集ツール本体がオープンソース | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> |
| 収集エンジンの公開開発状況¹³ | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> | <span class="km-support km-support-no" role="img" aria-label="未対応" title="未対応">×</span> |
| ドキュメント¹⁴ | <span class="km-support km-support-excellent" role="img" aria-label="特に優れている" title="特に優れている">◎</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-yes" role="img" aria-label="良好" title="良好">○</span> | <span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> | <span class="km-support km-support-partial" role="img" aria-label="一部対応・間接対応" title="一部対応・間接対応">△</span> |

</div>

† ツール B は収集対象の指定が必要なため、トリアージ用の複合プロファイル（v4.2）を選んだ場合の概算です。5 製品ともディスク上の証拠を共通の 64 種類に分類し、ファイル数や対応製品数にかかわらず、各種類を 1 回だけ数えています。

## アーティファクトの数え方 { #how-we-counted-artifacts }

[64 種類のチェックリスト（CSV）](collector-artifact-coverage.csv)には、各種類のパスの例と 5 製品の判定結果を記載しています。**1** は収集対象、**0** は対象外です。表の数値は Windows で収集対象になり得る種類数を表します。実際に取得できるファイルは、端末上のファイルの有無やアクセス権、読み取りエラーによって変わります。

| 分類 | 種類数 | Kumade | ツール A | ツール B† | ツール C | ツール D |
|---|---:|---:|---:|---:|---:|---:|
| NTFS | 7 | 6 | 3 | 6 | 3 | 2 |
| Windows の動作とレジストリ | 11 | 8 | 6 | 11 | 5 | 7 |
| 永続化と管理 | 6 | 6 | 3 | 2 | 1 | 2 |
| ユーザー操作 | 8 | 7 | 4 | 5 | 0 | 5 |
| アプリとセキュリティ | 12 | 8 | 3 | 8 | 3 | 3 |
| システムとネットワーク | 6 | 6 | 1 | 3 | 1 | 3 |
| サーバー | 7 | 7 | 0 | 0 | 0 | 1 |
| インシデントと復旧関連のファイル | 7 | 6 | 0 | 2 | 0 | 0 |
| **合計** | **64** | **54** | **20** | **37** | **13** | **23** |

各製品が公開している Windows 向けの収集設定とソースコードを確認しました。稼働中のシステムへの問い合わせ、任意のスキャン、独自に追加した定義、追加のスナップショットは集計から除外しています。調査での用途を基準に、イベントログは全チャネルをまとめて 1 種類、Chromium 系ブラウザーもまとめて 1 種類としました。最近使ったファイルのショートカットとジャンプリストは、記録するユーザー操作が異なるため別々に数えています。

- **Kumade** の[既定のカタログ](collection/catalogue.md)には 50 項目あります。NTFS のブートセクターと割り当てビットマップのように、1 項目で複数の種類を対象にする場合があります。収集対象を調べるテストでは 64 種類のサンプルパスのうち、54 種類が対象になりました。[稼働中のシステムから取得する 59 のデータセット](live-info.md)はディスク上の証拠の集計には含めていません。
- **ツール A** は内蔵の基本定義を使用します。イベントログのチャネルや WMI リポジトリのファイルを個別に指定しています。任意で追加できるページングファイルやメールの定義は除外しました。
- **ツール B** は収集対象の指定が必要です。今回選んだプロファイルは 18 グループをまとめたものです。リモートサポート、ウイルス対策、クラウド同期については、多数の製品に対応していてもそれぞれ 1 種類として数えました。サーバーログやメモリ関連ファイルには、別の収集対象を追加できます。
- **ツール C** は同梱の Windows 向け設定を使用します。ブラウザー関連の設定 1 項目で複数のデータ保存先を対象としています。
- **ツール D** は内蔵の Windows 向けパスを使用します。USN ジャーナルの収集には別途オプションが必要です。IIS は従来の W3SVC1 ディレクトリが対象なので、実際のログ保存先を確認してください。

## 記号の意味 { #what-the-symbols-include }

◎ はその作業で特に優れた点を確認できたこと、○ は十分に対応していること、△ は対応範囲が限られるか別の仕組みとの連携が必要なこと、× は調査した構成で未対応であることを示します。ライセンスとソースコードの公開状況は、○ と × の 2 段階で示します。5 製品の速度を同じ環境で比較した結果ではありません。

1. **既定の収集対象**　すべての製品に同じ[チェックリスト](collector-artifact-coverage.csv)を使いました。一部のファイルだけが対象でも 1 種類として数えます。たとえばツール A は特定のイベントチャネルを選択し、Kumade はイベントログのディレクトリ全体を対象とします。
2. **揮発性を考慮した収集順序**　Kumade は RAM 取得が有効な場合は最初に RAM を取得し、続いて変化の速いシステム情報を記録します。ディスク上の証拠は USN ジャーナル、NTFS の `$LogFile`、`$MFT` の順に各段階を完了してから、大量のファイルをコピーします。ツール A と C も RAM を先に取得できます。ツール B では手動で順序を決め、一部の収集を後回しにできます。ツール D はパスを展開し、一致したファイルをアーカイブします。[収集順序の詳細](acquisition-order.md)
3. **実行ファイル 1 つでの動作**　Kumade とツール A は基本定義を内蔵しています。ツール B は外部の収集定義と .NET Framework、ツール C は追加の DLL を必要とします。ツール D は同梱のランタイムをキャッシュに展開します。任意で使う RAM 取得ツールやルールパックは別扱いです。
4. **Linux**　Kumade の [Linux 版（x64、ARM64）](https://github.com/Yamato-Security/kumade/actions/workflows/release.yml)は SFTP で証拠を受信できます。Linux のライブ USB から起動し、Windows パーティションを読み取り専用でマウントして、マウント先を `kumade collect -d` に指定することもできます。ツール D には Linux x64 版があります。ツール B と D は Linux の SFTP サーバーに転送できます。
5. **RAM とページングファイル**　ツール A～C は外部のメモリ取得ツールと連携します。Kumade では別途用意した DumpIt で RAM を取得するときに、既定で使用中のページングファイルとスワップファイルも並行して読み取ります。各データの取得時刻は厳密には一致しません。ツール A と B ではページングファイルを別途収集できます。
6. **休止状態ファイル**　Kumade は既定で `hiberfil.sys` を収集します。ツール A では任意の定義、ツール B ではメモリ関連ファイル用の収集対象を追加できます。ツール D ではパスを指定して NTFS からの直接取得を試せます。VSS は休止状態ファイルを除外するため、Kumade で稼働中の端末から取得する場合は `--create-vss-snapshot` を付けずに実行してください。
7. **プロセスメモリの YARA スキャン**　Kumade の [`scan-processes`](commands/scan-processes.md) は内蔵エンジンで稼働中の Windows プロセスをスキャンし、読み取れなかった範囲も報告します。[圧縮ルールパックを検証し、メモリ上で読み込む](yara-process-scan.md)こともできます。ツール B はモジュール経由で外部スキャナーを呼び出します。
8. **ファイルの YARA スキャン**　Kumade の [`scan-files`](commands/scan-files.md) では、ファイル、ディレクトリ、稼働中の Windows ボリュームをスキャンできます。`collect --scan-files` は一致したファイルを保全し、スキャン時と収集時の SHA-256 を照合します。ツール A は永続化設定が参照するファイルを外部の YARA-X で調べ、一致したファイルをアーカイブします。ツール B は外部スキャナーを使うモジュールに対応しています。
9. **永続化のハンティング**　Kumade の [`hunt-persistence`](commands/hunt-persistence.md) は稼働中の Windows を 131 種類のチェックで調査し、起動対象のパス、ハッシュ、署名者情報、イベントログ上の変更日時を照合して重要度を表示します。`collect` は関連するプログラムやスクリプトも保存します。ツール A はレジストリの `Run` キーやスケジュールタスクから起動対象のファイルを特定してスキャンします。ツール B はモジュールを通じて自動起動項目や WMI の設定を調べます。この項目では自動起動の設定を特定・調査する機能を評価します。レジストリハイブやタスク定義ファイルの収集は、別のチェックリストで比較しています。
10. **IIS ログの収集と保全**　[`collect`](commands/collect.md) は既定で IIS のアクセスログと HTTP.sys のエラーログ（`HTTPERR`）を保全します。`applicationHost.config` を読み取り、ログの保存先が変更されていても、収集対象のボリューム内であればそのフォルダーも調べます。ツール A はパスの指定が必要です。ツール B では、上記の集計に使ったトリアージ用プロファイルとは別に IIS の収集定義を選択できます。ツール C の Web オプションはブラウザーの履歴を収集します。ツール D が既定で収集する IIS ログは旧来の `W3SVC1` フォルダー内のものに限られます。
11. **IIS 攻撃の検出**　稼働中の IIS サーバーの W3C アクセスログや収集済みの W3C アクセスログを調べるには、[`sigma-scan`](commands/sigma-scan.md) を別途実行します。内蔵の Sigma ルールで個々のリクエストを検査し、複数のリクエストを関連付けて、NemesIIS や IIS2Bleed などの攻撃の痕跡を探します。`HTTPERR` ログはスキャン対象外です。`SigmaAlerts.csv` で検出元のファイル名と行番号を、`ScannedLogs.csv` でスキャンの範囲を確認できます。
12. **有償の調査業務**　○ は各ライセンスの条件に従えば、第三者から有償で請け負う調査で収集ツールのライセンス料がかからないことを示します。Kumade は RPL-1.5 です。ルールと外部ツールにはそれぞれの利用条件が適用されます。ツール B は有償の調査と第三者のネットワークでの利用を制限しています。教育、社内利用、政府機関向けには別の条件があります。
13. **公開されている開発状況**　過去 12 か月間に公開された収集エンジンの更新を確認しました。Kumade は継続的に更新されています。ツール A は 2026 年 12 月を含め、断続的に更新されています。ツール B～D ではこの期間に公開されたエンジンの更新を確認できませんでした。ツール B の収集定義はエンジンとは別に更新が続いています。
14. **ドキュメント**　Kumade は[コマンドリファレンス](commands/index.md)、実践例、[出力の検証方法](output/verification.md)、エラー時の対応、再現可能なベンチマークを英語と日本語で提供しています。ツール A と B には詳しい使い方と設定ガイドがあります。ツール C は基本的な導入方法、ツール D はオプションと使用例を README で説明しています。

### そのほかの特に優れた機能 { #other-standout-capabilities }

- **カスタマイズ**　ツール B では再利用可能な収集対象のグループを組み合わせ、変数を設定し、処理モジュールを連携させられます。実行ファイルと独立して収集プロファイルを更新できます。
- **VSS**　Kumade は[新しいスナップショットの作成と後処理](vss.md)と[過去のスナップショットからの収集](vss-existing.md)の両方に対応します。ツール A と B は既存のコピーからの読み取りに対応します。
- **SFTP**　Kumade はストリーミング転送、実行中の再接続、[受信側での検証](SFTP-Receiver.md)に対応し、送信元ごとにアップロード専用の一時認証情報を発行します。ツール B の受信サーバーではユーザーごとにディレクトリを分離し、操作権限を設定できます。ツール B と D はローカルでアーカイブやコンテナを作成してから転送します。Kumade でもメタデータや外部ツール用の一時領域が必要になることがあります。

## Kumade の実測速度 { #kumades-measured-speed }

4 vCPU、メモリ 4 GiB の Windows 11 ARM64 仮想マシンで、C: ドライブだけを対象にした既定のベンチマークの中央値は **41 秒**、出力の割り当てサイズは **3.460 GiB** でした。これは再起動やキャッシュのクリアをせずに測定した値で、ライブ収集では収集元のカバレッジが一部のみと報告されました。この結果は、その収集元と設定での観測値です。すべてのマシンで 1 分以内に終わることや、Kumade がツール A～D より速いことを保証するものではありません。

機能を追加すると処理内容も変わります。RAM とページファイル、VSS、VHDX 出力を組み合わせると **2 分 12 秒**、さらにエントロピーによる検出と YARA Forge Full によるプロセスメモリのスキャンを加えると **7 分 19 秒**かかりました。同じ構成で全機能を使う SFTP のケースでは、収集とアップロードに **8 分 14 秒**、受信サーバーでの検証完了までに **8 分 24 秒**かかりました。これらのモードは同じデータを取得するわけではないため、時間だけでなく設定とカバレッジも比較してください。

[ベンチマークの概要](benchmarks/index.md) ·
[設定別の測定結果](benchmarks/2026-11-25/README.md) ·
[スキャンの組み合わせと SFTP](benchmarks/2026-11-25/Kumade-Combined-Scans-SFTP-Benchmarks.md)

## 目的に合った使い方を選ぶ { #choose-the-workflow-you-need }

- **証拠を取得する**：内蔵のカタログ、または明示的に指定したカスタムカタログを使います。カバレッジと失敗のレポートを確認してください。
- **揮発性の高い状態を保全する**：必要に応じて RAM の取得を有効にし、ページファイルの同時取得を維持して、稼働中のシステム情報を収集します。
- **収集しながらハンティングする**　`.\kumade.exe collect -w --scan-processes --scan-files -o E:\Evidence` でプロセスメモリとファイルをスキャンし、一致したファイルを保全します。どちらもオプションで、CPU とディスクの負荷が増えます。検出結果は関連する動作とあわせて判断してください。
- **証拠を転送する**：ディレクトリ、[ZIP](output/zip.md)、VHDX、E01、SFTP、[Amazon S3](S3.md) から出力先を選びます。Kumade の受信サーバーはアップロード専用の一時的な認証情報を作成し、確定済みの証拠の置き換えや削除を防ぎます。

[機能と制限](overview/capabilities.md) ·
[収集方法を選ぶ](getting-started/choose-options.md) ·
[ライセンスと外部コンポーネント](resources/license.md)
