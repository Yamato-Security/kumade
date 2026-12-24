<p align="center">
  <img src="art/Kumade-Logo.png" alt="Kumade（熊手） Windows 向けライブレスポンス・トリアージ・証拠収集ツール" width="480">
</p>

# Kumade（熊手）

<p align="center"><a href="README.md" lang="en">English</a> | <b>日本語</b></p>

**Yamato Security が開発する Windows 向けライブレスポンス・トリアージ・証拠収集ツール**

Windows 端末への侵害が疑われるときは、Kumade で[実行中のプロセスとネットワーク接続](docs/commands/live-info.ja.md)を確認し、[プロセスメモリ](docs/commands/scan-processes.ja.md)や[ディスク上のファイル](docs/commands/scan-files.ja.md)を YARA でスキャンできます。必要な調査だけを個別に実行し、その結果をもとに収集する証拠を選べます。

さらに詳しく調べるには、[アーティファクトを収集](docs/commands/collect.ja.md)し、[Juntei](https://yamato-security.github.io/juntei/) や [Hayabusa](https://yamato-security.github.io/hayabusa/) で解析します。

出力先の指定に `collect --html-summary report.html` を組み合わせると、[単体で開ける HTML サマリー](docs/output/html-summary.ja.md)でファイルサイズ、パス、プロセス、ネットワーク接続を確認できます。レポートは暗号化されないため、証拠と同様に保護してください。

**v1.2.0 から移行する場合**　v1.2.0 の `-H` は過去の VSS スナップショットを指定します。v1.3.0 では `-H` が HTML レポートの出力、`-s` が過去のスナップショットの指定です。既存のスクリプトでは `--vss-snapshots` を使用してください。HTML レポートを使う前に、`kumade collect --help` に `--html-summary` があることを確認してください。

Kumade は無償のオープンソースツールです。[神社などで授与される縁起物の熊手](https://www.kanpai-japan.com/japan-lifestyle/kumade)が福をかき集めるように、Kumade は調査に必要な証拠をかき集めます。

**[Kumade の詳細ドキュメント](https://yamato-security.github.io/kumade/ja/)** では、インストール方法、コマンド、収集手順、出力形式、ベンチマークを解説しています。

## 証拠収集ツールの比較

Kumade の[内蔵カタログ](https://yamato-security.github.io/kumade/ja/collection/catalogue/)には、22 分野にわたる **816 個の収集定義**があります。**既定で 59 個**が有効で、**757 個は任意**で追加できます。製品ごとに定義の単位が異なるため、収集範囲の比較には、共通の[チェックリスト 64 項目](docs/collector-artifact-coverage.csv)に基づく 1 行目を参照してください。

**◎ 特に優れている　○ 良好　△ 一部対応・間接対応　× 未対応　— 未確認**

| 機能 | Kumade | ツール A | ツール B | ツール C | ツール D | MS Defender for Endpoint |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| 既定で収集するディスク上のアーティファクトの種類数（全 64 種類） | 62 | 20 | 37 | 13 | 23 | 4 |
| 収集定義の規模（単位は製品ごとに異なる） | 816 定義 | 基本 40 定義＋設定例 15 定義 | 432 ターゲット | 9 グループ | 42 パス＋USN | 固定パッケージ |
| RAM、稼働中のシステム情報、ディスク上のアーティファクトを揮発性の高い順に自動収集 | ◎ | △ | △ | △ | × | △ |
| Windows で実行ファイル 1 つで基本収集 | ○ | ○ | △ | × | △ | × |
| Linux マシンを証拠の収集先にできる Linux 版バイナリ | ◎ | × | × | × | ○ | × |
| Windows 7 SP1（旧 OS 向けビルド） | ○ | × | △ | ○ | ○ | × |
| Windows 8.1、Server 2008 R2／2012 R2 | ○ | × | △ | ○ | ○ | △ |
| 再ビルドせずに収集対象を変更 | ○ | ○ | ◎ | △ | ○ | ○ |
| 機密情報をタグで選択・除外（`Sensitive`） | ◎ | × | × | × | × | × |
| 悪意のある可能性があるファイルをタグで選択・除外（`PotentiallyMalicious`） | ◎ | × | × | × | × | × |
| 大容量データをタグで選択・除外（`Large`） | ◎ | × | × | × | × | × |
| 収集設定を保存した Windows ショートカット（`.lnk`）を作成 | ◎ | × | △ | × | × | × |
| ロック中のファイルの収集／NTFS の直接読み取り | ○ | ○ | ○ | ○ | ○ | △ |
| DD・E01 イメージ内の WOF 圧縮ファイルを直接展開 | ◎ | — | — | — | — | — |
| VSS を利用したアーティファクト収集 | ◎ | ○ | ○ | × | × | × |
| 物理メモリ（RAM）取得ツールとの連携 | ○ | ○ | ○ | ○ | × | △ |
| RAM とページファイルの同時取得 | ◎ | △ | △ | × | × | × |
| `hiberfil.sys` の取得 | ○ | ○ | ○ | × | △ | × |
| 稼働中のシステム情報を構造化して出力 | ◎ | × | △ | × | × | ○ |
| プロセスメモリの YARA スキャン | ◎ | × | △ | × | × | × |
| ファイルの YARA スキャン | ◎ | ○ | △ | × | × | × |
| YARA Forge の Core／Extended／Full ルールの自動取得 | ○ | × | × | × | × | × |
| 永続化のハンティング | ◎ | ○ | △ | × | × | ○ |
| IIS ログの収集と保全 | ◎ | △ | ○ | × | △ | △ |
| 内蔵ルールによる IIS 攻撃の検出（W3C ログ） | ◎ | × | × | × | × | × |
| エントロピーの高い PE ファイルの検出と収集 | ○ | × | × | × | × | × |
| SFTP によるリモート転送 | ◎ | × | ○ | × | ○ | × |
| ローカルにアーカイブを作らず SFTP でストリーミング転送 | ○ | × | × | × | × | × |
| SFTP 受信サーバーを内蔵 | ◎ | × | ◎ | × | × | × |
| NTFS 形式の VHDX コンテナに出力 | ○ | × | ○ | × | × | × |
| 圧縮 E01 コンテナに出力 | ○ | × | × | × | × | × |
| 鍵またはパスワードで出力アーカイブを暗号化 | ◎ | × | ○ | × | ○ | × |
| オフラインで操作できる単一 HTML 収集レポート | ◎ | × | × | × | × | × |
| 有償の調査業務で無償利用可能 | ○ | ○ | × | ○ | ○ | × |
| 収集ツール本体がオープンソース | ○ | ○ | × | ○ | ○ | × |
| 収集エンジンの公開開発状況 | ○ | △ | × | × | × | ○ |
| ドキュメント | ◎ | ○ | ○ | △ | △ | ○ |

**収集対象の選択**　既定の対象から始めるか、`-A` で収集元の OS に対応する全定義を選びます。[`--include-sensitivity` と `--exclude-sensitivity`](https://yamato-security.github.io/kumade/ja/collection/policy/) で対象を調整できます。`Large` はグループ単位の指定です。バイト数の上限は `--max-size` で設定します。YARA スキャンは別途指定してください。

**収集結果の保護**　[`-Z`](docs/output/zip.ja.md#post-quantum-encryption) で、ファイル名を含む ZIP 全体を調査担当者の公開鍵で暗号化できます。VHDX や E01 も ZIP にまとめて暗号化できます。[`-H` の HTML レポート](docs/output/html-summary.ja.md) は暗号化されない別ファイルです。アクセスを制限した場所に保存してください。

**Windows 7**　64 ビット OS では `win-x64-legacy` を使ってください。サポート対象は SP1 以降です。収集前に[実機での検証結果と制限事項](docs/testing.ja.md#windows-7-live-validation)を確認してください。

Kumade の [`custom-collector`](docs/commands/custom-collector.ja.md) で作成した Windows ショートカットは、同じ収集設定で繰り返し使えます。ツール B（△）では、GUI で収集コマンドをバッチ処理用のファイルに保存できます。

各評価の内容と根拠は[比較ガイド](https://yamato-security.github.io/kumade/ja/tool-comparison/)、Kumade の実測値は[収集ベンチマーク](https://yamato-security.github.io/kumade/ja/benchmarks/)を参照してください。

## 主な機能

1. **[揮発性を考慮した取得順序](docs/acquisition-order.md)**　変化しやすいライブ情報や更新頻度の高いディスク上の証拠を、大量のファイルコピー、エントロピー解析、圧縮より先に取得し、収集中に証拠が上書きされるリスクを抑えます。
2. **[対話式の収集ウィザード](docs/collection-wizard.md)**　転送する論理サイズの見積もりを確認しながら収集対象を選択できます。`-w`（`--no-wizard`）を使うと、既定の設定に指定したオプションを加えて対話なしで収集します。`-b`（`--background`）を使うと、質問も標準出力もなしでスクリプトから実行できます。`kumade collect-test --plan-format csv -o E:\Plans` で、収集予定のファイルを表計算ソフトで確認できます。質問に `?` と入力すると説明を表示します。[`custom-collector`](docs/commands/custom-collector.ja.md) は、回答を保存して質問なしで収集する Windows のショートカットを作成します。
3. **[休止状態ファイルの取得](docs/hibernation-acquisition.md)**　`hiberfil.sys` は既定の収集対象です。`--no-hibernation` で除外でき、収集対象を絞った場合は `--hibernation` で追加できます。ウィザードには推定サイズが表示されます。
4. **[エントロピーの高いバイナリの収集](docs/high-entropy.md)**　`--high-entropy` は選択したドライブを走査し、PE の実行可能セクションからパックされた可能性のあるファイルを抽出します。通常の収集手順でコピーし、元ファイルのハッシュを含む解析結果を CSV／JSONL に記録して整合性検証の対象にします。
5. **[VSS スナップショットからの取得](docs/vss.md)**　`--create-vss-snapshot` でクラッシュ整合性のあるスナップショットを作成し、ロックされたファイルの収集やパーティションイメージの取得に使います。スナップショット ID を記録し、取得後にスナップショットを削除します。`--volume C:` でライブ収集の対象ボリュームを指定できます。
6. **[過去の VSS スナップショットからの収集](docs/vss-existing.md)**　`--vss-snapshots` で既存のスナップショットも収集対象に加えます。すべて、最新、ボリュームごとの最新 N 件、またはスナップショットの GUID で選べます。`list-vss` はボリューム、ID、作成時刻（UTC）を表示し、CSV／JSON／JSONL で出力できます。内容が同じコピーでも、各世代のパスと取得元は個別に保持します。
7. **[パーティションのイメージ取得](docs/forensic-copy.md)**　`forensic-copy` は Windows の論理ボリューム、または Linux のライブ環境でマウントしていないパーティションを、別の外部ディスク上の `.dd` ファイルにコピーします。収集元と保存先が別の物理ディスクであることを確認し、結果を JSON に記録します。`--verify-sha256` を指定すると保存したイメージを読み返して検証します。`--sftp` を使うと、イメージの SHA-256 を検証する受信サーバーへ直接転送できます。
8. **[ライブレスポンス情報の収集](docs/live-info.md)**　稼働中の Windows から 59 種類のデータセットを CSV、JSON、JSONL で取得します。観測時刻は UTC、フィールド名は PascalCase で、取得元情報も整合性検証の対象です。ライブ収集に自動で含まれ、`live-info` でこの情報だけを取得することもできます。
9. **収集カタログを内蔵**　イベントログ、レジストリ、Prefetch、ジャンプリスト、SRUM、IIS ログなどを収集します。`kumade list-artifacts --builtin` で 816 個の収集定義を確認できます。`--ai` を指定すると、[AI アシスタントの利用履歴と Windows Recall のデータ](https://yamato-security.github.io/kumade/ja/collection/ai-assistants/)も収集します。 [Windows アプリケーション](https://yamato-security.github.io/kumade/ja/collection/apps/)の利用履歴には `--apps`、録画や同期文書などには `--app-content` を指定します。[メールやチャット](https://yamato-security.github.io/kumade/ja/collection/comms/)の履歴には `--comms`、メールボックスや添付ファイルなどには `--comms-content` を使用します。Thunderbird のプロファイル全体は既定では収集しません。[ブラウザー](https://yamato-security.github.io/kumade/ja/collection/browsers/)の閲覧履歴とダウンロード履歴は既定で収集します。追加の利用履歴、キャッシュ、プロファイル全体は個別に選択できます。[Windows サーバー](https://yamato-security.github.io/kumade/ja/collection/servers/)では、追加のログを `--server-logs`、設定ファイルやデータを `--server-content` で個別に選択できます。[Windows ソフトウェア](https://yamato-security.github.io/kumade/ja/collection/software/)のインストール・更新履歴は `--software`、キャッシュなどは `--software-content`、AppX パッケージのフォルダー全体は `--appx-packages` で個別に追加できます。[ストレージ](https://yamato-security.github.io/kumade/ja/collection/storage/)では、メタデータ（`--storage`）、署名カタログとカーネルライブダンプ（`--storage-content`）、WSL（`--wsl`）、VSS の保存ファイル（`--vss-store-files`）を個別に追加できます。

    [Windows のセキュリティ](https://yamato-security.github.io/kumade/ja/collection/security/)では、追加のログ、スキャン記録、アプリケーション制御ポリシー（`--security-logs`）と、追加の隔離ファイル、調査対象のファイル、設定（`--security-content`）を個別に指定できます。どちらも既定では無効です。Defender の隔離データは引き続き既定の収集対象です。

    [Windows のネットワーク](https://yamato-security.github.io/kumade/ja/collection/network/)では、ネットワークと VPN のログ（`--network-logs`）、設定（`--network-profiles`）、印刷待ちのジョブ（`--print-jobs`）、Apple デバイスのバックアップ（`--mobile-backups`）を個別に追加できます。いずれも既定では無効です。

    [Windows のリモートアクセス](https://yamato-security.github.io/kumade/ja/collection/remote/)では、接続ログ（`--remote-logs`）、設定（`--remote-profiles`）、セッションの内容（`--remote-content`）、一部のプログラムとスクリプト（`--remote-binaries`）を個別に追加できます。いずれも既定では無効です。

    [Windows の診断ログ](https://yamato-security.github.io/kumade/ja/collection/logs/)では、管理エージェントや Office のログ（`--system-logs`）、ETW とパフォーマンスのトレース（`--system-traces`）、WER の添付ファイル（`--wer-content`）を個別に追加できます。

    [Windows のアカウント活動](https://yamato-security.github.io/kumade/ja/collection/accounts/)ではイベントとクライアントログ（`--account-logs`）、設定とエイリアス（`--account-profiles`）、コマンド履歴（`--account-history`）を分けて選択できます。いずれも既定では無効です。

    [Windows の永続化の証拠](https://yamato-security.github.io/kumade/ja/collection/persistence/)として起動ファイル、バイナリ、ドライバー、WMI バックアップを追加できます。Persistence Hunter はセーフモードのシェルと従来版 Outlook の VBA プロジェクトも確認します。

    [Windows のファイル操作と転送](https://yamato-security.github.io/kumade/ja/collection/files/)では、索引や転送履歴を、文書の復旧データ、画面キャプチャ、同期フォルダーの内容と分けて選択できます。

    [Windows の実行履歴とコマンド履歴](https://yamato-security.github.io/kumade/ja/collection/execution/)では、アプリの痕跡、シェル履歴、ジョブの結果、保存されたクリップボードの記録を個別に収集できます。
10. **オフライン収集**　Linux のライブ USB で起動し、読み取り専用でマウントした Windows ボリュームから証拠を収集できます。リモートの端末から Linux マシンへ証拠を収集することもできます。
11. **NTFS の読み取り専用アクセス**　通常の方法では開けないファイルや隠れた NTFS メタデータを直接読み取ります。常駐・非常駐データ、名前付きストリーム、スパースファイルの論理データに対応します。
12. **並列取得と検証**　コピーとハッシュ計算に使うバッファーの大きさを制限し、対応する保存先ではスパース形式を使います。SHA-256 で検証し、元のアクセス・更新時刻を保持して、取得元情報を別に記録します。
13. **JSONL／CSV のマニフェスト**　各系統の収集状況、失敗、メタデータの整合性検証用ハッシュを記録します。検証機能は、取得後に改変されたデータや、安全でないマニフェスト内のパスを検出して拒否します。
14. **[NTFS 形式の VHDX 出力](docs/vhdx-output.md)**　動的拡張イメージに直接書き込み、NTFS の代替データストリーム（ADS）と対応するメタデータを保持します。
15. **[圧縮 E01 出力](docs/e01-output.md)**　VHDX と同じ NTFS メタデータを保持し、分割 EWF1 セグメントに出力します。ハッシュを自動で検証し、結果を記録します。
16. **[Amazon S3](docs/S3.md)／[SFTP](docs/SFTP.md) への転送**　S3 では一時的な AWS 認証情報を、SFTP ではアップロード専用の一時アカウントを使います。転送先のデータを読み返して検証できます。
17. **[ZIP 出力](docs/output/zip.md)**　Deflate 圧縮と ZIP64 に対応し、読み戻して SHA-256 を照合します。age の公開鍵を指定すると、耐量子暗号で ZIP 全体を暗号化できます（`-Z`）。鍵ペアの作成（[`create-encryption-keys`](docs/commands/create-encryption-keys.md)）も復号（[`decrypt`](docs/commands/decrypt.md)）も Kumade だけで行えます。 [VHDX または E01 の全セグメント](docs/output/zip.md#packaging-images)も 1 つの ZIP にまとめて暗号化できます。`--zip-split-mib` を指定すると、どの ZIP も上限サイズ以下の番号付きファイルに[分割](docs/output/zip.md#split-archives)できます。
18. **[IIS ログの Sigma スキャン](docs/commands/sigma-scan.md)**　`sigma-scan` は、稼働中のサーバー、マウントしたボリューム、ディスクイメージ、ログフォルダーにある IIS の Web ログを、内蔵の NemesIIS、IIS2Bleed、CVE-2026-105519、SigmaHQ の Web サーバールール（相関ルールを含む）と照合します。ログを先にコピーする必要はありません。

19. **[YARA ファイルスキャン](docs/commands/scan-files.ja.md)**　`scan-files` で稼働中のボリューム、ディレクトリ、またはファイルを調べます。`collect` に `--scan-files` を追加すると、一致したファイルを保全してスキャン時と収集時の SHA-256 を照合します。

20. **[永続化の調査](docs/commands/hunt-persistence.ja.md)**　`hunt-persistence` は稼働中の Windows で Run キー、サービス、スケジュールタスク、WMI イベントサブスクリプションなどを 136 種類のチェックで調べます。各項目に重要度を付け、`MEDIUM` と `HIGH` をアラートとして表示します。`collect` も既定で同じ調査を実行し、`LOW` 以上の項目に関連するファイルを保存します。

## 謝辞

本ツールは、[@tadmaddad](https://x.com/tadmaddad) 氏が開発した
[Washizukami-Collector](https://github.com/tadmaddad/Washizukami-Collector)
に着想を得て開発しました。

ほかにも、次の成果を活用しています。

- アーティファクトの収集場所を取り入れた、Michael Abbassat 氏の [artefacts.sh](https://artefacts.sh/)。
- IIS ルールの元になった [Sigma](https://github.com/SigmaHQ/sigma)、SigmaHQ のコミュニティー、IIS の検知ルールの作者（[Sigma ルールの出典](THIRD_PARTY_NOTICES/sigma/README.md)を参照）。
- YARA のルールパッケージを提供する [YARA Forge](https://yarahq.github.io/) と、それを評価する [Boreal](https://github.com/vthib/boreal)。
- 永続化のチェック項目の元になった、Hexastrike の [PyrsistenceSniper](https://github.com/Hexastrike/PyrsistenceSniper)。
- ライブレスポンスのアーティファクトの参考にした [Velociraptor](https://docs.velociraptor.app/)。

参考にしたその他のプロジェクト、ライブラリ、テストデータは、[謝辞の詳細](docs/resources/acknowledgements.ja.md)に記載しています。

# 詳細ドキュメント

**[Kumade の詳細ドキュメントを読む](https://yamato-security.github.io/kumade/ja/)**
