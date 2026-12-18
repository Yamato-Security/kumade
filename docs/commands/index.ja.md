# コマンド { #commands }

`kumade.exe` または `kumade.exe -h` を実行すると、コマンドの一覧が表示されます。`kumade.exe check-support` を実行すると、対応状況のレポートが表示されます。各コマンドに `-h` を付けると、使い方とオプションを確認できます。収集用のオプションは、`collect` サブコマンドを省略しても使えます。

[短縮オプション一覧と使用例](../getting-started/common-use-cases.md#short-options)

| コマンド | 用途 |
|---|---|
| [`check-support`](check-support.md) | プラットフォームの対応状況と取得の前提条件を確認する |
| [`collect`](collect.md) | DFIR アーティファクトを収集する |
| [`collect-test`](collect-test.md) | 証拠をコピーせずにファイルを探索し、収集計画を書き出す |
| [`create-encryption-keys`](create-encryption-keys.md) | ZIP の暗号化に使う耐量子暗号の鍵ペアを作成する |
| [`custom-collector`](custom-collector.md) | 収集の質問に答え、その収集を実行する Windows のショートカットを保存する |
| [`decrypt`](decrypt.md) | 暗号化した収集結果を分析用の端末で ZIP に復号する |
| [`forensic-copy`](forensic-copy.md) | Windows または Linux で、パーティションのビット単位のイメージを作成する |
| [`hunt-persistence`](hunt-persistence.md) | 永続化のエントリを洗い出し、疑わしさを評価して CSV に保存する |
| [`list-artifacts`](list-artifacts.md) | 対応している DFIR アーティファクトを一覧表示する |
| [`list-vss`](list-vss.md) | ローカルのボリュームシャドウコピーを一覧表示する |
| [`live-info`](live-info.md) | 稼働中の Windows からライブレスポンス情報を取得する |
| [`receive-sftp`](receive-sftp.md) | アップロード専用の一時 SFTP アカウントで証拠を受信する |
| [`resume-s3`](resume-s3.md) | 保護された作業領域から、元の収集元を読み直さずに S3 への段階的なアップロードを再開する |
| [`scan-files`](scan-files.md) | 稼働中の Windows ボリューム、ディレクトリ、またはファイルを YARA でスキャンする |
| [`scan-processes`](scan-processes.md) | 実行中の Windows プロセスを、YARA Forge またはローカルの YARA ルールでスキャンする |
| [`sigma-scan`](sigma-scan.md) | ライブのシステムまたはオフラインの証拠にある IIS の Web ログを、Sigma ルールでスキャンする |
| [`update-rules`](update-rules.md) | 圧縮された YARA Forge のルールパッケージをダウンロード・更新する |
| [`verify`](verify.md) | ローカルにある Kumade の収集結果の整合性を検証する |
| [`verify-delivery`](verify-delivery.md) | SFTP で転送された証拠をローカルで検証し、必要に応じてファイルを復元する |
| [`verify-s3`](verify-s3.md) | S3 上の収集結果を転送時のハッシュで検証し、必要に応じて復元する |

[Windows 版のコマンド一覧](help/kumade.txt) · [Linux 版のコマンド一覧](help/kumade-linux.txt)。Linux 版では、マウントしていないパーティションのイメージ取得と、マウントした Windows ボリュームからのアーティファクト収集ができます。稼働中のシステム情報の取得、VSS、プロセスメモリのスキャンには Windows が必要です。[オフライン収集](../collection/offline.md)を参照してください。

これらのページは、現在のソースコードの動作を説明しています。同じバージョン番号のリリースでも、最近追加されたオプションに対応していない場合があります。

まずは[インストール](../getting-started/index.md)または[初めての収集](../getting-started/first-collection.md)から始めてください。
