# ディレクトリ構成 { #directory-layout }

実行するたびに、UTC の開始時刻を使った新しい `<Hostname>_YYYY-MM-DD_HH-MM-SS` ディレクトリが作成されます。既存の収集は上書きされません。ファイルは、収集元のドライブレターのフォルダーの下に、元の相対パスで配置されます。ドライブレターのないボリュームには、固定の `Volume-<id>` フォルダーを使います。

`--case IR-042 --case-in-name` を指定すると、自動生成されるフォルダー名の末尾に `_IR-042` が付きます。[案件情報](../collection-wizard.md#case-information)を記録するだけの場合、フォルダー名は変わりません。

```text
HOST01_2026-11-25_09-00-00/
  C/
    Windows/System32/config/SYSTEM
    Windows/System32/drivers/etc/hosts
    $MFT
    $Extend/$UsnJrnl/$J
  D/
    $MFT
  LiveInfo/
  Memory/
  ScanResults/
    Persistence.csv
    PersistenceCoverage.csv
    PersistenceSummary.json
    UnsignedPE.csv
    HighEntropyBinaries.csv
    YaraFileDetections.csv
    YaraScan/
  Kumade/
    Plan.json
    Run.json
    Manifest.csv
    Manifest.jsonl
    Coverage.csv
    DiscoveryIssues.csv
    Errors.csv
    Summary.json
    Seal.json
  client_info.json
```

これは例です。実際に存在するのは、選択され、該当し、正常に保持されたパスだけです。オプション機能のディレクトリは、コマンドとその結果によって異なります。ライブ収集では通常、すべての固定収集元ボリュームで、選択したカタログのファミリーをすべて確認します。`D:` が本質的に NTFS メタデータに限定されるわけではありません。

最上位には、3 種類の内容があります。

- **証拠。** ドライブのフォルダーには、コピーしたファイルが入ります。`LiveInfo` にはライブインベントリ、`Memory` には RAM の取得結果が入ります。
- **`ScanResults`。** 調査はここから始めてください。永続化の調査結果と、オプションのスキャンのレポートが入ります。`UnsignedPE` は署名のないプログラム、`HighEntropyBinaries` はパックされたプログラム、`YaraFileDetections` はファイルの YARA 一致、`YaraScan` はプロセススキャンの結果です。各スキャンのファイルは、そのスキャンを実行したときだけ作成されます。
- **`Kumade`。** Kumade 自身による収集の記録です。計画、実行時の設定、マニフェスト、カバレッジ、エラー、サマリー、シールが入ります。何を収集し、何が失敗し、その理由が何かを確認するときに開いてください。`kumade verify` もこれらを読み取ります。各ファイルの説明は[検証](verification.md)を参照してください。

Juntei が収集とそのコンピューターを認識できるように、`client_info.json` は最上位に置かれます。Kumade 1.1 以前は、記録とスキャンのレポートを最上位のドライブのフォルダーの横に保存していました。そのような収集も `verify` で検証できます。

## 収集元と保存先のボリューム { #source-and-destination-volumes }

収集対象のボリュームに結果を書き込もうとすると、Kumade は書き込み前に停止します。同じボリュームに書き込むと、ファイルシステムのメタデータが変わり、復元できたはずの削除データを上書きするおそれがあります。外付けの証拠保存用ドライブなど、別のボリュームを使用してください。リスクを承知で続行する場合は、明示的に許可します。

```powershell
.\kumade.exe collect --volume C: -o C:\Evidence --allow-same-volume-output
```

この確認はディレクトリ、ZIP、VHDX、E01、`collect-test` の保存先、SFTP/S3 のローカル作業領域、別途指定した RAM の一時保存先に適用されます。ライブ収集の自動探索では、保存先、SFTP/S3 の一時領域、RAM の一時保存先にした追加ドライブは除外され、稼働中の Windows のボリュームは既定で収集対象に残ります。出力先またはアップロード用作業領域は、ウィザードの最初の質問の前に確認します。RAM の取得とライブインベントリの選択後、その選択で使う一時保存先を確認してから、VSS の質問と収集サイズの見積もりに進みます。両方とも無効なら、別途指定した一時保存先のドライブも収集対象に残ります。計画の作成だけなら、そのドライブも収集対象に残ります。明示的に選択したボリュームも保存先と照合します。オフライン収集では、このオプションで同じボリュームの別フォルダーに保存できますが、収集元と保存先のディレクトリツリーを重ねることはできません。パーティションイメージの作成とライブ S3 収集の復旧用作業領域には、引き続き別の保存先が必要です。

ライブ収集の探索では、既定でリムーバブルメディアを除外し、ファイルシステムを読み取れないボリューム（未フォーマットのボリュームや、BitLocker でロックされたボリュームを含む）を記録します。

選択した各固定ボリュームで、Kumade は要求されたカタログのファミリーを確認します。これには、`ProfileList` に記載されたユーザープロファイル、`$Recycle.Bin`、データドライブ上の IIS ログや SQL Server ログが含まれることがあります。NTFS では、`$MFT`、`$LogFile`、USN ジャーナルのストリーム `$J` と `$Max`、`$Secure:$SDS`、`$Boot`、`$Bitmap` も探します。選択を絞り込むには `--artifact <ID>` を使います。シールされた `client_info.json` によって、Juntei はドライブのフォルダーを 1 台のコンピューターに関連付けられます。[収集の解析](analysis.md)

IIS では、有効な `applicationHost.config` を読み取ります。`redirection.config` で指定されたローカルの共有構成と、`configSource` で指定された外部の `sites`・`log` セクションにも対応します。選択したボリュームから、サイト別の HTTP・FTP ログ、失敗した要求のトレース、集中ログを収集します。構成ファイルが D ドライブにあっても、`%SystemDrive%` は Windows のシステムボリュームを指します。オフラインのディレクトリを指定する際は、元のドライブ文字が分かっていれば `C`、`D` などの名前を使用してください。ドライブ文字を特定できない場合、ネットワーク共有を参照している場合、構成を読み取れない場合は、収集計画の検出時の問題を確認してください。イメージ内のパーティション番号だけから元のドライブ文字を特定することはできません。

ドメインコントローラーでは、Active Directory のデータベースの保存場所も確認します。`HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters` の `DSA Database file`、`Database log files path`、`DSA Working Directory` の値によって、`ntds.dit`、トランザクションログ、チェックポイントファイルが `Windows\NTDS` 以外の場所（多くの場合は別のドライブ）に移動されていることがあります。これらの値は、稼働中のシステムではレジストリから、ディレクトリやディスクイメージの入力では `SYSTEM` ハイブの現在のコントロールセットから読み取ります。指定された各フォルダーでは、`windows.dc` としてデータベースのファイル（`ntds.dit`、`edb*.log`、`edb*.jrs`、`edb.chk`、`temp.edb`、`*.jfm`）だけを収集します。`C:\Windows\Logs` のように他のログも置かれるフォルダーがあるため、フォルダー全体は収集しません。イメージでは[ドライブ文字の対応関係](../collection/offline.md#mapping-windows-drive-letters)を使って別のパーティション上のパスもたどります。システムボリュームの文字が不明な場合、NTDS の検出時に `SOFTWARE` ハイブの `SystemRoot` を参照して、そのボリューム上のパスを特定できます。手動指定が優先されます。対応関係が不明なドライブ、ネットワーク共有、収集対象外のパスは、指定元のレジストリ値とともに検出時の問題に記録します。

解析時に同じ保存先を特定できるように、`SYSTEM` ハイブとそのトランザクションログも一緒に保管してください。個別に収集する場合は `-a windows.dc -a windows.registry.system` を指定します。オフラインのボリュームや VSS スナップショットでは、`Select\Current` が示すコントロールセットを使います。保存先が見つからない場合や設定に誤りがある場合、ハイブを復旧できない場合は `DiscoveryIssues.csv` を確認してください。保存先を変更した場合は、`Windows\NTDS` の配下でも指定先を確認します。NTDS のレジストリ値の一部を読み取れない場合はエラーを記録し、読み取れた値に従って収集を続けます。未反映の変更があるハイブを復旧できない場合も、読み取れる NTDS の設定に従って収集し、設定が古い可能性を報告します。

## 名前とタイムスタンプ { #names-and-timestamps }

Windows で使えない名前は、元に戻せる形式でエンコードされます。ディレクトリモードで非常に長いパスになる場合は、マニフェストで対応付けたハッシュのパスを使うことがあります。短縮されたファイル名から取得元を推測せず、`SourcePath`、`StreamName`、`RelativeOutputPath` を確認してください。

通常のディレクトリへのコピーでは、対応している場合に、収集元のアクセス時刻と更新時刻を復元します。それ以外の収集元のタイムスタンプやセキュリティに関する観測結果は、マニフェストと一覧に残ります。解析者から見える作成時刻や ACL が、収集元の元の値であるとは限りません。[NTFS コンテナー](../vhdx-output.md)は保持の仕組みが異なり、その制限も文書化されています。


### Windows のアプリ実行エイリアス { #windows-app-execution-aliases }

Windows では、`WindowsApps/ActionsMcpHost.exe` のようなファイルが、名前のないデータストリームが空のアプリ実行エイリアスである場合があります。Kumade は、その Windows のリパースレコード全体（タグ `0x8000001B`、ヘッダー、ペイロード）を、実行されないバイナリファイルとして `ReparsePoints/` の下に保存します。`Manifest.csv` では、`Method` を `AppExecLink` または `VssAppExecLink` で絞り込んでください。`SourcePath` は元のエイリアス、`RelativeOutputPath` は保存したレコードの場所を示し、`SHA-256` は保存したバイトを対象とします。このレコードからパッケージと対象のアプリケーションを特定できますが、実行されたことの証明にはならず、対象のプログラムの内容も含みません。
