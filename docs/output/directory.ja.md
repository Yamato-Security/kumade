# ディレクトリ構成 { #directory-layout }

実行するたびに、UTC の開始時刻を使った新しい `<Hostname>_YYYY-MM-DD_HH-MM-SS` ディレクトリが作成されます。既存の収集は上書きされません。ファイルは、収集元のドライブレターのフォルダーの下に、元の相対パスで配置されます。ドライブレターのないボリュームには、固定の `Volume-<id>` フォルダーを使います。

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
  YaraScan/
  client_info.json
  Plan.json
  Run.json
  Manifest.csv
  Manifest.jsonl
  Coverage.csv
  DiscoveryIssues.csv
  Errors.csv
  Summary.json
  Seal.json
```

これは例です。実際に存在するのは、選択され、該当し、正常に保持されたパスだけです。オプション機能のディレクトリは、コマンドとその結果によって異なります。ライブ収集では通常、すべての固定収集元ボリュームで、選択したカタログのファミリーをすべて確認します。`D:` が本質的に NTFS メタデータに限定されるわけではありません。

## 収集元と保存先のボリューム { #source-and-destination-volumes }

保存先のボリュームは、稼働中の Windows がインストールされているボリュームでない限り、ライブ収集の探索から除外されます。そのシステムボリュームに保存先を置いた場合、そのボリュームはライブの収集元のままであり、出力の書き込みによって端末の状態が変わります。外部ストレージを使い、収集元と保存先に関する通知を確認してください。Kumade はボリュームの識別情報を比較するため、同じ保存先を指す GUID パスや別のマウントポイントも、同じボリュームとして扱います。ライブ収集の探索では、既定でリムーバブルメディアを除外し、ファイルシステムを読み取れないボリューム（未フォーマットのボリュームや、BitLocker でロックされたボリュームを含む）を記録します。

選択した各固定ボリュームで、Kumade は要求されたカタログのファミリーを確認します。これには、`ProfileList` に記載されたユーザープロファイル、`$Recycle.Bin`、データドライブ上の IIS ログや SQL Server ログが含まれることがあります。NTFS では、`$MFT`、`$LogFile`、USN ジャーナルのストリーム `$J` と `$Max`、`$Secure:$SDS`、`$Boot`、`$Bitmap` も探します。選択を絞り込むには `--artifact <ID>` を使います。シールされた `client_info.json` によって、Juntei はドライブのフォルダーを 1 台のコンピューターに関連付けられます。[収集の解析](analysis.md)

## 名前とタイムスタンプ { #names-and-timestamps }

Windows で使えない名前は、元に戻せる形式でエンコードされます。ディレクトリモードで非常に長いパスになる場合は、マニフェストで対応付けたハッシュのパスを使うことがあります。短縮されたファイル名から取得元を推測せず、`SourcePath`、`StreamName`、`RelativeOutputPath` を確認してください。

通常のディレクトリへのコピーでは、対応している場合に、収集元のアクセス時刻と更新時刻を復元します。それ以外の収集元のタイムスタンプやセキュリティに関する観測結果は、マニフェストと一覧に残ります。解析者から見える作成時刻や ACL が、収集元の元の値であるとは限りません。[NTFS コンテナー](../vhdx-output.md)は保持の仕組みが異なり、その制限も文書化されています。


### Windows のアプリ実行エイリアス { #windows-app-execution-aliases }

Windows では、`WindowsApps/ActionsMcpHost.exe` のようなファイルが、名前のないデータストリームが空のアプリ実行エイリアスである場合があります。Kumade は、その Windows のリパースレコード全体（タグ `0x8000001B`、ヘッダー、ペイロード）を、実行されないバイナリファイルとして `ReparsePoints/` の下に保存します。`Manifest.csv` では、`Method` を `AppExecLink` または `VssAppExecLink` で絞り込んでください。`SourcePath` は元のエイリアス、`RelativeOutputPath` は保存したレコードの場所を示し、`SHA-256` は保存したバイトを対象とします。このレコードからパッケージと対象のアプリケーションを特定できますが、実行されたことの証明にはならず、対象のプログラムの内容も含みません。
