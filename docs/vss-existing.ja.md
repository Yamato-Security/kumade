# 過去の VSS スナップショット { #historical-vss-snapshots }

**`--vss-snapshots`** を使うと、現在の収集元ボリューム**と、既存の過去のシャドウコピー**から、選択したアーティファクトを収集します。既定では無効です。既存のスナップショットを一覧表示したり読み取ったりしても、新しいコピーの作成、削除、属性の変更、所有権の取得は行いません。ネイティブの Windows で、管理者として実行してください。

収集ウィザードで既存のスナップショットを含めるには、`Historical VSS snapshots?` に **Yes** と答えます。安定したコピーについての別の質問は、新しいスナップショットを作成するかどうかを決めるものです。

## 収集する前に一覧を確認する { #list-before-collecting }

```powershell
.\kumade.exe list-vss --all
.\kumade.exe list-vss --volume C:
.\kumade.exe list-vss --volume C: -o E:\Snapshots.csv
.\kumade.exe list-vss --volume C: -t jsonl
```

既定では表形式で表示します。`-o` は新しいファイルに書き出し、既存のファイルがある場合は拒否します。既定の形式は CSV で、拡張子が `.json` または `.jsonl` の場合はその形式と判断します。`-t csv`、`-t json`、`-t jsonl` で形式を明示的に選択できます。`-t` を指定して `-o` を指定しない場合、標準出力にはバナーなしで構造化された出力が表示されます。

| フィールド | 意味 |
|---|---|
| `SnapshotId` | シャドウコピーの固定の GUID |
| `SnapshotSetId` | 元のセットの GUID。セットは複数のボリュームにまたがることがあります |
| `OriginalVolume` | 収集元との照合に使う、元のボリュームの GUID パス |
| `VolumePaths` | 現在のドライブ文字やマウントポイント（セミコロン区切り）。空の場合もあります |
| `CreatedUtc` | プロバイダーが報告した作成時刻（UTC） |
| `DeviceObject` | ファイルの読み取りに使うスナップショットのデバイスパス |
| `ProviderId` | プロバイダーの GUID |
| `Attributes` | VSS のビットマスク。アプリケーション整合性の証明ではありません |
| `RootReadable` | 現在ルートを列挙できるかどうか。個々のファイルは失敗する場合があります |

一覧表示では、すべてのコンテキストを対象に、ローカルの VSS が把握している完了済みのスナップショットを問い合わせます。未完了のコピーはスキップします。`RootReadable` は、現在アクセスできるローカルのデバイスを示します。一覧表示はスナップショットをエクスポートするものではなく、後で収集するときまでスナップショットが残っていることも保証しません。

## 過去のコピーを選択する { #select-historical-copies }

```powershell
# Current artifacts plus all available snapshots of C:
.\kumade.exe collect --no-wizard --volume C: --vss-snapshots -o E:\Evidence

# Newest historical snapshot of each selected source volume:
.\kumade.exe collect --no-wizard --vss-snapshots newest -o E:\Evidence

# Newest three historical snapshots per selected volume:
.\kumade.exe collect --no-wizard --volume C: --vss-snapshots 3 -o E:\Evidence

# Select a SnapshotId obtained from list-vss:
.\kumade.exe collect --no-wizard --volume C: --vss-snapshots 01234567-89ab-cdef-0123-456789abcdef -o E:\Evidence

# Plan only; no payload copy or new snapshot:
.\kumade.exe collect-test --volume C: --vss-snapshots all --artifact windows.eventlogs -o E:\Plans\History
```

指定できる値は、`all`（フラグだけを指定した場合の既定値）、`newest`、**ボリュームごと**の件数（正の整数）、スナップショットの GUID 1 つのいずれかです。`--volume` は、現在と過去の両方のディスクの収集元を絞り込みます。その範囲外の GUID を指定するとエラーになります。`all`/`newest` で利用できるコピーが 0 件の場合は 0 件として報告し、現在の収集元からの収集は続行します。

通常のカタログ、`--artifact`、ページングの既定値、出力オプションが適用されます。検索するのは、選択したアーティファクトのパスだけです。この機能には、ローカルの稼働中の Windows ボリュームが必要です。`--source` で指定したオフラインのディレクトリでは、VSS を列挙できません。オフラインのディスクイメージ内にある過去のシャドウストレージも解析しません。

## 出力と取得元情報 { #output-and-provenance }

```text
<HOST>_<DATE>/
  C/Windows/...
  C-VSS-20261020T090000Z-<SNAPSHOT-GUID>/Windows/...
  C-VSS-20261021T090000Z-<SNAPSHOT-GUID>/Windows/...
```

完全な GUID を使うことで、同じ秒に作成されたスナップショット同士で名前が衝突するのを防ぎます。ラベルは現在のボリュームの割り当てを反映しており、過去のドライブ文字と一致するとは限りません。`Plan.json` には、ボリューム、スナップショット・セット・プロバイダーの ID、完全な作成時刻、デバイスパス、`OwnedByCollector: false` を記録します。過去のスナップショットの整合性は `UnknownHistorical`、`WritersParticipated` は `null` です。属性だけでは、ライターが関与したことは証明できません。Kumade が新しく作成したスナップショットは、`OwnedByCollector: true`、`CrashConsistent`、`WritersParticipated: false` になります。所有権の情報がない古いメタデータも、引き続き読み取れます。

マニフェストの行は過去の収集元を示し、`VssNativeRead` または `VssRawNTFS` を使います。**別々のスナップショットにある同一のバージョンも、それぞれ個別に保持します。** 重複を確認するには、ハッシュを比較してください。スナップショットが多いと、転送量や出力サイズが大幅に増える可能性があります。

## モードの組み合わせと制約 { #combining-modes-and-limitations }

`--create-vss-snapshot` だけを指定した場合は、現在のファイルを安定して読み取るための一時的なスナップショットを作成し、過去のコピーは収集しません。`--create-vss-snapshot --vss-snapshots all` では両方を行います。過去のスナップショットの選択は、新しいセットを作成する前に確定します。クリーンアップするのは新しいセットだけで、既存のコピーを削除や所有権の API に渡すことはありません。

新しいスナップショットを作成するとシャドウストレージを消費し、Windows の保持ポリシーによって古いコピーが削除されることがあります。また、別の要求元がコピーを解放したときに消えることもあります。Kumade はコピーを固定することも、そのストレージのサイズを変更することもできません。利用できない収集元や消えた収集元は報告され、稼働中の内容で黙って代用することはありません。過去のデータの保全を優先するには、`--create-vss-snapshot` を指定せずに既存のコピーを収集してから、別の実行で新しいスナップショットを要求してください。

過去のコピーには、消去されたログ、置き換えられたハイブ、スナップショットの作成後に削除されたファイルが残っていることがあります。何が得られるかは、保持されているコピーとその内容によって異なります。スナップショットから除外されるページングや休止状態の内容については、[VSS による取得](vss.md)で説明した制約がそのまま当てはまります。

[Microsoft: 列挙](https://learn.microsoft.com/en-us/windows/win32/api/vsbackup/nf-vsbackup-ivssbackupcomponents-query) ·
[Microsoft: スナップショットのコンテキスト](https://learn.microsoft.com/en-us/windows/win32/vss/shadow-copy-context-configurations) ·
[Microsoft: スナップショットのプロパティ](https://learn.microsoft.com/en-us/windows/win32/api/vss/ns-vss-vss_snapshot_prop)
