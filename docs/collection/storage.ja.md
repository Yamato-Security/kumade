# Windows ストレージ { #windows-storage }

ブート構成データ、MFT ミラー、ファイル同期の痕跡を調べる場合は、まず `--storage` を指定します。Linux ディストリビューション、カーネルダンプ、シャドウコピーの保存ファイルをまとめてコピーする必要はありません。基本的な NTFS の記録だけで十分な場合は、[既定の収集](index.md)を使います。

## 収集範囲の選択 { #choose-the-scope }

| 選択項目 | 既定 | 追加する収集対象 |
|---|---|---|
| [ストレージ](catalogue.md#storage) · `--storage` | 無効 | NTFS メタデータ、ブート構成やパッケージのハイブ、暗号化設定、同期記録、WSL の設定に関する 9 個の定義。 |
| [ストレージのデータ](catalogue.md#storage-content) · `--storage-content` | 無効 | Windows の署名カタログと既存のカーネルライブダンプに関する 2 個の定義。 |
| [WSL](catalogue.md#wsl) · `--wsl` | 無効 | Windows Subsystem for Linux のディストリビューションに関する 2 個の定義。ディスク 1 つに Linux 環境全体が含まれる場合があります。 |
| [VSS の保存ファイル](catalogue.md#vss-store-files) · `--vss-store-files` | 無効 | ボリューム シャドウ コピー サービスのカタログと差分ファイルに関する 2 個の定義。非常に大きくなる場合があります。 |

[ウィザード](../collection-wizard.md)には、対象ファイルが見つかったグループごとに推定サイズが表示されます。`?` を入力すると説明を確認できます。[カスタムコレクター](../commands/custom-collector.md)では、ショートカットを作成する端末をスキャンせずに同じ選択内容を保存できます。

**他のグループとの重複を確認してください。** [ソフトウェアの収集](software.md)でも、ブート構成データと Helium ハイブが対象になります。WSL の収集が無効でも、`--appx-packages` でパッケージ全体を選ぶと、パッケージとしてインストールされた WSL ディストリビューションが含まれる場合があります。複数の定義に一致したファイルは、合計サイズには 1 回だけ加算され、保存も 1 回だけ行われます。一致したすべての ID が `Manifest.jsonl` の `ArtifactIds` に記録されます。

## 使用例 { #examples }

4 グループすべてを追加した場合の収集計画を確認します。`Plan-Files.csv` で大容量のディスク、機密データ、想定外の保存場所を確認してください。収集前に、収集の許可、空き容量、[出力の暗号化](../output/zip.md#post-quantum-encryption)を確認します。

```powershell
.\kumade.exe collect-test -w --storage --storage-content --wsl --vss-store-files --plan-format csv -o E:\Plans\Storage
```

Windows での通常の収集にメタデータを追加します。

```powershell
.\kumade.exe collect -w --storage --zip E:\Evidence\Storage.zip
```

ディスク上の収集対象をグループ単位で絞るには、`-a windows.storage`、`-a windows.storage-content`、`-a windows.wsl`、`-a windows.vss-store-files` を使います。複数の ID を指定するには `-a` を繰り返します。次の例では[オフラインイメージ](offline.md#disk-images)から MFT とそのミラーを収集します。DD イメージでも同様です。

```powershell
.\kumade.exe collect -w -P -i D:\Images\Workstation.E01 -a windows.ntfs.mft -a windows.ntfs.mirror --zip E:\Evidence\MFT.zip
```

任意の場所にインポートした WSL 環境は、`ext4.vhdx` または `rootfs` を含むディレクトリを `-d` で指定します。

```powershell
.\kumade.exe collect -w -P -d D:\Distributions\Example -a windows.wsl --zip E:\Evidence\WSL.zip
```

## 個別の収集対象 { #individual-selections }

| ID | 収集対象と解釈 |
|---|---|
| `windows.ntfs.mirror` | `$MFTMirr` は MFT の先頭部分のレコードを複製したものです。`$MFT` 全体の代わりにはなりません。NTFS メタデータだけを収集する追加ボリュームでは、このグループのうち本定義だけが対象になります。 |
| `windows.storage.usn-exports`、`windows.storage.ntfs-exports` | `$Extend\$J`、`$Extend\$Max`、`$Secure_$SDS`、`$Extend\$RmMetadata\$TxfLog\$T` という名前でエクスポートされた通常のファイルです。元の名前付きストリームは既存の NTFS 定義で読み取ります。 |
| `windows.storage.bcd`、`windows.storage.package-hives` | ブート構成データ、ユーザー別のパッケージハイブとそのトランザクションログです。稼働中の Windows では [FAT32 上でロックされたブートファイル](locked-files.md#locked-boot-files-on-fat32) も読み取れます。オフラインの FAT32 は読み取り専用でマウントしたディレクトリを指定します。イメージ内の検索対象は NTFS です。 |
| `windows.storage.encryption` | VeraCrypt と TrueCrypt の `Configuration.xml` に保存された設定です。ボリュームが実際にマウントされたかどうかは、他の証拠と照合して判断します。 |
| `windows.storage.synctrayzor`、`windows.storage.megacmd` | SyncTrayzor の設定、バックアップ、ログと、MEGAcmd のサーバーログ、同期記録、バックアップ記録、設定です。実際の転送の有無はタイムスタンプとログで確認します。 |
| `windows.storage.wsl-config` | ユーザーの `.wslconfig` です。ディストリビューションの内容とは別に収集できます。 |
| `windows.storage-content.catroot`、`windows.storage-content.live-kernel` | `CatRoot` 配下の `.cat` ファイルと、`LiveKernelReports` 直下またはその 1 階層下にある既存の `.dmp` ファイルです。ダンプにはメモリ内の機密情報が含まれる場合があります。 |
| `windows.wsl.disks`、`windows.wsl.rootfs` | 既知の保存場所にある WSL 2 の仮想ディスクと WSL 1 のディレクトリツリーです。仮想ディスク内の Linux ファイルシステムを開かずに対象データをコピーします。 |
| `windows.vss-store-files.catalog`、`windows.vss-store-files.stores` | `System Volume Information` 内の VSS 識別子が付いたカタログと差分ファイルです。同じディレクトリ内の他のファイルには、別の収集定義が必要です。 |

**初期の Windows 10 におけるシェル履歴**　[WSL の初期ベータ版](https://learn.microsoft.com/en-us/archive/blogs/wsl/wsl-file-system-support) では、`%LOCALAPPDATA%\lxss` の直下に `rootfs`、`home`、`root` が並んでいます。Windows のボリュームまたはイメージを対象に `--wsl` を指定すると、これら 3 つのディレクトリを収集できます。`home\<user>\.bash_history` と `root\.bash_history` でコマンド履歴を確認してください。ホームディレクトリはディストリビューションの削除後も残る場合があるため、これだけでは WSL が現在もインストールされているとは判断できません。

## 制限事項と確認方法 { #limits-and-verification }

- **目的に合った VSS の操作を選びます。** Windows で新しいスナップショットを作成する場合は `--create-vss-snapshot`、選択したファイルの過去のバージョンを収集する場合は `--vss-snapshots` を使います。保存ファイルの収集だけではスナップショットの作成もマウントも行いません。特定の時点の復元には元のボリュームや他の差分ファイルが必要な場合があります。稼働中は収集中に内容が変わることがあります。
- **収集結果を確認します。** `Coverage.csv`、`DiscoveryIssues.csv`、`Errors.csv` を確認してください。アクセス制御、ファイルのロック、未マウントのパーティション、標準以外の保存先などが原因で収集できない場合があります。レジストリ値はハイブを収集した後にパーサーで確認します。
- **機密データの範囲を確認します。** ストレージの定義では、MEGAcmd のサインインセッションと EFS の秘密鍵ディレクトリを対象から外しています。使用中のページファイルは引き続き [RAM 取得](../memory-acquisition.md)で収集します。カタログは Windows Vista および Windows Server 2008 以降を対象としており、それ以前のシステムの復元用ディレクトリは含めません。

## 参考資料 { #references }

Michael Abbassat 氏の [Windows Storage](https://artefacts.sh/#windows?section=storage)（2026-12-19 版、[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)）をもとに、関連パスをグループ化し、ファイルの種類を限定して WSL の保存場所を追加しました。テストには合成データを使用しています。

Microsoft の [WSL ディスク](https://learn.microsoft.com/en-us/windows/wsl/disk-space)、[WSL の設定](https://learn.microsoft.com/en-us/windows/wsl/wsl-config)、[カーネルライブダンプ](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/kernel-live-dump-code-reference)、[ボリューム シャドウ コピー サービス](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)の資料も参照してください。
