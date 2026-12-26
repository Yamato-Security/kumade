# Windows ソフトウェア { #windows-software }

身に覚えのないソフトウェアのインストールを調べるときは、まず `--software` を指定します。パッケージマネージャーのログや AppX の登録情報を、既定で収集する Windows イベントログ、レジストリ、実行痕跡と照合してください。登録情報だけでは、誰かがそのプログラムを実行したかどうかは判断できません。

## 収集範囲の選択 { #choose-the-scope }

| 選択項目 | 既定 | 収集対象 |
|---|---|---|
| [既存のディスク収集](index.md) | **有効** | システムとユーザープロファイルのレジストリハイブ、パッケージアプリの `settings.dat`、グループポリシー、Panther のセットアップログ、Intune ログ、一部の一時ファイル。 |
| [ソフトウェア](catalogue.md#software) · `--software` | 無効 | インストール・更新履歴、パッケージの登録情報、互換性データベース、起動設定、アプリの利用状況に関する 18 個の定義。 |
| [ソフトウェアのデータ](catalogue.md#software-content) · `--software-content` | 無効 | npm とパッケージアプリのキャッシュ、Cortana のデータベース、Windows Subsystem for Android のユーザーディスクに関する 4 個の定義。 |
| [AppX パッケージ](catalogue.md#appx-packages) · `--appx-packages` | 無効 | コンピューターとユーザーのパッケージデータ、SystemApps、WindowsApps の削除用フォルダーを再帰的に収集する 4 個の定義。 |

3 つのオプションは個別に選択できます。[ウィザード](../collection-wizard.md)では、ファイルが見つかったグループごとにサイズが表示されます。`?` を入力すると詳細を確認できます。[カスタムコレクター](../commands/custom-collector.md)では、作成時に端末をスキャンせずに選択内容をショートカットに保存できます。

**パッケージを収集する前に対象範囲を確認してください。** ユーザーのパッケージフォルダーには、該当アプリの収集を無効にしていても、個人的なメッセージ、Cookie、キャッシュ、仮想ディスクが含まれる場合があります。たとえば、表の下 2 つのオプションはいずれも `userdata.vhdx` を収集対象にできます。両方を選んでも、合計サイズには 1 回だけ加算され、保存されるファイルも 1 つです。`Manifest.jsonl` の `ArtifactIds` には、一致した収集定義の ID がすべて記録されます。収集の許可、空き容量、[出力の暗号化](../output/zip.md#post-quantum-encryption)を確認してください。

## 使用例 { #examples }

3 つのオプションをすべて追加した場合の収集計画を CSV 形式で確認します。`Plan-Files.csv` で大容量ファイルや個人情報を含むファイルを確認してから、収集範囲を決めてください。

```powershell
.\kumade.exe collect-test -w --software --software-content --appx-packages --plan-format csv -o E:\Plans\Software
```

Windows での通常の収集にソフトウェアの利用状況を追加します。キャッシュやパッケージフォルダー全体の追加収集は行いません。

```powershell
.\kumade.exe collect -w --software --zip E:\Evidence\Software.zip
```

ディスク上の収集対象をグループ単位で絞るには `-a windows.software`、`-a windows.software-content`、`-a windows.appx-packages` を使います。複数の ID を指定するには `-a` を繰り返します。次の例では、パッケージの登録データベースとレジストリハイブを選択します。稼働中の Windows では `-L` でライブ情報の収集を、`-P` で永続化の調査を省略します。

```powershell
.\kumade.exe collect -w -L -P -a windows.software.apprepository -a windows.software.package-registry -o E:\Evidence
```

[オフラインイメージ](offline.md#disk-images)で更新履歴を調べるには、Windows Update のデータと既存のシステムおよびユーザープロファイルのハイブを明示的に選択します。DD イメージにも同じコマンドを使えます。

```powershell
.\kumade.exe collect -w -P -i D:\Images\Workstation.E01 -a windows.software.updates -a windows.registry.system -a windows.registry.profiles --zip E:\Evidence\Updates.zip
```

## 個別に選択する方法 { #individual-selections }

グループ ID の末尾にピリオドと表の接尾辞を付けます。たとえば、互換性データベースを選択するには `-a windows.software.shims` を指定します。正確なパスは[アーティファクト一覧](catalogue.md#software)で確認できます。

| グループ | 接尾辞 | 収集対象 |
|---|---|---|
| `windows.software` | `chocolatey`、`winget`、`npm` | Chocolatey のログ、WinGet の設定、npm の診断ログ。 |
| `windows.software` | `setup`、`updates` | `$WINDOWS.~BT` 内のアップグレードログ、Windows Update の履歴、更新ストアとその復旧用ファイル。 |
| `windows.software` | `apprepository`、`package-registry` | AppX State Repository のデータベースとジャーナル、パッケージアプリの `Registry.dat`、`SystemAppData\Helium` 内のユーザー別ハイブ `User.dat` と `UserClasses.dat`、各ハイブのトランザクションログ。 |
| `windows.software` | `mandatory-profiles`、`bcd`、`config`、`security` | 固定ユーザープロファイルのハイブ、ブート構成データ、32 ビット版 Windows の `Windows\System32\config.nt`、セキュリティデータベース。 |
| `windows.software` | `shims`、`catroot`、`power` | 標準およびカスタムの互換性データベース、カタログデータベース、電源効率の診断結果。 |
| `windows.software` | `tiles`、`terminal`、`wsa`、`cyberduck` | スタートメニューのタイル、ターミナルの設定、Android のアイコンと診断ログ、Cyberduck と Mountain Duck のブックマーク、履歴、転送記録、ログ。 |
| `windows.software-content` | `cortana`、`store-cache`、`npm`、`wsa` | Cortana のデータベース、パッケージアプリのインターネットキャッシュと CacheStorage データベース、npm のキャッシュ、Android のユーザーディスク。 |
| `windows.appx-packages` | `machine`、`system`、`user`、`deleted` | 順に `ProgramData\Packages`、`Windows\SystemApps`、各プロファイルの `AppData\Local\Packages`、`Program Files\WindowsApps\Deleted*`。最後の選択では、インストール済みのアプリ本体のフォルダーは対象外です。 |

## 分析上の注意点と制限 { #interpretation-and-limits }

- **入れ替わりの早いキャッシュ。** `windows.appx-packages.user` を選択した場合、Windows のコンテンツ配信マネージャーの `LocalState/TargetedContentCache` にある 1 MiB 以下のファイルは、ディスクの収集開始時に取得します。数秒で入れ替わることがあるためです。これより大きなファイルや他のパッケージのキャッシュは通常の順序で収集します。最初の読み取り前に削除されたファイルは取得できない場合があります。

- **重複するファイル。** [ストレージ](storage.md)でもブート構成データとユーザー別の Helium ハイブが対象になります。両方を選択してもファイルは 1 回だけ保存されます。

- **パッケージのハイブ**　パッケージの全データをコピーせずにハイブを収集するには、`windows.software.package-registry` を指定します。`--appx-packages` だけを選んだ場合も、ハイブとログはレジストリの段階で収集します。パッケージ全体を追加しても、すでに選択していたメモ帳のタブの状態や Windows Search のファイルの収集順序は遅くなりません。
- **データベースの関連ファイル**　[ESE のログとチェックポイント](https://learn.microsoft.com/en-us/windows/win32/extensible-storage-engine/extensible-storage-engine-files)は `secedit.sdb` と一緒に保管してください。フラッシュマップの `secedit.jfm` と `catdb.jfm` がある場合は、対応するデータベースと一緒に保管します。
- **レジストリ**　参照資料にある 210 件のうち、207 件は既定で収集する `SOFTWARE`、`SYSTEM`、`NTUSER.DAT` の各ハイブに対応し、2 件はブート構成データに関するものです。`Volatile Environment` はセッション中の一時的な情報であり、ディスクのコピーから復元できるとは限りません。実際にキーや値が残っているかどうかは、レジストリパーサーで確認してください。
- **ブートファイル**　`windows.software.bcd` は `Boot\BCD` と `EFI` 配下の Microsoft の起動用・回復用ストアを検索します。稼働中の Windows では、ドライブ文字を割り当てずに [FAT32 上でロックされたブートファイル](locked-files.md#locked-boot-files-on-fat32) を読み取れます。イメージから直接読み取れるのは NTFS です。オフラインの FAT32 は読み取り専用でマウントしたルートを `-d` で指定してください。
- **収集範囲**　標準のディレクトリと検出したプロファイルを検索します。保存場所を変更した場合は[カスタムカタログ](../commands/list-artifacts.md)を使います。`Coverage.csv` と `DiscoveryIssues.csv` で収集漏れを確認してください。データベースのジャーナルは本体と一緒に保管します。稼働中の端末では収集中にファイルが変わる場合があります。

## 参考資料 { #references }

Michael Abbassat 氏の [artefacts.sh Windows Software](https://artefacts.sh/#windows?section=software)（2026-12-19 版、[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)）を参考に、関連するパスをグループ化し、ファイルの種類を絞り込んで復旧用ファイルを追加しました。ユーザー別の MSIX ハイブについては [Windows Storage](https://artefacts.sh/#windows?section=storage) の WIN-1737 と WIN-1738 も参照しました。テストには架空のパスを使用しています。

Microsoft の[レジストリハイブ](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)、[揮発性キーの動作](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regcreatekeyexw)、[Windows セットアップログ](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-setup-log-files-and-event-logs?view=windows-11)、[EFI システムパーティションの要件](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/configure-uefigpt-based-hard-drive-partitions?view=windows-11)も参照してください。
