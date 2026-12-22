# ライブレスポンス情報 { #live-response-inventory }

Kumade は、互いに独立した 59 個の読み取り専用プロバイダーを使い、稼働中の Windows のシステム状態を取得します。収集時には、プロセス、ネットワーク、ログオンなどの高速なプロバイダーを VSS とディスクの計画より前に実行し、時間のかかる設定系のプロバイダーは、最も変化しやすいディスク上のアーティファクトの後に実行します。単独の `live-info` コマンドでも、揮発性の高いプロバイダーを、変化の少ない情報より先に実行します。[取得順序](acquisition-order.md)を参照してください。この機能はライブ収集で自動的に実行され、結果はディレクトリ、ZIP、VHDX、E01 の収集データ内の `LiveInfo/` に保存されます。オフラインの `--source` 収集では、解析用端末の情報は取得しません。`collect-test` は、稼働中のシステム情報を一切取得しません。

```powershell
# Full collection: CSV live inventory is included by default
.\kumade.exe -o E:\Evidence
.\kumade.exe --e01 E:\Evidence\HOST01.e01 --live-info-format jsonl
.\kumade.exe --vhdx E:\Evidence\HOST01.vhdx --live-info-format json

# Inventory only; output must be a new directory
.\kumade.exe live-info -o E:\Evidence\HOST01-LiveInfo -t csv
.\kumade.exe live-info -o E:\Evidence\HOST01-Json -t json
.\kumade.exe live-info -o E:\Evidence\HOST01-Jsonl -t jsonl -T 2 --timeout 90

# List provider names without querying the machine
.\kumade.exe live-info --list

# A restricted inventory; repeat --dataset to select providers
.\kumade.exe live-info -o E:\Evidence\Network --dataset TcpConnections --dataset Processes

# Explicitly omit live inventory from a live artifact collection
.\kumade.exe -o E:\Evidence --no-live-info

# Verify inventory-only output, or a complete directory collection
.\kumade.exe verify E:\Evidence\HOST01-LiveInfo
```

`--artifact` は、ファイル取得のカタログを絞り込むオプションです。稼働中のシステム情報は別の範囲として扱います。無効にするには `--no-live-info` を、特定のデータセットだけを取得するには `live-info --dataset` を使います。収集時のワーカー数は最大 2 です。情報取得のみの場合は、`-T` に 1～8 を指定できます。プロバイダーごとの既定の制限時間は 90 秒です（`--timeout` または収集時の `--live-info-timeout` で 1～3600 秒を指定できます）。

## 要件と動作 { #requirements-and-behavior }

稼働中のシステム情報の取得には Windows PowerShell 3.0 以降が必要です。Windows 10 と 11 には通常 5.1 が含まれています。Windows 7 と Server 2008 R2 については、[古いバージョンの Windows](getting-started/index.md#older-windows-versions) を参照してください。Velociraptor、Python、外部の収集ツールには依存しません。PowerShell の場所は Windows ディレクトリの API で解決し、32 ビット版の収集ツールからでもネイティブのシステム実行ファイルを使います。プロファイルは読み込まず、モジュールの探索は PowerShell の組み込みモジュールに限定します。実行するのは内蔵のクエリだけです。既存のグループポリシー、アプリケーション制御、セキュリティ製品によって、これらのクエリが制限される場合があります。その結果はマニフェストに記録されます。

Windows 7 に WinRM で接続すると、バージョンの確認を開始できないことがあります。[実機での検証結果と対処法](testing.md#windows-7-live-validation)を参照してください。

管理者として実行すると、プロセス、Defender、サービスパッケージ、SMB、ローカルアカウント、セキュリティに関する情報を、より完全に取得できます。省略可能なコマンドレットやプロバイダーがない場合は `Unsupported` として記録します。アクセス拒否やその他のクエリエラーは失敗として扱います。PowerShell の実行ファイルが見つからない場合、通常のファイル収集ではプロバイダーの項目が失敗として記録され、ファイルの取得は部分的な結果として続行します。

ホストから取得したコマンドを実行することはありません。クエリは、パッチのインストール、セキュリティ設定の変更、読み込まれていないユーザーハイブの読み込み、証明書の秘密鍵のエクスポート、信頼関係にある AD フォレストの全アカウントの列挙を行いません。インストール済みソフトウェアの情報は、アンインストール用のレジストリキーと Appx パッケージから読み取ります。`Win32_Product` は使いません。Windows Installer の整合性チェックや修復を引き起こす可能性があるためです。

## ファイル、フィールド、整合性 { #files-fields-and-integrity }

各プロバイダーは、CSV、JSON 配列、JSONL のいずれかのファイルを 1 つ書き出します。出力するフィールド名はすべて PascalCase です。すべての行に次のフィールドが含まれます。

| フィールド | 意味 |
|---|---|
| `Computer` | 問い合わせたコンピューター。プロバイダーのプロセス内で取得します。 |
| `CollectedUtc` | その行の観測時刻（UTC）。小数秒付きの RFC 3339 形式です。 |
| `Provider` | 内蔵プロバイダーの名前。 |

プロバイダー固有のタイムスタンプのうち、名前が `Utc` で終わるものは UTC に変換します。アンインストール情報のレジストリにある `InstallDate`（保存されている形式のまま）や、QFE の `InstalledOn`（`yyyy-MM-dd`）など、一部のフィールドは時刻のない日付のまま保持します。正確な UTC の時点を特定できないためです。ファイアウォールルールの `Enabled` や DNS キャッシュの `RecordType` などの列挙型の設定は、名前で出力します。値が 0 の `InstallTimeUtc` は null として出力します。CSV では、null を空のセルで、配列とオブジェクトを 1 つのセル内の JSON テキストで表します。JSON/JSONL では、null、配列、オブジェクト、数値、真偽値をそのまま保持します。プロパティが空や null でも、その情報が存在しないとは限りません。OS のバージョンやアクセス制限が、個々のフィールドに影響することがあります。

`LiveInfo/Manifest.json` と `Manifest.csv` には、結果が 0 行のものも含め、要求したすべてのプロバイダーについて、開始・終了時刻（UTC）、経過秒数、行数、出力先の相対パス、サイズ、SHA-256、診断メッセージを記録します。ステータスは次のとおりです。

- `Success`: プロバイダーが行を出力し、完了マーカーと行数が一致しました。
- `Empty`: クエリは完了しましたが、結果は 0 行でした。
- `Unsupported`: コマンド、名前空間、クラスのいずれかが利用できません。
- `Failed`: 実行または解析に失敗し、使用できる行がありません。
- `TimedOut` / `OutputLimit`: 制限時間または出力の上限を超え、使用できる行がありません。
- `Partial`: それまでの有効な行は保持しましたが、その後プロバイダーが失敗したか、上限を超えたか、完了しませんでした。原因はメッセージに記録します。

各プロバイダーには、標準出力 32 MiB、標準エラー出力 64 KiB、100,000 行の上限があります。不完全な JSON 行を観測結果として受け入れることはありません。プロバイダーのプロセスは、Kumade が所有する Windows ジョブ内で実行します。完了またはタイムアウトの時点でジョブを閉じ、出力の読み取り処理を終える前に、残っている補助プロセスを終了します。ワーカー数によって、同時に実行するプロセスと出力バッファーの使用量を制限します。ただし、PowerShell のプロセスごとに、それぞれメモリのオーバーヘッドがあります。各プロバイダーが書き込む前に、保存先の予約領域が残っているかを確認します。コンテナー出力では、ホストの物理的な空き容量も確認します。情報の取得には上限がありますが、システムにまったく影響を与えないスナップショットではありません。

省略可能な機能が未対応でも、該当するプロバイダーが完了していれば、部分的なステータスにはせず、マニフェストに表示するだけです。必須のホスト、OS、プロセス、IP のプロバイダーがない場合、すべてのプロバイダーが未対応の場合、クエリが失敗した場合、結果が部分的な場合は、情報の取得が不完全になります。この場合、`Summary.json` の `LiveInfoFailedProviders` に計上され、取得の終了コードは 3 になります。情報取得のみのコマンドも、不完全な場合は 3 を返します。

`LiveInfo/Seal.json` には、すべての情報テーブルと両方のマニフェストのハッシュを記録します。通常の収集では、さらに外側の `Kumade/Seal.json` に、すべての情報ファイルとこのシールも含めます。`kumade verify` は、不完全なプロバイダーの数も含め、両方の階層を検証します。これらは整合性を確認するためのハッシュであり、デジタル署名や、取得が完全であることの証明ではありません。E01/VHDX 内のファイルは、内部の収集データを読み取り専用で公開した後に検証できます。

## 解釈と制約 { #interpretation-and-limitations }

- クエリはアトミックではありません。相互に関連付ける際は、行ごと・プロバイダーごとの時刻を使ってください。プロセスや接続は収集中に変化することがあります。閉じた接続や終了したプロセスは含まれない場合があります。
- TCP と UDP の行には、近い時点に取得したプロセスのスナップショットと PID で結合した、ベストエフォートのプロセス情報が含まれます。PID が再利用されると、誤ったプロセス情報が結び付く可能性があります。プロセスの作成時刻やその他の証拠と比較してください。これは過去の接続のタイムラインやパケットキャプチャーではありません。UDP の行はバインドされたエンドポイントを示し、通信相手は示しません。
- 保護されたプロセスや終了したプロセスでは、所有者、実行ファイルのパス、コマンドラインを取得できない場合があります。コマンドラインや設定のフィールドには、認証情報などの機密性の高い運用データが含まれることがあります。出力ディレクトリには、Kumade の既存のアクセス保護が適用されます。
- ローカルアカウントは `LocalAccount=True` で問い合わせます。グループとログオンの関連付けにある参照文字列を使うと、ID を結合できます。ドメイングループの入れ子構造や、AD での実効的な権限は解決しません。
- ソフトウェアのアンインストール情報には、マシンの 64 ビット・32 ビットの両方のビューと、**読み込み済み**のユーザーハイブが含まれます。Appx パッケージは別のテーブルです。ポータブルアプリケーション、読み込まれていないプロファイル、削除されたパッケージは含まれない場合があります。Hotfix/QFE とサービスパッケージのテーブルは別々の情報であり、すべての脆弱性にパッチが適用されていることを保証するものではありません。
- Defender と Security Center の可用性は、サーバーや、他社製の保護製品を使うシステムでは異なります。プロバイダーがないことは、ウイルス対策が無効にされていた証拠にはなりません。
- ファイアウォールルールと、そのポート、アプリケーション、アドレスのフィルターは別々のテーブルです。相互に関連付ける際は、インスタンス ID を保持してください。これは設定の情報であり、通信が許可またはブロックされたことの証明ではありません。
- PowerShell/CIM のクエリ自体がプロセスを作成し、アクティビティをログに残し、システムに負荷をかけます。取得時刻や、収集ツール自身のコマンドラインが結果に現れることがあります。`WindowsPackages` は DISM API を使うため、`%SystemRoot%\Logs\DISM\dism.log` に追記されます。ファイルの取得は情報取得の後に行うため、こうして新しく書き込まれたログも収集される場合があります。
- この機能は、メモリの取得、プロセスダンプ、ハンドルの列挙、パケットキャプチャー、削除された過去の状態の復元、悪性の自動判定を行うものではありません。

## 言語、ロケール、キーボードの解釈 { #language-locale-and-keyboard-interpretation }

- `SystemLocale` は、マシンの非 Unicode プログラム用のロケール、NLS の言語 ID、ANSI/OEM コードページを記録します。ユーザーの表示言語や入力言語とも、WMI の基本的な `OperatingSystem.Locale` フィールドとも別のものです。
- `CollectorLocale` は、SID とアカウント名で識別される、**収集ツールを実行したアカウントとその PowerShell プロセス**の情報です。カルチャ、日付・時刻・数値・通貨の書式、プロセスの実効 UI カルチャ、インストールされているプライマリ UI カルチャ、ホームの場所、設定されている UI 言語のオーバーライドが含まれます。オーバーライドが null の場合は、明示的なオーバーライドがないことを意味し、表示言語がインストールされていないという意味ではありません。設定したオーバーライドは、ログオフや再起動の後で有効になる場合があります。
- `InputLanguages` は、収集ツールを実行したアカウントの言語リスト（順序付き）、入力方式の TIP 識別子、手書き入力とスペルチェックの設定です。収集ツールを管理者や SYSTEM として実行した場合に、そのときたまたまデスクトップを使っている人の設定を示すものではありません。
- `KeyboardLayouts` は、マシンに登録されている KLID、説明、レイアウト DLL 名、従来の IME ファイル名を一覧にします。`InputMethodEditors` は、登録されている TSF の TIP/プロファイル GUID と、言語やプロファイルのメタデータを、ネイティブと 32 ビットのレジストリビューから一覧にします。登録されていることは、使用、有効化、実行や、参照先のバイナリが存在することの証明にはなりません。
- `InstalledUiLanguages` は、マシンの MUI の登録情報とフォールバックのメタデータを一覧にします。サービスやパッケージの状態は `WindowsPackages` と比較してください。対話型のユーザーが現在どの表示言語を見ているかを証明するものではありません。
- `LoadedUserKeyboardLayouts`、`LoadedUserRegionalSettings`、`LoadedUserLanguages` は、HKEY_USERS 配下の**読み込み済み**の SID ハイブを読み取り、SID、ハイブ名、プロファイルのパス、レジストリのパスを保持します。読み込まれているサービスアカウントのハイブも含まれます。`.DEFAULT` には `SystemDefaultHive` というラベルを付け、ユーザー SID は割り当てません。これは `C:\Users\Default` のテンプレートプロファイルではありません。ハイブを読み込んだり、ユーザーになりすましたりすることはありません。読み込まれていないプロファイルは、この稼働中のビューの対象外です。
- キーボードのプリロードの順序と値の名前、元の ID、置換のチェーン、解決後の ID を保持します。循環、無効な ID、深すぎるチェーンは `SubstitutionState` で報告します。チェーンの上限は 16 リンクです。ID は先頭のゼロを保持します。IME/TIP の識別子や間接的なリソースの説明は、データとして扱います。収集ツールがレイアウトを有効化したり、参照先の DLL を読み込んだりすることはありません。
- 読み込み済みハイブの言語リスト、地域の書式、優先・保留中の UI 言語の値は、レジストリに設定された状態です。すべてのデスクトップやセッションで現在有効なキーボードレイアウトを証明するものではありません。未知の言語ごとのレジストリ設定は、名前、型、データを `Settings` の下に保持します。

## プロバイダーのカタログ { #provider-catalog }

以下のフィールド一覧では、前述の 3 つの共通フィールド（取得元情報）を省略しています。

### HostInfo

`HostInfo.<csv|json|jsonl>`: `Name`, `Domain`, `PartOfDomain`, `Workgroup`, `Manufacturer`, `Model`, `SystemType`, `NumberOfLogicalProcessors`, `TotalPhysicalMemory`, `UserName`, `DomainRole`.

### OperatingSystem

`OperatingSystem.<csv|json|jsonl>`: `Caption`, `Version`, `BuildNumber`, `OsArchitecture`, `SerialNumber`, `SystemDirectory`, `WindowsDirectory`, `SystemDrive`, `CountryCode`, `Locale`, `InstallTimeUtc`, `BootTimeUtc`, `LocalTimeUtc`, `UptimeSeconds`, `ProductType`, `ServicePackMajorVersion`, `ServicePackMinorVersion`.

### OsBuild

`OsBuild.<csv|json|jsonl>`: `ProductName`, `DisplayVersion`, `ReleaseId`, `CurrentBuildNumber`, `Ubr`, `BuildLabEx`, `EditionId`, `InstallationType`, `InstallTimeUtc`.

### TimeZone

`TimeZone.<csv|json|jsonl>`: `Id`, `DisplayName`, `StandardName`, `DaylightName`, `BaseUtcOffsetMinutes`, `CurrentUtcOffsetMinutes`, `SupportsDaylightSavingTime`, `IsDaylightSavingTime`.

### Bios

`Bios.<csv|json|jsonl>`: `Manufacturer`, `Name`, `SerialNumber`, `SmbiosBiosVersion`, `Version`, `ReleaseTimeUtc`.

### Hotfixes

`Hotfixes.<csv|json|jsonl>`: `HotfixId`, `Description`, `Caption`, `InstalledBy`, `InstalledOn`.

### NetworkAdapters

`NetworkAdapters.<csv|json|jsonl>`: `DeviceId`, `Name`, `Description`, `NetConnectionId`, `NetConnectionStatus`, `AdapterType`, `MacAddress`, `Manufacturer`, `PhysicalAdapter`, `Speed`, `ServiceName`, `Guid`.

### IpConfiguration

`IpConfiguration.<csv|json|jsonl>`: `Index`, `Description`, `SettingID`, `MacAddress`, `IPEnabled`, `IpAddress`, `IpSubnet`, `DefaultIPGateway`, `DhcpEnabled`, `DhcpServer`, `DnsDomain`, `DnsHostName`, `DnsServerSearchOrder`, `DnsDomainSuffixSearchOrder`, `WinsPrimaryServer`, `WinsSecondaryServer`, `DhcpLeaseObtainedUtc`, `DhcpLeaseExpiresUtc`.

### IpAddresses

`IpAddresses.<csv|json|jsonl>`: `InterfaceIndex`, `InterfaceAlias`, `AddressFamily`, `IpAddress`, `PrefixLength`, `PrefixOrigin`, `SuffixOrigin`, `AddressState`, `SkipAsSource`.

### Routes

`Routes.<csv|json|jsonl>`: `InterfaceIndex`, `InterfaceAlias`, `AddressFamily`, `DestinationPrefix`, `NextHop`, `RouteMetric`, `InterfaceMetric`, `Protocol`, `State`, `Publish`.

### Neighbors

`Neighbors.<csv|json|jsonl>`: `InterfaceIndex`, `InterfaceAlias`, `IpAddress`, `LinkLayerAddress`, `AddressFamily`, `State`.

### DnsCache

`DnsCache.<csv|json|jsonl>`: `Entry`, `RecordName`, `RecordType`, `Status`, `Section`, `TimeToLive`, `Data`.

### NetworkProfiles

`NetworkProfiles.<csv|json|jsonl>`: `Name`, `InterfaceAlias`, `InterfaceIndex`, `NetworkCategory`, `Ipv4Connectivity`, `Ipv6Connectivity`.

### FirewallProfiles

`FirewallProfiles.<csv|json|jsonl>`: `Name`, `Enabled`, `DefaultInboundAction`, `DefaultOutboundAction`, `AllowInboundRules`, `AllowLocalFirewallRules`, `AllowLocalIPsecRules`, `LogAllowed`, `LogBlocked`, `LogFileName`.

### FirewallRules

`FirewallRules.<csv|json|jsonl>`: `Name`, `DisplayName`, `Description`, `Enabled`, `Direction`, `Action`, `Profile`, `Owner`, `PolicyStoreSourceType`, `PolicyStoreSource`, `PrimaryStatus`, `Status`.

### SmbSessions

`SmbSessions.<csv|json|jsonl>`: `SessionId`, `ClientComputerName`, `ClientUserName`, `NumOpens`, `Dialect`, `SecondsExists`, `SecondsIdle`, `Signed`, `Encrypted`.

### SmbConnections

`SmbConnections.<csv|json|jsonl>`: `ServerName`, `ShareName`, `UserName`, `Credential`, `Dialect`, `NumOpens`, `Signed`, `Encrypted`.

### SmbOpenFiles

`SmbOpenFiles.<csv|json|jsonl>`: `FileId`, `SessionId`, `Path`, `ShareRelativePath`, `ClientComputerName`, `ClientUserName`.

### Processes

`Processes.<csv|json|jsonl>`: `ProcessId`, `ParentProcessId`, `Name`, `ExecutablePath`, `CommandLine`, `SessionId`, `HandleCount`, `ThreadCount`, `WorkingSetSize`, `PrivatePageCount`, `VirtualSize`, `CreationTimeUtc`, `Owner`.

### TcpConnections

`TcpConnections.<csv|json|jsonl>`: `LocalAddress`, `LocalPort`, `RemoteAddress`, `RemotePort`, `State`, `OwningProcess`, `AppliedSetting`, `OffloadState`, `ProcessName`, `ExecutablePath`, `CommandLine`, `ProcessCreationTimeUtc`, `ProcessOwner`.

### UdpEndpoints

`UdpEndpoints.<csv|json|jsonl>`: `LocalAddress`, `LocalPort`, `OwningProcess`, `ProcessName`, `ExecutablePath`, `CommandLine`, `ProcessCreationTimeUtc`, `ProcessOwner`.

### LocalUsers

`LocalUsers.<csv|json|jsonl>`: `Name`, `Domain`, `Sid`, `FullName`, `Description`, `Disabled`, `Lockout`, `PasswordRequired`, `PasswordChangeable`, `PasswordExpires`, `Status`.

### LocalGroups

`LocalGroups.<csv|json|jsonl>`: `Name`, `Domain`, `Sid`, `Description`, `Status`.

### GroupMemberships

`GroupMemberships.<csv|json|jsonl>`: `GroupComponent`, `PartComponent`.

### UserProfiles

`UserProfiles.<csv|json|jsonl>`: `Sid`, `LocalPath`, `Loaded`, `Special`, `Status`, `LastUseTimeUtc`.

### LogonSessions

`LogonSessions.<csv|json|jsonl>`: `LogonId`, `LogonType`, `AuthenticationPackage`, `StartTimeUtc`.

### LogonAssociations

`LogonAssociations.<csv|json|jsonl>`: `Antecedent`, `Dependent`.

### Services

`Services.<csv|json|jsonl>`: `Name`, `DisplayName`, `Description`, `State`, `StartMode`, `StartName`, `ProcessId`, `PathName`, `ServiceType`, `ExitCode`, `Started`, `AcceptPause`, `AcceptStop`.

### Drivers

`Drivers.<csv|json|jsonl>`: `Name`, `DisplayName`, `State`, `StartMode`, `StartName`, `PathName`, `ServiceType`.

### StartupCommands

`StartupCommands.<csv|json|jsonl>`: `Name`, `Command`, `Location`, `User`, `UserSid`.

### Shares

`Shares.<csv|json|jsonl>`: `Name`, `Path`, `Description`, `Type`, `Status`, `AllowMaximum`, `MaximumAllowed`.

### LogicalDisks

`LogicalDisks.<csv|json|jsonl>`: `DeviceId`, `VolumeName`, `VolumeSerialNumber`, `FileSystem`, `DriveType`, `Size`, `FreeSpace`, `ProviderName`.

### Disks

`Disks.<csv|json|jsonl>`: `Index`, `DeviceId`, `Model`, `Manufacturer`, `SerialNumber`, `FirmwareRevision`, `InterfaceType`, `MediaType`, `Size`, `Partitions`, `PnpDeviceId`, `Status`.

### InstalledSoftware

`InstalledSoftware.<csv|json|jsonl>`: `Scope`, `RegistryPath`, `DisplayName`, `DisplayVersion`, `Publisher`, `InstallDate`, `InstallLocation`, `InstallSource`, `UninstallString`, `QuietUninstallString`, `SystemComponent`, `WindowsInstaller`, `EstimatedSize`.

### Autoruns

`Autoruns.<csv|json|jsonl>`: `RegistryPath`, `ValueName`, `Command`.

### ScheduledTasks

`ScheduledTasks.<csv|json|jsonl>`: `TaskName`, `TaskPath`, `State`, `Description`, `Author`, `UserId`, `LogonType`, `RunLevel`, `Actions`, `Triggers`, `LastRunTimeUtc`, `NextRunTimeUtc`, `LastTaskResult`, `NumberOfMissedRuns`.

### WmiEventFilters

`WmiEventFilters.<csv|json|jsonl>`: `Name`, `EventNamespace`, `QueryLanguage`, `Query`, `CreatorSID`.

### WmiEventConsumers

`WmiEventConsumers.<csv|json|jsonl>`: `ConsumerClass`, `Name`, `CreatorSID`, `CommandLineTemplate`, `ExecutablePath`, `ScriptingEngine`, `ScriptText`. `ConsumerClass` はコンシューマーの種類を示します（例: `CommandLineEventConsumer`、`ActiveScriptEventConsumer`）。`CreatorSID` は SID の文字列です。

### WmiBindings

`WmiBindings.<csv|json|jsonl>`: `Filter`, `Consumer`, `DeliverSynchronously`, `DeliveryQoS`, `MaintainSecurityContext`.

### DefenderStatus

`DefenderStatus.<csv|json|jsonl>`: `AmServiceEnabled`, `AntivirusEnabled`, `AntispywareEnabled`, `RealTimeProtectionEnabled`, `BehaviorMonitorEnabled`, `IoavProtectionEnabled`, `NisEnabled`, `IsTamperProtected`, `AmProductVersion`, `AmEngineVersion`, `AntivirusSignatureVersion`, `AntivirusSignatureLastUpdatedUtc`, `QuickScanEndTimeUtc`, `FullScanEndTimeUtc`.

### SecurityProducts

`SecurityProducts.<csv|json|jsonl>`: `DisplayName`, `InstanceGuid`, `PathToSignedProductExe`, `PathToSignedReportingExe`, `ProductState`, `Timestamp`.

### ProxySettings

`ProxySettings.<csv|json|jsonl>`: `RegistryPath`, `ProxyEnable`, `ProxyServer`, `ProxyOverride`, `AutoConfigUrl`.

### DefenderPreferences

`DefenderPreferences.<csv|json|jsonl>`: `DisableRealtimeMonitoring`, `DisableBehaviorMonitoring`, `DisableIoavProtection`, `DisableScriptScanning`, `DisableArchiveScanning`, `PuaProtection`, `ExclusionPath`, `ExclusionProcess`, `ExclusionExtension`, `MapsReporting`, `SubmitSamplesConsent`.

### SharePermissions

`SharePermissions.<csv|json|jsonl>`: `ShareName`, `AccountName`, `AccessControlType`, `AccessRight`.

### Certificates

`Certificates.<csv|json|jsonl>`: `Store`, `Subject`, `Issuer`, `Thumbprint`, `SerialNumber`, `NotBeforeUtc`, `NotAfterUtc`, `HasPrivateKey`, `DnsNames`.

### AppxPackages

`AppxPackages.<csv|json|jsonl>`: `Name`, `PackageFullName`, `PackageFamilyName`, `Version`, `Publisher`, `InstallLocation`, `Architecture`, `SignatureKind`, `Status`, `NonRemovable`, `IsFramework`.

### WindowsPackages

`WindowsPackages.<csv|json|jsonl>`: `PackageName`, `PackageState`, `ReleaseType`, `InstallTimeUtc`.

### FirewallPortFilters

`FirewallPortFilters.<csv|json|jsonl>`: `InstanceId`, `Protocol`, `LocalPort`, `RemotePort`, `IcmpType`, `DynamicTarget`.

### FirewallApplicationFilters

`FirewallApplicationFilters.<csv|json|jsonl>`: `InstanceId`, `Program`, `Package`.

### FirewallAddressFilters

`FirewallAddressFilters.<csv|json|jsonl>`: `InstanceId`, `LocalAddress`, `RemoteAddress`.

### SystemLocale

`SystemLocale.<csv|json|jsonl>`: `Scope`, `LocaleName`, `Lcid`, `EnglishName`, `NativeName`, `DefaultLanguageId`, `InstallLanguageId`, `AnsiCodePage`, `OemCodePage`, `MacCodePage`.

### CollectorLocale

`CollectorLocale.<csv|json|jsonl>`: `Scope`, `UserSid`, `UserName`, `CultureName`, `Lcid`, `EnglishName`, `NativeName`, `EffectiveProcessUiCulture`, `InstalledUiCulture`, `ConfiguredUiLanguageOverride`, `HomeGeoId`, `HomeLocation`, `ShortDatePattern`, `LongDatePattern`, `ShortTimePattern`, `LongTimePattern`, `FirstDayOfWeek`, `DecimalSeparator`, `ThousandsSeparator`, `CurrencySymbol`.

### InputLanguages

`InputLanguages.<csv|json|jsonl>`: `Scope`, `UserSid`, `UserName`, `Order`, `LanguageTag`, `Autonym`, `EnglishName`, `LocalizedName`, `ScriptName`, `InputMethodTips`, `Spellchecking`, `Handwriting`.

### KeyboardLayouts

`KeyboardLayouts.<csv|json|jsonl>`: `Scope`, `RegistryPath`, `LayoutId`, `LayoutText`, `LayoutDisplayName`, `LayoutFile`, `LayoutVariantId`, `ImeFile`.

### InstalledUiLanguages

`InstalledUiLanguages.<csv|json|jsonl>`: `Scope`, `RegistryPath`, `LanguageTag`, `Lcid`, `Type`, `DefaultFallback`.

### LoadedUserKeyboardLayouts

`LoadedUserKeyboardLayouts.<csv|json|jsonl>`: `Scope`, `UserSid`, `HiveName`, `ProfilePath`, `RegistryPath`, `PreloadValueName`, `ConfiguredLayoutId`, `ResolvedLayoutId`, `SubstitutionState`, `Substitutions`, `Registered`, `LayoutText`, `LayoutDisplayName`, `LayoutFile`, `ImeFile`.

### LoadedUserRegionalSettings

`LoadedUserRegionalSettings.<csv|json|jsonl>`: `Scope`, `UserSid`, `HiveName`, `ProfilePath`, `RegistryPath`, `LocaleId`, `LocaleName`, `Language`, `ShortDatePattern`, `LongDatePattern`, `ShortTimePattern`, `TimePattern`, `DateSeparator`, `TimeSeparator`, `DecimalSeparator`, `ThousandsSeparator`, `CurrencySymbol`, `MeasurementSystem`, `FirstDayOfWeek`, `GeoNation`, `GeoName`, `Languages`, `PreferredUiLanguages`, `PendingPreferredUiLanguages`.

### LoadedUserLanguages

`LoadedUserLanguages.<csv|json|jsonl>`: `Scope`, `UserSid`, `HiveName`, `ProfilePath`, `RegistryPath`, `Order`, `LanguageTag`, `CultureName`, `InputMethodTips`, `Settings`.

### InputMethodEditors

`InputMethodEditors.<csv|json|jsonl>`: `Scope`, `RegistryPath`, `RegistryView`, `TipId`, `LanguageId`, `ProfileId`, `Description`, `Enabled`, `IconFile`, `IconIndex`.

## 参考にした資料 { #reference-coverage }

取得対象の選定では、Velociraptor が公開している Windows アーティファクトのカタログを参考にしました。ここで使うクエリとエクスポーターは、Windows の組み込みインターフェースを使って独自に実装したものです。Velociraptor の実行ファイルや VQL プラグインは同梱していません。

- https://docs.velociraptor.app/artifact_references/pages/windows.network.arpcache/
- https://docs.velociraptor.app/artifact_references/pages/windows.network.netstat/
- https://docs.velociraptor.app/artifact_references/pages/windows.network.netstatenriched/
- https://docs.velociraptor.app/artifact_references/pages/windows.persistence.permanentwmievents/
- https://docs.velociraptor.app/artifact_references/pages/windows.sys.allusers/
- https://docs.velociraptor.app/artifact_references/pages/windows.sys.diskinfo/
- https://docs.velociraptor.app/artifact_references/pages/windows.sys.drivers/
- https://docs.velociraptor.app/artifact_references/pages/windows.sys.firewallrules/
- https://docs.velociraptor.app/artifact_references/pages/windows.sys.interfaces/
- https://docs.velociraptor.app/artifact_references/pages/windows.sys.programs/
- https://docs.velociraptor.app/artifact_references/pages/windows.sys.startupitems/
- https://docs.velociraptor.app/artifact_references/pages/windows.sys.users/
- https://docs.velociraptor.app/artifact_references/pages/windows.system.dnscache/
- https://docs.velociraptor.app/artifact_references/pages/windows.system.domainrole/
- https://docs.velociraptor.app/artifact_references/pages/windows.system.localadmins/
- https://docs.velociraptor.app/artifact_references/pages/windows.system.pslist/
- https://docs.velociraptor.app/artifact_references/pages/windows.system.services/
- https://docs.velociraptor.app/artifact_references/pages/windows.system.shares/
- https://docs.velociraptor.app/artifact_references/pages/windows.system.taskscheduler/
- https://docs.velociraptor.app/artifact_references/pages/windows.system.wmiquery/

ロケールとキーボードに関するその他の参考資料：

- https://learn.microsoft.com/en-us/powershell/module/international/get-winuserlanguagelist
- https://learn.microsoft.com/en-us/powershell/module/international/get-winsystemlocale
- https://learn.microsoft.com/en-us/powershell/module/international/get-winuilanguageoverride
- https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/troubleshoot-ime-common-issues
