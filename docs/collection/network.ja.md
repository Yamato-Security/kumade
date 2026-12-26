# Windows のネットワーク { #windows-network }

VPN 接続の有無を調べるときは、まず `--network-logs` でログを取得し、接続の試行、確立、切断の記録を Windows イベントの時系列と照合します。設定されたゲートウェイやトンネルも確認する必要があれば、プロファイルを追加します。プロファイルが保存されているだけでは、接続が成功したとは判断できません。

## 収集範囲の選択 { #choose-the-scope }

| 選択項目 | 既定値 | 収集対象 |
|---|---|---|
| [標準の収集](index.md) | 有効 | Windows イベントログ、レジストリハイブ、SetupAPI ログ、Windows のネットワーク設定、ファイアウォールの通信ログ、Cryptnet キャッシュ。 |
| [ネットワークログ](catalogue.md#network-logs) · `--network-logs` | 無効 | クライアントの診断ログ、デバイスの利用履歴、一部の Windows イベント、トレース、キャッシュのメタデータに関する 16 個の定義。 |
| [ネットワークプロファイル](catalogue.md#network-profiles) · `--network-profiles` | 無効 | 一部の設定、プロファイル、スキャナーのファイルに関する 8 個の定義。VPN プロファイルに鍵が埋め込まれている場合があります。 |
| [印刷ジョブ](catalogue.md#print-jobs) · `--print-jobs` | 無効 | 印刷キューのメタデータと文書の内容に関する 2 個の定義。 |
| [モバイル端末のバックアップ](catalogue.md#mobile-backups) · `--mobile-backups` | 無効 | PC に保存された Apple デバイスのバックアップに関する 1 個の定義。大容量になる場合があり、個人のメッセージや写真が含まれる可能性があります。 |

各オプションは現在のディスク収集対象に**追加**する指定です。対象を絞るには `-a windows.network-logs`、`-a windows.network-profiles`、`-a windows.print-jobs`、`-a windows.mobile-backups` を使います。グループや個別の ID を複数指定する場合は `-a` を繰り返します。新しいオプションを無効にしても、既存の `windows.network` は WLAN プロファイルなどの Windows ネットワーク設定を収集します。

[ウィザード](../collection-wizard.md)で推定サイズとファイル数を確認できます。詳細を確認するには `?` を入力します。複数の項目に一致するファイルは転送量の合計で 1 回だけ数え、一致した項目の ID は `Manifest.jsonl` の `ArtifactIds` に記録します。[カスタムコレクター](../commands/custom-collector.md)は対象の PC を事前にスキャンせずに選択内容を保存します。

## 使用例 { #examples }

Windows で管理者権限の PowerShell を開き、4 項目を追加した収集計画を外付けドライブに保存します。`Plan-Files.csv` を開き、大容量のバックアップや調査範囲外のファイルが含まれていないか確認してください。

```powershell
.\kumade.exe collect-test -w --network-logs --network-profiles --print-jobs --mobile-backups --plan-format csv -o E:\Plans\Network
```

既定の収集にネットワークの診断ログを追加します。印刷ジョブとスマートフォンのバックアップは無効のままです。

```powershell
.\kumade.exe collect -w --network-logs --zip E:\Evidence\Network.zip
```

稼働中の Windows 端末から OpenVPN と GlobalProtect のログだけを収集します。`-L` は稼働中のシステム情報の収集を、`-P` は永続化の調査と関連ファイルの取得を省略します。

```powershell
.\kumade.exe collect -w -L -P -a windows.network-logs.openvpn -a windows.network-logs.globalprotect -o E:\Evidence\VpnLogs
```

[DD または E01 イメージ](offline.md#disk-images)から、文書のスプールデータを除いて PrintService イベントと印刷ジョブのメタデータを収集します。

```powershell
.\kumade.exe collect -w -P -i D:\Images\Host.E01 -a windows.network-logs.printservice -a windows.print-jobs.shadow -o E:\Evidence\PrintHistory
```

## ネットワーククライアント { #network-clients }

以下の ID を `-a` で指定します。正確なパスは[カタログ](catalogue.md#network-logs)で確認できます。参照元で製品フォルダー全体が指定されている場合は、関連するサブフォルダーやファイル形式に絞っています。表の「—」はそのグループに製品別の選択項目がないことを示します。

| 製品 | ログ | プロファイル | 対象 |
|---|---|---|---|
| Cisco AnyConnect / Secure Client | `windows.network-logs.cisco` | `windows.network-profiles.cisco` | 新旧両クライアントのログと VPN プロファイルの XML。 |
| ExpressVPN | `windows.network-logs.expressvpn` | — | 移動プロファイル内にある特定の名前のログと診断用テキストファイル。 |
| FortiClient | `windows.network-logs.forticlient` | — | ユーザー別およびインストール先のトレースフォルダー。 |
| GlobalProtect | `windows.network-logs.globalprotect` | — | インストール先とユーザー別のログ。ローテーション済みのログも含みます。 |
| Ivanti / Pulse Secure | `windows.network-logs.ivanti` | — | システム、ユーザー、セットアップの各ログ。 |
| Mullvad VPN | `windows.network-logs.mullvad` | `windows.network-profiles.mullvad` | クライアントとデーモンのログ、および一部の設定ファイル。 |
| OpenVPN | `windows.network-logs.openvpn` | `windows.network-profiles.openvpn` | GUI、サービス、Connect のログ。プロファイルの選択では `config-auto` 内を含む `.ovpn` を取得します。別ファイルの鍵やパスワードはこの選択項目の対象外です。 |
| Proton VPN | `windows.network-logs.protonvpn` | `windows.network-profiles.protonvpn` | 新旧クライアントのログ、サービスログ、設定、プロファイル、最近の接続履歴、サーバー一覧。 |
| WireGuard | — | `windows.network-profiles.wireguard` | 保護された `.conf.dpapi` プロファイルのみ。平文の `.conf` は対象外です。 |
| Zscaler | `windows.network-logs.zscaler` | — | 一部のユーザーログと端末共通のログフォルダー。 |

ログにはユーザー名、アドレス、内部ホスト名が、プロファイルには機密情報が含まれることがあります。保存先と収集計画のコピーへのアクセスを制限してください。Kumade はプロファイルをインポートしたりデータを復号したりせず、一致したファイルをコピーします。保存先が標準と異なる場合は `--catalog` で[独自のカタログ](../commands/list-artifacts.md)を指定します。結果が空の場合は、判断する前に `Coverage.csv` と `DiscoveryIssues.csv` を確認してください。

## Windows とデバイスの記録 { #windows-and-device-records }

- `windows.network-logs.firewall` はファイアウォールの通信ログと規則の変更イベント、`windows.network-logs.wlan` は WLAN AutoConfig イベントを取得します。`windows.network-profiles.wlan` の保存済み Wi-Fi プロファイルや `windows.network-profiles.hosts` のローカル名前解決とサービスの対応表と照合します。
- `windows.network-logs.devices` は `Windows/inf` 配下の SetupAPI ログと、Kernel-PnP および DriverFrameworks の一部のイベントを取得します。Vista より前の `Windows/setupapi.log` は対象外です。`windows.network-logs.delivery-optimization` は配信の最適化の ETL トレースを取得します。
- `windows.network-logs.cryptnet` は URL キャッシュのメタデータを取得します。キャッシュ本体と証明書ストアも必要な場合は既存の `windows.cryptnet` を指定します。`windows.network-logs.apple` は端末のバックアップとは別に、Apple デバイスの関連付け情報とクラッシュレポートを取得します。
- `windows.network-profiles.softperfect` は、収集元の直下、SoftPerfect の製品フォルダー、ツールや一時ファイルのフォルダー、デスクトップ、ドキュメント、ダウンロードなどの所定の場所で `netscan.xml` を探します。ドキュメントでは直下と、`Tools`、`SoftPerfect*`、`netscan*` に一致するサブフォルダーの直下に限定します。ポータブル版は任意の場所に置けるため、保存場所が判明している場合はそのフォルダーを収集元として直接指定します。これにより、容量の見積もりで全ドライブの全フォルダーを走査せずに済みます。

```powershell
.\kumade.exe collect -w -P -d D:\Portable\Scanner -a windows.network-profiles.softperfect -o E:\Evidence\Scanner
```

ネットワークプロファイル、プロキシ設定、ドライブの割り当て、共有などのレジストリ情報を調べる場合、対象を絞った計画にも `windows.registry.system` と `windows.registry.profiles` を含めます。標準の収集にはどちらも含まれています。参照元の 78 件のレジストリ項目に対応するハイブは `SYSTEM`、`SOFTWARE`、各ユーザーの `NTUSER.DAT` です。Kumade はこれらのファイルを保全します。実際のキーと値は別途確認してください。

## 印刷ジョブとモバイル端末のバックアップ { #print-jobs-and-mobile-backups }

`windows.network-logs.printservice` は PrintService の操作ログを取得します。印刷キューは収集中にも変化します。Kumade は `windows.print-jobs.shadow`（`.SHD` のジョブ情報）と `windows.print-jobs.spool`（`.SPL` の印刷データ）を[使用中のキュー](../acquisition-order.md)と同じ段階で優先して取得します。完了したジョブはスプーラーによって削除済みの場合があります。ジョブがキューにあったという記録だけでは、文書がプリンターに届いたとは判断できません。

`windows.mobile-backups.apple` は、大容量データの収集時に `%APPDATA%/Apple Computer`、`%APPDATA%/Apple`、`%USERPROFILE%/Apple` の各 `MobileSync/Backup` 配下をコピーします。スマートフォンへの接続、クラウドからのダウンロード、バックアップの復号は行いません。

## 参考資料 { #references }

Michael Abbassat 氏の [Windows Network](https://artefacts.sh/#windows?section=network)（2026-12-20、[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)）を基に関連ファイルをグループ化し、広範囲に一致するパスを絞り、製品ごとの保存先を追加しました。テストには架空のファイルを使用しています。

- [Microsoft の SetupAPI テキストログ](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-text-logs)
- [Microsoft の Windows セットアップログの保存先](https://learn.microsoft.com/en-us/troubleshoot/windows-client/deployment/windows-setup-log-file-locations)
- [Cisco Secure Client の展開とプロファイルの保存先](https://www.cisco.com/c/en/us/td/docs/security/vpn_client/anyconnect/Cisco-Secure-Client-5/admin/guide/b-cisco-secure-client-admin-guide-5-1/deploy-anyconnect.html)
- [OpenVPN の設定ファイルの保存先](https://community.openvpn.net/Pages/Easy%20Windows%20Guide)
- [Windows 版 Proton VPN の保存先](https://github.com/ProtonVPN/win-app/blob/master/src/Configurations/ProtonVPN.Configurations/Defaults/DefaultConfiguration.cs)
- [Windows 版 WireGuard の設定ストア](https://git.zx2c4.com/wireguard-windows/tree/conf/store.go)
- [GlobalProtect のログローテーション](https://docs.paloaltonetworks.com/globalprotect/administration/globalprotect-apps/deploy-the-globalprotect-app-software/view-and-collect-globalprotect-logs/configure-globalprotect-app-log-file-count)
- [Apple のローカルバックアップの保存先](https://support.apple.com/108809)
