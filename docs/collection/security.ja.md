# Windows のセキュリティ { #windows-security }

まずセキュリティ製品のログで、いつ何を検知したのかを確認します。隔離されたファイルも調べる場合は、収集範囲とサイズを確認してから追加してください。隔離ファイルにはマルウェアが含まれる可能性があります。

## 収集範囲の選択 { #choose-the-scope }

| 選択項目 | 既定値 | 収集内容 |
|---|---|---|
| [標準の収集](index.md) | 有効 | Defender の履歴と**隔離ファイル**、一部の他社製ウイルス対策ソフトのログ、Windows イベントログ、レジストリハイブ。 |
| [セキュリティログ](catalogue.md#security-logs) · `--security-logs` | 無効 | アラート、レポート、エージェントのログ、スキャンのデータベース、特定のイベント、アプリケーション制御ポリシーに関する 34 個の定義。 |
| [隔離ファイルと関連データ](catalogue.md#security-content) · `--security-content` | 無効 | 追加の隔離データ、解析待ちのファイル、一部の設定、Careto に関連する特定の名前のファイルに関する 13 個の定義。 |

どちらのオプションも現在のディスク収集対象に追加する指定です。両方を無効にしても、既存の `windows.defender` と `windows.antivirus` の選択は変わりません。ディスクの収集対象をログのグループに絞るには `-a windows.security-logs`、隔離ファイルなどのグループに絞るには `-a windows.security-content` を指定します。個別の ID を組み合わせる場合は `-a` を繰り返します。

[ウィザード](../collection-wizard.md)には、各グループの推定サイズとファイル数が表示されます。詳細は `?` で確認できます。複数の項目に一致するファイルは合計で 1 回だけ数え、選択したすべての ID を `Manifest.jsonl` の `ArtifactIds` に記録します。[カスタムコレクター](../commands/custom-collector.md)は対象の端末を事前に調べずに選択内容を保存します。

## 使用例 { #examples }

Windows で管理者権限の PowerShell を開き、既定の収集に両方のグループを追加した計画を外付けドライブに保存します。収集前に `Plan-Files.csv` を確認してください。

```powershell
.\kumade.exe collect-test -w --security-logs --security-content --plan-format csv -o E:\Plans\Security
```

通常の収集にセキュリティログとポリシーを追加します。Defender の隔離ファイルも含まれます。

```powershell
.\kumade.exe collect -w --security-logs --zip E:\Evidence\Security.zip
```

稼働中の端末でログのグループだけを収集します。`-L` は稼働中のシステム情報の収集を、`-P` は永続化の調査と関連ファイルの取得を省略します。Defender の隔離ファイルを含めずにログを取得したい場合に便利です。

```powershell
.\kumade.exe collect -w -L -P -a windows.security-logs --zip E:\Evidence\SecurityLogs.zip
```

[DD または E01 イメージ](offline.md#disk-images)から Wazuh のログと設定だけを収集します。アクセスを制限した保存先を用意してください。

```powershell
.\kumade.exe collect -w -P -i D:\Images\Host.E01 -a windows.security-logs.wazuh -a windows.security-content.wazuh -o E:\Evidence\Wazuh
```

## 製品別の選択 { #product-selections }

収集内容が記載されている列の `windows.security-logs.` または `windows.security-content.` に、表の接尾辞を付けます。例えば `-a windows.security-logs.avast` は Avast のログと Chest のインデックスを指定します。ダッシュは、そのグループに製品専用の定義がないことを表します。正確なパスは[全定義の一覧](catalogue.md)で確認できます。

| 製品・対象 | 接尾辞 | ログ | 隔離ファイルなど |
|---|---|---|---|
| AppLocker / WDAC | `app-control` | AppLocker と Code Integrity のイベント、有効なポリシーファイル | — |
| Avast | `avast` | ウイルス対策、Icarus、ユーザーの各ログ、Chest のインデックス | — |
| AVG | `avg` | ファイル評価データベース、ログ、レポート | — |
| Avira | `avira` | Antivirus、Security、VPN のログ | — |
| Bitdefender | `bitdefender` | ログ、SQLite データベース | — |
| Carbon Black / Bit9 | `carbon-black` | センサーログ、Parity Agent のキャッシュ | — |
| Careto | `careto` | — | ファイル名に基づく 53 件の指標 |
| ComboFix | `combofix` | スキャンレポート | — |
| Cortex XDR | `cortex` | エージェントとコンソールのログ | 解析待ちのファイル |
| CrowdStrike Falcon | `crowdstrike` | — | 隔離ファイル |
| Cybereason | `cybereason` | センサー、ランサムウェア対策、アプリケーション制御のログ | — |
| Cylance | `cylance` | OPTICS と PROTECT のログ | — |
| Elastic Defend | `elastic` | エンドポイントログ | 隔離ファイルとメタデータ |
| Emsisoft | `emsisoft` | スキャンレポート | — |
| ESET | `eset` | セキュリティ製品と管理エージェントのログ | ユーザーとサービスのプロファイル内の隔離ファイル |
| F-Secure | `f-secure` | クライアントログ、定期スキャンのレポート | — |
| HitmanPro / HitmanPro.Alert | `hitmanpro` | スキャンログ、Alert のデータベース | HitmanPro の隔離ファイル |
| Kaspersky Endpoint Security | `kaspersky` | レポート | 駆除・削除前のバックアップ |
| Malwarebytes | `malwarebytes` | スキャン結果、サービスログ | — |
| McAfee / Trellix | `mcafee` | エージェント、エンドポイント、VirusScan、ePO、DLP のログとイベント | — |
| Microsoft Defender | `defender` | 検出履歴、診断ログ、イベントログ | Defender と Microsoft Antimalware の隔離ファイル |
| Microsoft Safety Scanner | `safety-scanner` | スキャンログ | — |
| RogueKiller | `roguekiller` | スキャンレポート | — |
| SecureAge | `secureage` | 製品ログ | — |
| SentinelOne | `sentinelone` | エージェントログ | — |
| Sophos | `sophos` | 製品ログ | Anti-Virus の隔離ファイル |
| SUPERAntiSpyware | `superantispyware` | ユーザーログ | — |
| Symantec Endpoint Protection | `symantec` | クライアントログ、登録情報、イベント | 隔離ファイル、VBN ファイル、ccSubSDK データ |
| Sysmon | `sysmon` | Operational イベントログ | — |
| Tanium | `tanium` | クライアントログ、インストールログ | — |
| Tenable Nessus | `nessus` | スキャナーと Web サーバーのログ | スキャナーのルール |
| TotalAV | `totalav` | 製品ログ | — |
| Trend Micro | `trend-micro` | 製品ログ、接続ログ、レポート | 製品の隔離ファイル |
| VIPRE | `vipre` | エージェントログ、ユーザーログ | — |
| Wazuh | `wazuh` | エージェントログ | エージェントのローカル設定 |
| Webroot | `webroot` | 製品ログ | — |

## 調査上の注意点 { #interpret-the-evidence }

- **レジストリ**　Falcon のエージェント ID を調べるには、`windows.registry.system` で SYSTEM ハイブを収集します。Defender の除外設定、セキュリティセンターの設定、AppLocker のポリシーは SOFTWARE に記録されます。ユーザーの設定には `windows.registry.profiles` を指定します。どちらの定義も既定で有効です。ハイブ内の値は別途確認してください。
- **データベース**　SQLite ファイルと、対応する `-wal`、`-shm`、`-journal` は一緒に保管します。Kumade は[使用中のデータベースを取得する段階](../acquisition-order.md)でこれらをコピーします。稼働中の端末では収集中に内容が変わることがあります。
- **隔離ファイル**　Kumade は元のバイト列をそのままコピーします。検体の復元、復号、実行は行いません。解析待ちのファイルは判定が済んでいない場合があります。Careto の指標と同じファイル名を正規のソフトウェアが使う場合もあります。判定する前に製品の検出履歴、時刻、ファイルのハッシュを照合してください。
- **収集範囲**　カタログは特定のパスを対象にします。例えば Wazuh の `ossec.conf` と Nessus の `nessusd.rules` はログとは別に選択します。Wazuh の `client.keys` と `authd.pass` は対象外です。ログや設定にも機密情報が含まれる場合があります。アクセスを制限し、[出力の暗号化](../output/zip.md#post-quantum-encryption)を検討してください。
- **ボリューム**　対象ファイルを含むボリュームを通常の収集対象に含めてください。Elastic はメタデータとは別のボリュームの `.equarantine` にファイルを保存することがあります。追加ドライブが NTFS メタデータのみの収集対象の場合、そのフォルダーは取得できません。必要に応じてボリュームを個別に指定してください。EFI ポリシーの取得には対象ファイルが見える収集元が必要です。このオプションで EFI パーティションがマウントされることはありません。
- **結果の確認**　製品のバージョン、独自のパス、アクセス制限、保持期間によって取得できるファイルが変わります。`Coverage.csv`、`DiscoveryIssues.csv`、`Errors.csv` を確認してください。ファイルが見つからないだけで製品が未導入または無効だったとは判断できません。

## 参考資料 { #references }

Michael Abbassat 氏の [Windows Security](https://artefacts.sh/#windows?section=security)（2026-12-20、[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)）を基に、製品別にパスを整理しました。広範囲に一致するパスを絞り、データベースの関連ファイルやベンダーが公開している保存先を追加しました。テストには架空のパスと無害なファイルを使用しています。

- [Microsoft のアプリケーション制御ポリシーの保存先](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/windows-defender-application-control/deployment/disable-wdac-policies)
- [Elastic の隔離ファイルとメタデータ](https://www.elastic.co/docs/solutions/security/configure-elastic-defend/configure-an-integration-policy-for-elastic-defend)
- [Kaspersky のレポートとバックアップ](https://support.kaspersky.com/KESWin/11.5.0/en-US/178491.htm)
- [Tenable Nessus のルールファイル](https://docs.tenable.com/nessus/Content/SettingsAdvanced.htm)
- [Wazuh エージェントのログ](https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/troubleshooting.html)
- [Wazuh エージェントの設定](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/)
- [Broadcom Carbon Black センサーのログ](https://knowledge.broadcom.com/external/article/286973/where-are-the-sensor-logs-in-windows-sen.html)
