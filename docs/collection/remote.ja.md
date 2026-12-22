# Windows のリモートアクセス { #windows-remote-access }

リモート操作が疑われる場合は、まず接続記録を確認します。サポートツールは正規の管理業務でも使われます。誰が接続を要求したか、接続が成立したか、どの程度続いたか、ファイルの転送があったかを調べます。

## 収集範囲の選択 { #choose-the-scope }

| 選択項目 | 既定値 | 収集対象 |
|---|---|---|
| [標準の収集](index.md) | 有効 | Windows イベント、レジストリハイブ、RDP の設定とキャッシュ、SSH 関連ファイル、AnyDesk、RustDesk、TeamViewer、Splashtop の一部の記録。 |
| [リモート接続ログ](catalogue.md#remote-logs) · `--remote-logs` | 無効 | 接続と転送の記録、クライアントとエージェントの診断ログ、セッションデータベース、一部のイベントを対象とする 72 個の定義。 |
| [リモートアクセスの設定](catalogue.md#remote-profiles) · `--remote-profiles` | 無効 | 設定、最近の接続先、保存したサイト、クライアントの状態を対象とする 56 個の定義。認証情報が含まれる場合があります。 |
| [セッションの内容](catalogue.md#remote-content) · `--remote-content` | 無効 | 録画、チャット、キャッシュ、受信ファイル、診断データを対象とする 11 個の定義。収集の許可と保存先の空き容量を先に確認してください。 |
| [リモートツールのプログラム](catalogue.md#remote-binaries) · `--remote-binaries` | 無効 | 一部のエージェント、サポートツール、インストーラー、ライブラリ、スクリプトを対象とする 57 個の定義。安全性が不明なため実行しないでください。 |

**ログだけを対象にする場合**は `-a windows.remote-logs` を指定します。通常の収集に `--remote-logs` を追加した場合、既定の収集項目も対象に残ります。たとえば `windows.remoteaccess` は AnyDesk の `user.conf` と RustDesk の `RustDesk_local.toml` を、`windows.rdp` は画面の一部を含むキャッシュを、`windows.ssh` は秘密鍵を含む可能性があるファイルを収集します。あるグループを無効にしても、別のグループで選択したファイルは除外されません。

[ウィザード](../collection-wizard.md)では、グループごとに推定サイズとファイル数を確認できます。詳しい説明は `?` で表示します。複数の項目で選択したファイルは転送量の合計で 1 回だけ数え、該当する ID は `Manifest.jsonl` の `ArtifactIds` に記録します。[カスタムコレクター](../commands/custom-collector.md)は対象端末を調べずに設定を保存するため、事前のサイズ見積もりは表示しません。

## 使用例 { #examples }

Windows で管理者権限の PowerShell を起動します。まず既定の収集項目と 4 グループの収集計画を外付けドライブに保存し、コピー前に `Plan-Files.csv` を確認します。

```powershell
.\kumade.exe collect-test -w --remote-logs --remote-profiles --remote-content --remote-binaries --plan-format csv -o E:\Plans\Remote
```

既定の収集にリモート接続ログを追加し、別のボリュームに ZIP 形式で保存します。

```powershell
.\kumade.exe collect -w --remote-logs --zip E:\Evidence\Remote.zip
```

稼働中の端末で AnyDesk と ScreenConnect のログとセッション記録だけを収集する例です。`-L` で稼働中のシステム情報の収集を、`-P` で永続化の調査と関連ファイルの取得を省略します。Windows の Application ログも必要なら `-a windows.eventlogs` を追加してください。

```powershell
.\kumade.exe collect -w -L -P -a windows.remote-logs.anydesk -a windows.remote-logs.screenconnect -o E:\Evidence\Support
```

[DD または E01 イメージ](offline.md#disk-images)から RDP イベントと接続設定を収集します。ビットマップキャッシュの収集には専用の `windows.remote-content.rdp` を指定します。

```powershell
.\kumade.exe collect -w -P -i D:\Images\Host.E01 -a windows.remote-logs.rdp -a windows.remote-profiles.rdp -o E:\Evidence\RDP
```

## 調査の着眼点 { #what-to-check }

[カタログ](catalogue.md#remote-logs)に製品別の ID と収集パスを掲載しています。グループ全体を選択するには、`-a windows.remote-logs`、`-a windows.remote-profiles`、`-a windows.remote-content`、`-a windows.remote-binaries` を使います。複数の項目を組み合わせる場合は `-a` を繰り返して指定します。

| 製品 | ID の例 | 確認事項 |
|---|---|---|
| AnyDesk | `windows.remote-logs.anydesk` | `connection_trace.txt` で接続が承認されたか拒否されたかを確認し、クライアントとサービスの記録を `file_transfer_trace.txt` と照合します。 |
| ScreenConnect | `windows.remote-logs.screenconnect` | サーバーでは `Session.db` とジャーナルを確認します。クライアントではローカルログを調べ、`user.config` が必要なら `windows.remote-profiles.screenconnect` を追加します。`user.config` はユーザーとシステムのプロファイルにもあります。 |
| TeamViewer | `windows.remote-logs.teamviewer` | 現在のログとローテーション済みのログを `Connections_incoming.txt` と照合します。チャットのデータベースは `windows.remote-content.teamviewer` で収集します。 |
| RustDesk | `windows.remote-logs.rustdesk` | ユーザーのプロファイルに加え、`LocalService` などのサービスプロファイルも確認します。 |
| Splashtop | `windows.remote-logs.splashtop` | エージェントの `SRAgent.sqlite3` を、セッションイベントやクライアントとゲートウェイのログと照合します。 |
| Quick Assist / Remote Help | `windows.remote-logs.quick-assist` | WebView の `History` があれば調べます。セッションストレージは `windows.remote-content.quick-assist` で追加します。アプリの起動だけでは遠隔操作が行われたとは判断できません。 |
| Remote Desktop | `windows.remote-profiles.rdp` | 保存された `.rdp` ファイルやストアアプリの `.model` ファイルを `windows.remote-logs.rdp` の記録と照合します。 |
| リモート デスクトップのバイナリ | `windows.remote-binaries.rdp` | クライアントの `mstsc.exe` は `System32` と `SysWOW64` にあります。サービスの DLL `System32\termsrv.dll` は、同じ Windows ビルドの正常なファイルと照合します。ファイルが存在するだけでは RDP 接続があったとは判断できません。 |
| Chrome Remote Desktop | `windows.remote-logs.chrome` | インストール先とバージョン別フォルダーでホストのログを探します。実行ファイルの存在だけで接続の有無は判断できません。 |
| Atera | `windows.remote-logs.atera` | `Agent/logs` でサービスの動作を確認します。各エージェントパッケージは `Packages` の下に `log.txt` を書き込み、コンソールのターミナルのパッケージは実行されたコマンドとその出力をすべて記録します。インストールログだけでは接続の成立を確認できません。 |
| NinjaOne | `windows.remote-logs.ninjaone` | エージェントの動作を承認済みの保守時間やサポート記録と照合します。 |
| OpenSSH | `windows.remote-logs.ssh` | OpenSSH のイベントと、ファイル出力が有効ならログファイルも確認します。`windows.remote-profiles.ssh` は設定、ホストの履歴、公開鍵を対象とします。 |
| Supremo | `windows.remote-content.supremo` | 受信ファイルは実行せず、`windows.remote-logs.supremo` のログで転送の痕跡を確認します。 |

セッション時刻や識別子を Windows のログオン、接続元アドレス、承認済みのサポート記録と照合します。ログごとにタイムゾーンも確認します。接続設定やプログラムの存在、接続要求の記録だけで、誰が端末を操作したかを特定することはできません。

## 収集範囲と取り扱い { #scope-and-handling }

- **データベース。** SQLite データベースは `-wal`、`-shm`、`-journal` と一緒に保管します。Kumade は[稼働中のデータベースを収集する段階](../acquisition-order.md)でこれらを取得します。稼働中のデータベースは取得中にも変化します。サーバーにしかないデータベースはクライアントから取得できません。
- **レジストリ。** リモートデスクトップ、PuTTY、WinSCP、クライアントの自動起動設定、サービスの調査に使うハイブは、既定の `windows.registry.system` と `windows.registry.profiles` で収集します。対象を限定する場合は、必要に応じてこの 2 つの ID を追加してください。ハイブを取得できても、特定のキーが存在するとは限りません。
- **機密情報。** 今回追加した 4 グループは、エージェントの機密情報専用ファイル、SSH 秘密鍵、汎用的なキーロガーの保存先、WebView のログイン情報や Cookie のデータベースを対象にしていません。ただし設定、ログ、録画にも機密情報が含まれる場合があります。保存先のアクセス権を制限してください。Kumade はファイルを復号・実行せずにコピーします。
- **保存場所。** Windows Vista および Windows Server 2008 以降の既知の製品フォルダーとファイル形式を対象にします。`WinSCP.ini`、`.rdg`、`.rdg.old`、名前が不定の実行ファイルを探すためにディスク全体を再帰的に検索することはありません。既存の自動起動や一時配置先の定義で収集されるプログラムもあります。保存先の変更、ログのローテーション、ログ出力の無効化も、記録が見つからない原因になります。

ポータブル版 WinSCP が対象外の場所にある場合は、INI ファイルがあるフォルダーを `-d` で直接指定します。Remote Desktop Connection Manager のファイルがあるフォルダーを調べる場合は `-a windows.remote-profiles.rdcman` を使います。

```powershell
.\kumade.exe collect-test -w -P -d D:\Portable\WinSCP -a windows.remote-profiles.winscp -o E:\Plans\WinSCP
```

## 参考資料 { #references }

Michael Abbassat 氏の [Windows Remote](https://artefacts.sh/#windows?section=remote)（2026 年 12 月 20 日、[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)）をもとに、証拠の種類ごとに収集パスを整理し、広範なフォルダー検索を限定しました。製品ごとの保存場所の違いやデータベースのジャーナルも追加しています。

- [AnyDesk のトレースファイルと着信要求](https://support.anydesk.com/docs/what-are-trace-files)
- [TeamViewer のログ保存先とローテーション](https://www.teamviewer.com/en/global/support/knowledge-base/teamviewer-remote/contact-support/find-your-log-files/)
- [Windows 版 Atera エージェントのログ](https://support.atera.com/hc/en-us/articles/215955967-Troubleshoot-Atera-s-Windows-agent)
- [Microsoft リモート ヘルプのログ](https://learn.microsoft.com/en-us/intune/remote-help/troubleshoot)
- [クイック アシストの WebView の調査](https://hackuponthegale.github.io/blog/dfir/QuickAssist1)
- [Microsoft リモートデスクトップアプリと MSTSC の痕跡](https://www.zerofox.com/blog/remote-desktop-application-vs-mstsc-forensics-the-rdp-artifacts-you-might-be-missing/)
- [RustDesk のアクセスログの保存先](https://github.com/rustdesk/rustdesk/wiki/FAQ#access-logs)
- [Windows の OpenSSH ログ](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/enable-openssh-verbose-logging)
