# Windows のアカウント活動 { #windows-account-activity }

端末からクラウドのアカウントを操作した可能性がある場合は、まず Windows のログオンを調べます。SID、プロファイルの場所、時刻をクライアント側の痕跡と照合します。本番環境のエイリアスが登録されているだけでは、その端末から本番環境にサインインしたとは断定できません。

## 収集範囲の選択 { #choose-the-scope }

| 追加オプション | 定義数 | 収集対象 |
|---|---|---|
| [`--account-logs`](catalogue.md#account-logs) | 6 | Windows のセキュリティ・認証関連イベントの一部と、1Password、SnowSQL、Salesforce、Google Cloud、Azure CLI の診断ログ。 |
| [`--account-profiles`](catalogue.md#account-profiles) | 8 | KeePass、KeePassXC、Oracle、GitHub、Salesforce、Azure、Google Cloud、AWS、OCI のクライアント設定やエイリアスの一部。 |
| [`--account-history`](catalogue.md#account-history) | 4 | AWS CLI の履歴と SQLite の復旧用ファイル、SnowSQL の履歴、Azure CLI のコマンドログ、特定の名前の一時ファイル。 |

いずれのグループも既定では無効です。`--account-logs` は通常の収集に追加し、`-a windows.account-logs` はディスク上の収集対象をそのグループに絞ります。複数の定義に一致したファイルは 1 回だけコピーします。[ウィザード](../collection-wizard.md)では収集前に容量の目安を確認できます。[custom-collector](../commands/custom-collector.md) でも同じ項目を選択できますが、対象端末の容量は表示されません。

## Windows の証拠から調べる { #start-with-windows-evidence }

通常の収集には Windows イベントログ、レジストリハイブとその復旧用ファイルが含まれます。最初に範囲を絞るには、Security、Directory Service、NTLM、AAD、User Device Registration、User Profile Service のうち、存在するイベントログだけを選択します。次の例ではライブ情報の収集（`-L`）と永続化関連ファイルの収集（`-P`）も省きます。

```powershell
.\kumade.exe collect -w -L -P -a windows.account-logs.events -o E:\SignIns
```

プロファイルと利用者を対応付ける場合は、通常の収集範囲を維持してください。SOFTWARE ハイブ内の `ProfileList` で SID とローカルプロファイルのパスを照合できます。収集計画でハイブを確認できても、個々の値の存在までは分かりません。イベントがない場合は、ログの無効化や上書きも考慮します。

## クライアント側の痕跡の確認 { #check-the-client-trail }

まずログと設定の収集計画を確認します。コマンド履歴の収集が許可されていれば、対象クライアントの履歴だけを別に取得します。AWS CLI の履歴は端末側で有効な場合に記録され、リクエストのパラメーターや応答が含まれることがあります。データベースと SQLite の関連ファイルは使用中のデータベースの段階でまとめて取得します。

```powershell
.\kumade.exe collect-test -w --account-logs --account-profiles -o E:\Plan
.\kumade.exe collect -w -L -P -a windows.account-history.aws -o E:\ClientHistory
```

コマンドの時刻と対象サブスクリプションをクラウド側の監査記録と照合します。失敗したコマンドや端末側で拒否されたコマンドも履歴に残る場合があります。`execute.bat` や `__output` という名前は正規の一時ファイルにも使われるため、作成元や時刻を調べてから使用ツールを判断します。

## 収集結果の保護 { #protect-the-results }

ログ、コマンド引数、設定ファイルに秘密情報が書き込まれている場合があり、どのグループにも機密情報が含まれ得ます。結果へのアクセスを制限してください。今回のグループはパスワード保管庫、専用の鍵ファイル、トークンキャッシュを対象にせず、`--dpapi` も有効にしません。ただし、他の選択範囲と重複する場合があります。通常の収集にも一部の開発ツールの設定やレジストリデータが含まれ、パッケージ全体を選ぶと認証状態が含まれることがあります。

## 参考資料 { #references }

Michael Abbassat 氏の [Windows Accounts](https://artefacts.sh/#windows?section=accounts)（2026 年 12 月 20 日、[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)）をもとに、対象パスを絞り込み、任意のグループに分類しました。別の保存先やテスト用の架空のパスも追加しています。

- [AWS CLI の履歴とデータ保護](https://docs.aws.amazon.com/cli/latest/userguide/data-protection.html)
- [Azure CLI の構成](https://learn.microsoft.com/cli/azure/azure-cli-configuration)
- [SnowSQL の構成](https://docs.snowflake.com/en/user-guide/snowsql-config)
- [GitHub CLI の設定フォルダー](https://cli.github.com/manual/gh_help_environment)
- [KeePass の設定の保存先](https://keepass.info/help/base/configuration.html)
