# AI アシスタント { #ai-assistants }

Kumade は、検出したユーザープロファイルごとに、端末に残るチャット履歴、ツールの使用記録、編集履歴、Windows Recall のデータを保全できます。追加の収集定義 12 個は**既定で無効**です。収集ウィザードまたは `custom-collector` で **Additional AI assistant data** に Yes と答えると有効になります。

## 収集範囲の選択 { #choose-the-scope }

まず 12 個の定義をすべて指定して収集計画を作成し、`Plan-Files.csv` でパス、サイズ、一致したアーティファクト ID を確認します。計画にはファイル名が含まれるため、取り扱いに注意してください。

```powershell
.\kumade.exe collect-test -a windows.ai --plan-format csv -o E:\Plans\AI
```

Windows で通常の収集に AI 関連の定義を加えるには `--ai` を指定します。通常の収集対象であるユーザーのレジストリハイブも保全されます。

```powershell
.\kumade.exe collect -w --ai -o E:\Evidence
```

収集範囲を 12 製品に絞るには `-a windows.ai` を使います。特定の製品を複数選ぶには `-a` を繰り返します。次の例では `-L` で稼働中のシステム情報の収集を、`-P` で永続化の調査に伴うファイルの追加収集を省略します。

```powershell
.\kumade.exe collect -w -L -P -a windows.ai -o E:\Evidence
.\kumade.exe collect -w -L -P -a windows.ai.codex -a windows.ai.cursor -o E:\Evidence
```

マウント済みの Windows ボリュームや [DD、E01 イメージ](offline.md#disk-images)でも同じ方法で対象を選択できます。

```bash
kumade collect -w -P -i workstation.E01 -a windows.ai.claude -o /mnt/evidence
```

## ID ごとの収集対象 { #what-each-id-collects }

| アーティファクト ID | 端末に残る証拠 |
|---|---|
| `windows.ai.chatgpt` | ChatGPT デスクトップアプリのパッケージ設定、キャッシュ、IndexedDB、LevelDB |
| `windows.ai.claude` | Claude Code のセッション、ファイル履歴、フック、設定、Claude Desktop と Cowork のセッション |
| `windows.ai.cline` | Cline CLI と VS Code のタスク、チェックポイント、ログ、ルール |
| `windows.ai.codex` | Codex のセッション記録、シェルのスナップショット、履歴、ログ、データベース |
| `windows.ai.copilot` | GitHub Copilot CLI のセッション、コマンド履歴、VS Code 拡張機能の状態、ワークスペースごとの会話記録 |
| `windows.ai.cursor` | Cursor の会話記録、ターミナルの記録、編集履歴、バックアップ、ワークスペースのデータベース、端末全体のフック |
| `windows.ai.gemini` | Gemini CLI のチャット、プロジェクト履歴、拡張機能のマニフェスト、ユーザー設定と端末設定 |
| `windows.ai.msty` | Msty の会話データベースと付随ファイル |
| `windows.ai.opencode` | OpenCode のセッション、プロジェクトのスナップショット、端末に保存された状態と設定 |
| `windows.ai.recall` | Windows Recall のローカルデータベース、インデックス、画面のキャプチャ |
| `windows.ai.roo-code` | Roo Code のタスク履歴、チェックポイント、キャッシュ、設定 |
| `windows.ai.vscode` | VS Code のチャットと編集セッション、転送されたチャット、状態データベース、ワークスペースのメタデータ |

Kumade は SQLite や LevelDB のデータベースと付随ファイルを、Recall の画面キャプチャなどの大容量データより先に収集します。稼働中のアプリケーションが収集中にデータベースを更新することもあるため、付随ファイルはデータベースと一緒に保管してください。

具体的なパスは[アーティファクト一覧](catalogue.md#ai-assistants)を参照してください。製品別の収集結果は `Kumade/Coverage.csv` で、探索時の問題は `Kumade/DiscoveryIssues.csv` で確認できます。設定ファイルだけでは、プロンプトが送信されたか、コマンドが実行されたかは判断できません。

## VS Code と GitHub Copilot { #vs-code-and-github-copilot }

VS Code のチャット履歴と Copilot 独自の会話記録を両方保全するには、次の 2 つの定義を指定します。Windows 版の VS Code と VS Code Insiders の標準の保存先が対象です。

```powershell
.\kumade.exe collect -w -L -P -a windows.ai.vscode -a windows.ai.copilot -o E:\Evidence
```

- `windows.ai.vscode` は、ワークスペース、グローバル、プロファイルの各保存先から `state.vscdb`、その `.backup` コピー、残っている SQLite の付随ファイルを保全します。`workspace.json` からワークスペース ID に対応するプロジェクトを特定できる場合があります。チャットフォルダーがなくても、これらのファイルを収集します。
- [VS Code 1.97](https://github.com/microsoft/vscode/blob/1.97.0/src/vs/workbench/contrib/chat/common/chatServiceImpl.ts#L178-L202) では `interactive.sessions` に会話の内容が保存される場合がありました。[VS Code 1.151.1](https://github.com/microsoft/vscode/blob/1.151.1/src/vs/workbench/contrib/chat/common/model/chatSessionStore.ts#L457-L472) では `chat.ChatSessionStore.index` にセッションのメタデータが保存されます。本文を探すには、セッション ID を `chatSessions` または `emptyWindowChatSessions` の記録と照合してください。本文が失われた後もインデックスだけが残る場合があります。
- `windows.ai.copilot` では各ワークスペース内の `GitHub.copilot-chat/transcripts/*.jsonl` も収集します。この ID だけを指定した場合、VS Code の共有データベースは収集しません。

チャットを使っていない端末でも、共有データベースにはエディターや拡張機能の状態が記録されることがあります。ファイル全体へのアクセスを制限し、調査には作業用コピーを使ってください。

## Recall のポリシーと重複するファイル { #recall-policy-and-overlapping-files }

ユーザーのポリシーキー `HKU\<SID>\Software\Policies\Microsoft\Windows\WindowsAI` は `NTUSER.DAT` に含まれます。Recall に絞った収集でポリシーも保全する場合は `windows.registry.profiles` を追加してください。各プロファイルのハイブ全体と復旧用ファイルも収集対象になります。Kumade は Recall のファイルを復号せずにそのまま保全します。

```powershell
.\kumade.exe collect -w -L -P -a windows.ai.recall -a windows.registry.profiles -o E:\Evidence
```

追加の定義が無効でも、`windows.developer` には `.claude` と `.codex` のディレクトリが、`windows.registry.packages` にはパッケージアプリの設定が含まれます。複数の定義に一致するファイルは、該当する ID をすべて記録し、コピーは 1 回だけ行います。収集範囲を制限するには、必要な ID だけを選択してください。

## 機密情報の取り扱い { #handling-sensitive-data }

チャット、キャッシュに残ったコード、画面のキャプチャ、設定ファイルには個人情報や機密情報が含まれることがあります。収集計画と結果へのアクセスを制限し、[暗号化 ZIP](../output/zip.md#post-quantum-encryption) の利用を検討してください。Kumade は AI サービスに接続せず、端末上のファイルを読み取ります。独自の保存先やクラウドだけにあるデータは収集できないことがあります。

収集パスは Michael Abbassat 氏の [artefacts.sh の Windows AI アシスタント一覧](https://artefacts.sh/#windows?section=ai) を [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) に基づいて利用しています。製品ごとに分類し、入れ子になったセッションを再帰的に検索できるように変更し、データベースの付随ファイルも追加しました。
