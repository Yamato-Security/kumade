# AI assistants

Kumade can preserve local chat history, tool activity, edits and Windows Recall data across the user profiles it discovers. The 12 additional definitions are **off by default**. In the collection wizard or `custom-collector`, answer Yes to **Additional AI assistant data** to include them.

## Choose the scope

Preview all 12 definitions and review `Plan-Files.csv` for paths, sizes and matching artifact IDs. The plan contains filenames and can itself be sensitive.

```powershell
.\kumade.exe collect-test -a windows.ai --plan-format csv -o E:\Plans\AI
```

Add the AI definitions to a normal Windows collection with `--ai`. This also preserves the usual user registry hives.

```powershell
.\kumade.exe collect -w --ai -o E:\Evidence
```

For a focused collection, use `-a windows.ai` for all 12 products or repeat `-a` with specific IDs. These examples use `-L` to skip live inventory and `-P` to skip additional files from persistence hunting.

```powershell
.\kumade.exe collect -w -L -P -a windows.ai -o E:\Evidence
.\kumade.exe collect -w -L -P -a windows.ai.codex -a windows.ai.cursor -o E:\Evidence
```

The same selection works on mounted Windows volumes and [DD or E01 images](offline.md#disk-images).

```bash
kumade collect -w -P -i workstation.E01 -a windows.ai.claude -o /mnt/evidence
```

## What each ID collects

| Artifact ID | Local evidence |
|---|---|
| `windows.ai.chatgpt` | ChatGPT desktop package settings, cache, IndexedDB and LevelDB |
| `windows.ai.claude` | Claude Code sessions, file history, hooks and settings, Claude Desktop and Cowork sessions |
| `windows.ai.cline` | Cline CLI and VS Code tasks, checkpoints, logs and rules |
| `windows.ai.codex` | Codex session transcripts, shell snapshots, history, logs and databases |
| `windows.ai.copilot` | GitHub Copilot CLI sessions, command history and VS Code extension state |
| `windows.ai.cursor` | Cursor transcripts, terminal records, edits, backups, workspace databases and machine hooks |
| `windows.ai.gemini` | Gemini CLI chats, project history, extension manifests and user and machine settings |
| `windows.ai.msty` | Msty conversation databases and companion files |
| `windows.ai.opencode` | OpenCode sessions, project snapshots, local state and configuration |
| `windows.ai.recall` | Local Windows Recall databases, indexes and screen captures |
| `windows.ai.roo-code` | Roo Code task history, checkpoints, cache and settings |
| `windows.ai.vscode` | VS Code chat and chat editing sessions, including transferred chats |

Kumade prioritizes active SQLite and LevelDB stores and their companion files ahead of bulk data such as Recall screenshots. A running application can still change its database during acquisition. Keep the companion files with the database.

See the [catalogue](catalogue.md#ai-assistants) for the exact matching paths. Check `Kumade/Coverage.csv` by product and `Kumade/DiscoveryIssues.csv` for gaps. Matching a settings file alone does not establish that anyone sent a prompt or ran a command.

## Recall policy and overlapping files

The user policy key `HKU\<SID>\Software\Policies\Microsoft\Windows\WindowsAI` lives inside `NTUSER.DAT`. To include it with a focused Recall collection, add `windows.registry.profiles`. This collects whole profile hives and their recovery files. Kumade preserves Recall files as stored and does not decrypt them.

```powershell
.\kumade.exe collect -w -L -P -a windows.ai.recall -a windows.registry.profiles -o E:\Evidence
```

Even with the additional definitions off, `windows.developer` still covers the `.claude` and `.codex` directories, and `windows.registry.packages` includes packaged app settings. When several definitions match a file, Kumade records the matching IDs and copies the file once. To limit exposure, select the specific IDs you need.

## Handling sensitive data

Chats, cached code, screenshots and configuration files can contain personal data or secrets. Limit access to the plan and the results. Consider an [encrypted ZIP](../output/zip.md#post-quantum-encryption). Kumade reads local files without contacting the AI providers. Custom storage locations and cloud-only content can be absent.

Paths adapted from Michael Abbassat’s [artefacts.sh Windows AI assistants](https://artefacts.sh/#windows?section=ai) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Kumade groups the locations by product, uses recursive patterns for nested sessions and includes database companions.
