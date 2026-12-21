# Windows execution and command history

Start by asking what the record can establish. A shortcut shows where it points. A scheduled job definition shows what was configured. A saved result can tell you whether a particular run succeeded. Collect each type of evidence according to the question you need to answer.

## Choose the scope

| Optional switch | Definitions | Evidence |
|---|---|---|
| [`--execution-traces`](catalogue.md#execution-traces) | 13 | CLR usage logs, compatibility reports, selected app and search indexes, Desktop and Start Menu shortcuts, PowerShell job definitions, specific library locations and recent activity. |
| [`--command-history`](catalogue.md#command-history) | 4 | Shell and console histories, WSL 1 history files and selected Git configurations and reflogs. |
| [`--command-output`](catalogue.md#command-output) | 3 | PowerShell transcripts and scheduled job results, plus temporary output files matching specific locations and names. |
| [`--clipboard`](catalogue.md#clipboard) | 3 | Saved Windows clipboard history and Clipboard Master records, backups and pictures. |

These groups are off by default. `--execution-traces` adds to the usual disk selection. `-a windows.execution-traces` selects that group. A file selected by several definitions is copied once. The [wizard](../collection-wizard.md) estimates size before acquisition. The same choices are available in [custom-collector](../commands/custom-collector.md), where the target size is unknown.

## Check the standard selection first

Standard collection already includes Prefetch, Amcache, PCA, SRUM, Windows event logs, recent shortcuts, Jump Lists, ISE autosaves and the registry hives that hold UserAssist and BAM. A collected hive may lack a particular key. Check the source record and correlate times, account and executable path before concluding that a program ran.

Standard `windows.powershell` and `windows.developer` coverage includes user PSReadLine history, `.bash_history` and `.python_history`. Leaving `--command-history` off does not remove these files. For Office recent items beyond shortcuts and Dropbox sync or recent activity, see [file activity](files.md) and `--file-activity`.

```powershell
.\kumade.exe collect-test -w --execution-traces --command-history -o E:\Plan
.\kumade.exe collect -w --execution-traces --command-history -o E:\Evidence
```

In user, service and system profiles, .NET Framework writes per-process logs under `AppData\Local\Microsoft\CLR_*\UsageLogs`. Look for records such as `UsageLogs\Tool.exe.log`. The same selection also includes logs directly under the CLR version directory. For example, `ngen.log` describes native image generation and by itself does not establish that a particular program ran.

## Compare a job with its results

Use the first command for PowerShell job definitions. Add the second selection to preserve the output too. These examples skip live inventory (`-L`) and Persistence Hunter (`-P`) and restrict disk collection to the selected definitions.

```powershell
.\kumade.exe collect -w -L -P -a windows.execution-traces.scheduled-jobs -o E:\Definitions
.\kumade.exe collect -w -L -P -a windows.execution-traces.scheduled-jobs -a windows.command-output.scheduled-jobs -o E:\Jobs
```

Match `ScheduledJobDefinition.xml` to the `Output` directory under the same profile and job. Check the status and result files for each run. Older results may have expired. Transcripts may be absent or written to a custom destination. Windows diagnostic `EventTranscript.db` is separate from PowerShell transcripts.

Select `--command-output` to copy short-lived files such as `Windows\Temp\__output`, `Windows\Temp\execute.bat` and `AppData\Local\Temp\execute.bat` early. These filenames can have legitimate uses. Compare their contents and times with process and logon events.

## Limit sensitive data

Histories, job arguments, transcripts, repository URLs and clipboard entries can contain secrets. Collect them only when authorized and protect the results. Review the plan before including saved images. `--clipboard` reads files on disk. It never queries the live clipboard.

```powershell
.\kumade.exe collect-test -w -P -a windows.clipboard -o E:\ClipboardPlan
.\kumade.exe collect -w -L -P -a windows.command-history.wsl -o E:\ShellHistory
```

The WSL selector reads unpacked WSL 1 paths, including the older Windows 10 layout. For a WSL 2 disk use [storage collection](storage.md). Git selection scans named workspaces such as `source/repos` and `Documents/GitHub`. It looks for `.git/config` and reflogs under `.git/logs`. Bare repositories, linked worktrees and custom locations may need a separate catalog. A reflog records reference changes. A shell history entry alone cannot prove that a command completed.

## References

Kumade adapts locations from Michael Abbassat’s [Windows Execution reference](https://artefacts.sh/#windows?section=execution) (20 December 2026, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). The catalog limits broad searches, separates optional groups and includes additional layouts and synthetic tests.

- [Microsoft on PowerShell scheduled jobs](https://learn.microsoft.com/en-us/powershell/module/psscheduledjob/about/about_scheduled_jobs)
- [PowerShell transcripts](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.host/start-transcript)
- [Windows clipboard history](https://support.microsoft.com/en-us/windows/apps/using-the-clipboard)
- [Git repository layout](https://git-scm.com/docs/gitrepository-layout)
