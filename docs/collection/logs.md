# Windows diagnostic logs

Windows event logs tell you when a service failed. To find out what happened just before the failure, check whether an update, a management agent or a reboot was involved. Start with the ordinary event and setup logs. Add traces for the period in question if the sequence is still unclear.

## Choose the scope

| Optional switch | Definitions | Evidence |
|---|---|---|
| [`--system-logs`](catalogue.md#system-logs) | 6 | Pending file operations, WMI text logs, Search gather logs, Configuration Manager client logs, Azure VM agent and Office diagnostics. |
| [`--system-traces`](catalogue.md#system-traces) | 7 | Existing ETW traces, performance logs, SleepStudy, Windows Update and selected per-user traces. |
| [`--wer-content`](catalogue.md#wer-content) | 1 | Selected Windows Error Reporting (WER) attachments and crash dumps, which may contain private memory. |

These groups are off by default. `--system-logs` adds to the usual disk selection. `-a windows.system-logs` selects that group. A file selected by several definitions is copied once. The [wizard](../collection-wizard.md) estimates size before acquisition. The same choices are available in [custom-collector](../commands/custom-collector.md), where the target size is unknown.

Standard collection already covers `windows.eventlogs`, system registry hives, setup logs under `windows.logs`, Search data and WER reports and minidumps (`windows.wer`). A group can match some of the same files. For the Windows Update history database and its transaction logs, add [`--software`](software.md). The catalog excludes the old Windows XP and Server 2003 `.evt` logs.

Windows Search can rotate its logs while a collection runs. Kumade queues `GatherLogs` at the front of the first disk batch alongside the USN journal. This applies both to the default machine Search tree and to additional logs selected with `--system-logs`. If a log vanishes, check the [retry count and outcome](../output/verification.md#source-read-retries-and-file-errors) in `Manifest.csv`.

## Investigate an unexpected restart

Preview the standard selection with the additional logs and traces. Check `Plan.json` for the actual files, then collect to a separate drive.

```powershell
.\kumade.exe collect-test -w --system-logs --system-traces -o E:\Plan
.\kumade.exe collect -w --system-logs --system-traces -o E:\Evidence
```

1. Compare the shutdown and startup events with `PFRO.log` and Configuration Manager records such as `AppEnforce.log`. The previous client log may have a `.lo_` extension.
2. Check the Windows Update ETL files under `Windows\Logs\WindowsUpdate`. Standard collection already includes `Windows\Logs` and `Windows\Panther`. For those files, `--system-traces` adds a matching ID without making a second copy. It also selects files outside those folders, including `UpdateSessionOrchestration.etl` under `ProgramData\USOShared\Logs` and rotated WMI and WDI traces such as `.etl.001`. Collecting an ETL file does not start a tracing session or decode its events.
3. Correlate any WER report with the application, report identifier and time of failure. An attachment alone does not identify the cause of a crash.

## Limit a second collection

To preserve just the WER reports and attachments on a live Windows host, skip live inventory (`-L`) and persistence file discovery (`-P`). Get authorization for memory content before enabling the second group.

```powershell
.\kumade.exe collect -w -L -P -a windows.wer -a windows.wer-content -o E:\Crash
```

Check `ReportArchive`, `ReportQueue` and `Temp`. The optional selection includes `.dmp`, `.hdmp`, `.cab`, `.etl`, `.werhdmp`, `.werdump` and `.tmp` in those directories. It cannot recover an attachment already removed by Windows. Existing WER files are independent of capturing live RAM. For a narrower trace investigation select one ID, for example `-a windows.system-traces.wdi`.

## References

Kumade adapts locations from Michael Abbassat’s [Windows Logs reference](https://artefacts.sh/#windows?section=logs) (20 December 2026, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). The catalog limits broad searches, separates optional groups and includes additional layouts and synthetic tests.

- [Windows Update log files](https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-logs)
- [Configuration Manager log files](https://learn.microsoft.com/en-us/intune/configmgr/core/plan-design/hierarchy/log-files)
- [Tracing WMI activity](https://learn.microsoft.com/en-us/windows/win32/wmisdk/tracing-wmi-activity)
- [Windows Error Reporting](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/windows-error-reporting)
