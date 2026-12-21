# Windows persistence evidence

Start with the standard collection to find out what Windows is configured to start and to preserve the files it points to. If an application was removed, a user profile is incomplete or a startup entry was deleted, you may also need the files left behind. Choose those locations separately.

## Choose the scope

| Optional switch | Definitions | Evidence |
|---|---|---|
| [`--startup-files`](catalogue.md#startup-files) | 10 | PowerShell profiles and configuration, Office startup files, classic Outlook VBA projects, Windows Terminal settings, selected task and startup XML, AutoRun, WSL 1 shell profiles (including `.bash_login` and `.login`) and selected runner diagnostics. |
| [`--startup-binaries`](catalogue.md#startup-binaries) | 3 | Accessibility tools and reference programs, selected program locations, all `*.exe` files directly in `AppData\Roaming` and 149 specific library filenames directly in the Windows directory. |
| [`--driver-files`](catalogue.md#driver-files) | 1 | `*.sys` directly in `Windows\System32\drivers`. Use service registrations and load events to determine which drivers were active. |
| [`--wmi-backups`](catalogue.md#wmi-backups) | 1 | Numbered WMI repository copies (`Repository.001` through `Repository.009`), excluding the `FS` subdirectory and `MAPPING.VER`. Review these separately from the current repository. |

These groups are off by default. `--startup-files` adds to the usual disk selection. `-a windows.startup-files` selects that group. A file selected by several definitions is copied once. The [wizard](../collection-wizard.md) estimates size before acquisition. The same choices are available in [custom-collector](../commands/custom-collector.md), where the target size is unknown.

## How collection and hunting work together

The normal disk selection includes registry hives, Startup folders, scheduled tasks, Group Policy files, BITS data and the active WMI repository. [Persistence Hunter](../commands/hunt-persistence.md) runs after acquisition by default. It uses verified copies where available and follows entries to the files they start. The built-in collection threshold is `LOW`. Check `ScanResults/PersistenceCoverage.csv` for gaps before interpreting a missing finding.

| Investigate | Check IDs | Next step |
|---|---|---|
| Services and logon scripts | `windows_service_image_path`, `windows_service_dll`, `gp_scripts` | Match the command and principal to service or policy events. |
| Tasks, WMI and BITS | `scheduled_task_files`, `wmi_event_subscription`, `bits_notify_command` | Corroborate triggers with execution logs. Live WMI queries are only available on Windows. |
| Startup files | `powershell_profiles`, `office_templates`, `windows_terminal`, `accessibility_tools` | Compare the file and account to a known baseline. |
| Classic Outlook | `outlook_vba` | Inspect `VbaProject.OTM` offline for startup handlers. The bundled profile records the project as `INFO` without interpreting the macros. |
| Safe Mode shell | `safe_mode_alternate_shell` | Check `Control\SafeBoot\AlternateShell` in the active control set. The built-in profile rates the exact value `cmd.exe` as `INFO` regardless of case. Investigate other paths or arguments and confirm the boot mode independently. |

To keep a project file or profile even when it is below the threshold, select `--startup-files`. This leaves the alert threshold alone. `--persistence-min-severity info` also retains files from informational entries across the entire hunt. The narrower option usually saves space.

```powershell
.\kumade.exe collect-test -w --startup-files --startup-binaries -o E:\Plan
.\kumade.exe collect -w --startup-files -o E:\Evidence
.\kumade.exe collect -w -L -P -a windows.startup-files.office -o E:\Office
```

The first command estimates catalog matches. `collect-test` does not run the hunt, so files discovered through entries may increase the final size. The second command keeps the hunt active. The third saves just the Office selection on disk and skips live inventory (`-L`) and the hunt (`-P`).

## Interpreting the evidence

A path match, a configured command or an `INFO` rating does not establish execution or safety. Check timestamps, file hashes, signers and process events. A backed-up WMI repository can describe an earlier state. The hunt does not load the numbered backups. The WSL selection reads file-backed Linux profiles and does not open a WSL 2 virtual disk. Protect scripts, macros and runner logs as sensitive evidence.

## References

Kumade adapts locations from Michael Abbassat’s [Windows Persistence reference](https://artefacts.sh/#windows?section=persistence) (20 December 2026, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). The catalog limits broad searches, separates optional groups and includes additional layouts and synthetic tests.

- [Microsoft on PowerShell profiles](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_profiles)
- [Microsoft on Outlook VBA projects](https://learn.microsoft.com/en-us/troubleshoot/outlook/deployment/manage-distribute-outlook-vba-project)
- [Microsoft on boot options](https://learn.microsoft.com/windows-hardware/drivers/devtest/bcdedit--set)
- [Microsoft Press on the alternate shell](https://www.microsoftpressstore.com/articles/article.aspx?p=2201310&seqNum=2)
