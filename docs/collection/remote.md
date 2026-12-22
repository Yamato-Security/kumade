# Windows remote access

To investigate a suspected remote session, start with the connection records. A support tool may be installed for legitimate administration. Check who requested access, whether the connection succeeded, how long it lasted and whether any files changed hands.

## Choose the scope

| Scope | Default | What Kumade copies |
|---|---|---|
| [Standard collection](index.md) | On | Windows events, registry hives, RDP settings and cache, SSH files and selected AnyDesk, RustDesk, TeamViewer and Splashtop records. |
| [Remote logs](catalogue.md#remote-logs) · `--remote-logs` | Off | 72 definitions for connection and transfer traces, client and agent diagnostics, session databases and selected events. |
| [Remote profiles](catalogue.md#remote-profiles) · `--remote-profiles` | Off | 56 definitions for settings, recent connections, saved sites and client state. Profiles can contain credentials. |
| [Remote content](catalogue.md#remote-content) · `--remote-content` | Off | 11 definitions for recordings, chats, caches, received files and diagnostics. Check authorization and storage first. |
| [Remote binaries](catalogue.md#remote-binaries) · `--remote-binaries` | Off | 57 definitions for selected agents, support programs, installers, libraries and scripts. Treat them as untrusted. |

**For logs only**, use `-a windows.remote-logs`. Adding `--remote-logs` to a normal run keeps all existing selections. These include `windows.remoteaccess` (AnyDesk `user.conf` and RustDesk `RustDesk_local.toml`), `windows.rdp` (including cached screen tiles) and `windows.ssh` (which can include private keys). Turning a group off leaves files selected by other groups in scope.

The [wizard](../collection-wizard.md) estimates bytes and file counts for each group. Enter `?` for details. Overlapping files count once in the transfer total. `Manifest.jsonl` lists their matching IDs in `ArtifactIds`. A [custom collector](../commands/custom-collector.md) saves your choices without scanning the target, so it cannot show sizes in advance.

## Examples

Run PowerShell as administrator on Windows. Preview all four groups with the defaults and inspect `Plan-Files.csv` on an external drive before copying evidence.

```powershell
.\kumade.exe collect-test -w --remote-logs --remote-profiles --remote-content --remote-binaries --plan-format csv -o E:\Plans\Remote
```

Add the remote logs to the default collection. Save the result as a ZIP on a different volume.

```powershell
.\kumade.exe collect -w --remote-logs --zip E:\Evidence\Remote.zip
```

For a narrower live response, collect only AnyDesk and ScreenConnect traces and session records. `-L` skips live inventory. `-P` skips persistence hunting and related files. Add `-a windows.eventlogs` if you also need the Windows Application log.

```powershell
.\kumade.exe collect -w -L -P -a windows.remote-logs.anydesk -a windows.remote-logs.screenconnect -o E:\Evidence\Support
```

From a [DD or E01 image](offline.md#disk-images), select RDP events and connection profiles. The bitmap cache has its own selector, `windows.remote-content.rdp`.

```powershell
.\kumade.exe collect -w -P -i D:\Images\Host.E01 -a windows.remote-logs.rdp -a windows.remote-profiles.rdp -o E:\Evidence\RDP
```

## What to check

The [catalogue](catalogue.md#remote-logs) lists all product IDs and file patterns. To select a whole group, use `-a windows.remote-logs`, `-a windows.remote-profiles`, `-a windows.remote-content` or `-a windows.remote-binaries`. Repeat `-a` to combine choices.

| Product | Example ID | Investigation |
|---|---|---|
| AnyDesk | `windows.remote-logs.anydesk` | Check `connection_trace.txt` for acceptance or rejection. Compare client and service traces with `file_transfer_trace.txt`. |
| ScreenConnect | `windows.remote-logs.screenconnect` | The server may hold `Session.db` and its journals. For a client, look for local logs and add `windows.remote-profiles.screenconnect` if you need `user.config`, which can also be in user and system profiles. |
| TeamViewer | `windows.remote-logs.teamviewer` | Compare current and rotated client logs with `Connections_incoming.txt`. The chat database belongs to `windows.remote-content.teamviewer`. |
| RustDesk | `windows.remote-logs.rustdesk` | Check the user profile and service profiles, including `LocalService`. |
| Splashtop | `windows.remote-logs.splashtop` | Compare the agent database `SRAgent.sqlite3` with session events, client and gateway logs. |
| Quick Assist / Remote Help | `windows.remote-logs.quick-assist` | Check the WebView `History` database when present. `windows.remote-content.quick-assist` adds session storage. Opening the app alone does not prove control. |
| Remote Desktop | `windows.remote-profiles.rdp` | Compare saved `.rdp` files and Store app `.model` records with `windows.remote-logs.rdp`. |
| Remote Desktop binaries | `windows.remote-binaries.rdp` | Check `mstsc.exe` (client) in `System32` and `SysWOW64`. Compare `System32\termsrv.dll` (service) with a known-good copy from the same Windows build. These files can exist even if no one has used RDP. |
| Chrome Remote Desktop | `windows.remote-logs.chrome` | Check the installation and version folders for host logs. A host program alone only shows that the file was present. |
| Atera | `windows.remote-logs.atera` | Look for service activity under `Agent/logs`. Each agent package writes `log.txt` under `Packages`, and the console terminal's package logs every command and its output. An installation log alone cannot establish a session. |
| NinjaOne | `windows.remote-logs.ninjaone` | Compare agent activity with approved maintenance windows and the service desk record. |
| OpenSSH | `windows.remote-logs.ssh` | Check OpenSSH events and any file logs. `windows.remote-profiles.ssh` selects settings, host history and public keys. |
| Supremo | `windows.remote-content.supremo` | Treat inbox files as untrusted. Check transfer activity with `windows.remote-logs.supremo`. |

Compare session times and identifiers with Windows sign-ins, source addresses and authorized support records. Check the time zone of each log. A saved site, installed program or single connection request cannot establish who controlled the host.

## Scope and handling

- **Databases.** Keep matching SQLite files with their `-wal`, `-shm` and `-journal` companions. Kumade schedules these in the [active database stage](../acquisition-order.md). A live database can change during collection. A client cannot supply a database stored only on a server.
- **Registry.** The standard `windows.registry.system` and `windows.registry.profiles` definitions already cover the hives for Remote Desktop, PuTTY, WinSCP, client startup entries and services. Add those IDs to a focused plan if needed. Collecting a hive does not establish that any particular key exists.
- **Sensitive material.** The four new groups skip standalone agent secret files, SSH private keys, generic keylogger locations and WebView login and cookie stores. Settings, logs and recorded screens can still disclose sensitive information. Secure access to the output. Kumade copies files without decrypting or running them.
- **Locations.** The patterns select known product locations and formats on Vista and Server 2008 or later. They avoid recursively searching every directory for `WinSCP.ini`, `.rdg`, `.rdg.old` or executables with arbitrary names. Existing startup and staging rules can match some programs separately. Missing files can also reflect custom paths, log rotation or disabled logging.

For a portable copy of WinSCP outside the listed paths, point `-d` at the folder containing the INI file. Use `-a windows.remote-profiles.rdcman` for a folder of Remote Desktop Connection Manager files.

```powershell
.\kumade.exe collect-test -w -P -d D:\Portable\WinSCP -a windows.remote-profiles.winscp -o E:\Plans\WinSCP
```

## References

Paths adapted from Michael Abbassat’s [Windows Remote reference](https://artefacts.sh/#windows?section=remote) (20 December 2026), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Kumade groups paths by evidence type, limits broad folder searches and adds common product variants and database journals.

- [AnyDesk trace files and incoming connection requests](https://support.anydesk.com/docs/what-are-trace-files)
- [TeamViewer log locations and rotation](https://www.teamviewer.com/en/global/support/knowledge-base/teamviewer-remote/contact-support/find-your-log-files/)
- [Atera agent logs on Windows](https://support.atera.com/hc/en-us/articles/215955967-Troubleshoot-Atera-s-Windows-agent)
- [Microsoft Remote Help logs](https://learn.microsoft.com/en-us/intune/remote-help/troubleshoot)
- [Investigating Quick Assist WebView activity](https://hackuponthegale.github.io/blog/dfir/QuickAssist1)
- [Microsoft Remote Desktop app and MSTSC artifacts](https://www.zerofox.com/blog/remote-desktop-application-vs-mstsc-forensics-the-rdp-artifacts-you-might-be-missing/)
- [RustDesk access log locations](https://github.com/rustdesk/rustdesk/wiki/FAQ#access-logs)
- [OpenSSH logging on Windows](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/enable-openssh-verbose-logging)
