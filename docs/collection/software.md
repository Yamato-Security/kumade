# Windows software

To investigate an unexpected installation, start with `--software`. Compare the package manager logs and AppX registration records with the Windows event logs, registry and execution traces that Kumade already collects. Registration alone cannot tell you whether someone ran the program.

## Choose the scope

| Selection | Default | What it adds |
|---|---|---|
| [Existing disk collection](index.md) | **On** | System and profile registry hives, packaged app `settings.dat`, Group Policy, Panther setup logs, Intune logs and selected temporary files. |
| [Software](catalogue.md#software) · `--software` | Off | 18 definitions for installation and update records, package registration, compatibility databases, boot settings and application activity. |
| [Software content](catalogue.md#software-content) · `--software-content` | Off | Four definitions for npm and packaged app caches, Cortana databases and the Windows Subsystem for Android user disk. |
| [AppX packages](catalogue.md#appx-packages) · `--appx-packages` | Off | Four recursive trees for machine and user package data, SystemApps and WindowsApps deletion folders. |

The three switches are independent. The [wizard](../collection-wizard.md) shows the size of each group when it finds files. Type `?` for details. The [custom collector](../commands/custom-collector.md) records the choices in a shortcut without scanning the computer where you create it.

**Review the scope before collecting packages.** The user package tree can include private messages, cookies, caches and virtual disks even when the corresponding application groups are off. For example, both of the last two switches can select `userdata.vhdx`. Kumade counts that file once in the total and saves one copy. The `ArtifactIds` field in `Manifest.jsonl` lists all the selected definitions that matched it. Check authorization, free space and [output encryption](../output/zip.md#post-quantum-encryption).

## Examples

Preview all three additions in a CSV plan. Review `Plan-Files.csv` for large files and private data before deciding which groups to collect.

```powershell
.\kumade.exe collect-test -w --software --software-content --appx-packages --plan-format csv -o E:\Plans\Software
```

Add software evidence to a normal Windows collection without requesting the caches or full package trees.

```powershell
.\kumade.exe collect -w --software --zip E:\Evidence\Software.zip
```

Use `-a windows.software`, `-a windows.software-content` or `-a windows.appx-packages` to limit disk collection to a group. Repeat `-a` for specific IDs. This example selects the registration databases and package registry hives. On live Windows, `-L` skips live inventory and `-P` skips the persistence hunt.

```powershell
.\kumade.exe collect -w -L -P -a windows.software.apprepository -a windows.software.package-registry -o E:\Evidence
```

To investigate an update in an [offline image](offline.md#disk-images), select Windows Update data and the existing system and profile hives explicitly. The same command accepts a DD image.

```powershell
.\kumade.exe collect -w -P -i D:\Images\Workstation.E01 -a windows.software.updates -a windows.registry.system -a windows.registry.profiles --zip E:\Evidence\Updates.zip
```

## Individual selections

Append a suffix from the table to the group ID. For example, `-a windows.software.shims` selects the compatibility databases. Check the [catalogue](catalogue.md#software) for exact paths.

| Group | Suffixes | Evidence |
|---|---|---|
| `windows.software` | `chocolatey`, `winget`, `npm` | Chocolatey logs, WinGet settings and npm diagnostic logs. |
| `windows.software` | `setup`, `updates` | Upgrade logs in `$WINDOWS.~BT`, Windows Update history and the Update Store, including recovery files. |
| `windows.software` | `apprepository`, `package-registry` | AppX State Repository databases and journals, packaged `Registry.dat` hives and per-user `User.dat` and `UserClasses.dat` in `SystemAppData\Helium`, including transaction logs. |
| `windows.software` | `mandatory-profiles`, `bcd`, `config`, `security` | Mandatory profile hives, boot configuration stores, `Windows\System32\config.nt` for 32-bit Windows and security databases. |
| `windows.software` | `shims`, `catroot`, `power` | Built-in and custom compatibility databases, catalog databases and power diagnostics. |
| `windows.software` | `tiles`, `terminal`, `wsa`, `cyberduck` | Start tiles, Terminal settings, Android icons and diagnostics, Cyberduck and Mountain Duck bookmarks, history, transfers and logs. |
| `windows.software-content` | `cortana`, `store-cache`, `npm`, `wsa` | Cortana databases, packaged app internet caches and CacheStorage databases, npm caches and the Android user disk. |
| `windows.appx-packages` | `machine`, `system`, `user`, `deleted` | Respectively `ProgramData\Packages`, `Windows\SystemApps`, profile `AppData\Local\Packages` and `Program Files\WindowsApps\Deleted*`. The last selection skips active installation trees. |

## Interpretation and limits

- **Rotating cache files.** With `windows.appx-packages.user` selected, Kumade queues files of up to 1 MiB in the Windows Content Delivery Manager's `LocalState/TargetedContentCache` at the start of disk acquisition. Windows may replace them within seconds. Larger files and unrelated package caches keep their regular priority. A file that disappears before the first read can still be lost.

- **Shared files.** [Storage](storage.md) also selects the boot stores and per-user Helium hives. Selecting both groups keeps one copy per file.

- **Package hives.** Select `windows.software.package-registry` to collect these hives without the full package contents. Even with only `--appx-packages` selected, the hives and their logs are acquired in the registry stage. Adding the package tree keeps previously selected Notepad tab data and Windows Search files in their earlier stage.
- **Database companions.** Keep the selected [ESE logs and checkpoints](https://learn.microsoft.com/en-us/windows/win32/extensible-storage-engine/extensible-storage-engine-files) alongside `secedit.sdb`. Preserve the flush maps `secedit.jfm` and `catdb.jfm` with their respective databases when present.
- **Registry references.** The reference lists 210 registry locations. The default `SOFTWARE`, `SYSTEM` and `NTUSER.DAT` hives correspond to 207 of them. Two refer to the boot store. `Volatile Environment` is session state. A disk copy cannot guarantee recovery of that state. Check the actual keys and values in a registry parser.
- **Boot files.** `windows.software.bcd` looks for `Boot\BCD` and the Microsoft boot and recovery stores under `EFI`. On live Windows, it can read [locked boot files on FAT32](locked-files.md#locked-boot-files-on-fat32) without assigning a drive letter. The image reader handles NTFS. For offline FAT32, supply a separately mounted read-only root with `-d`.
- **Scope.** The selectors use standard directories and discovered profiles. For custom locations, use a [custom catalog](../commands/list-artifacts.md). Review `Coverage.csv` and `DiscoveryIssues.csv` for omissions. Keep database journals alongside the primary files. Live files can change during collection.

## References

Paths adapted from Michael Abbassat, [artefacts.sh Windows Software](https://artefacts.sh/#windows?section=software), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), dataset dated 2026-12-19. Also see the MSIX hive entries WIN-1737 and WIN-1738 in [Windows Storage](https://artefacts.sh/#windows?section=storage). We grouped related locations, narrowed file types and added recovery files. Tests use synthetic paths.

See Microsoft’s [registry hive reference](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives), [volatile key behavior](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regcreatekeyexw), [Windows Setup logs](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-setup-log-files-and-event-logs?view=windows-11) and [EFI system partition requirements](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/configure-uefigpt-based-hard-drive-partitions?view=windows-11).
