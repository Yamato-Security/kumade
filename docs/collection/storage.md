# Windows storage

Start with `--storage` if you need boot records, the MFT mirror or evidence of file synchronization. You can make that choice without copying a Linux distribution, kernel dump or shadow copy store. If you only need the standard NTFS records, use [default collection](index.md).

## Choose the scope

| Selection | Default | What it adds |
|---|---|---|
| [Storage](catalogue.md#storage) · `--storage` | Off | Nine definitions for NTFS metadata, boot and package hives, encryption settings, sync records and WSL configuration. |
| [Storage content](catalogue.md#storage-content) · `--storage-content` | Off | Two definitions for Windows signature catalogs and existing kernel live dumps. |
| [WSL](catalogue.md#wsl) · `--wsl` | Off | Two definitions for Windows Subsystem for Linux distributions. A single disk can hold an entire Linux installation. |
| [VSS backing files](catalogue.md#vss-store-files) · `--vss-store-files` | Off | Two definitions for the Volume Shadow Copy Service catalog and difference stores. These can be very large. |

The [wizard](../collection-wizard.md) estimates the size of each group with matches. Type `?` for help. The [custom collector](../commands/custom-collector.md) saves the same choices without scanning the computer where you create the shortcut.

**Check for overlaps.** [Software collection](software.md) can also select boot stores and Helium hives. Full package collection with `--appx-packages` can include packaged WSL distributions even with the WSL choice off. Kumade counts each file once in the total, saves one copy and lists all matching IDs in `ArtifactIds` in `Manifest.jsonl`.

## Examples

Preview all four groups. Check `Plan-Files.csv` for large disks, sensitive content and unexpected locations. Confirm authorization, free space and [output encryption](../output/zip.md#post-quantum-encryption) before collecting.

```powershell
.\kumade.exe collect-test -w --storage --storage-content --wsl --vss-store-files --plan-format csv -o E:\Plans\Storage
```

Add metadata to normal Windows collection.

```powershell
.\kumade.exe collect -w --storage --zip E:\Evidence\Storage.zip
```

Use `-a windows.storage`, `-a windows.storage-content`, `-a windows.wsl` or `-a windows.vss-store-files` to select just those disk groups. Repeat `-a` for individual IDs. This [offline image](offline.md#disk-images) example pairs the MFT with its mirror. DD images work the same way.

```powershell
.\kumade.exe collect -w -P -i D:\Images\Workstation.E01 -a windows.ntfs.mft -a windows.ntfs.mirror --zip E:\Evidence\MFT.zip
```

For a custom WSL import, point `-d` at the directory containing `ext4.vhdx` or `rootfs`.

```powershell
.\kumade.exe collect -w -P -d D:\Distributions\Example -a windows.wsl --zip E:\Evidence\WSL.zip
```

## Individual selections

| ID | Evidence and interpretation |
|---|---|
| `windows.ntfs.mirror` | `$MFTMirr` duplicates the first MFT records. It cannot replace the full `$MFT`. Only this storage definition applies to secondary volumes restricted to NTFS metadata. |
| `windows.storage.usn-exports`, `windows.storage.ntfs-exports` | Ordinary files exported as `$Extend\$J`, `$Extend\$Max`, `$Secure_$SDS` or `$Extend\$RmMetadata\$TxfLog\$T`. The existing NTFS definitions read the native named streams. |
| `windows.storage.bcd`, `windows.storage.package-hives` | Boot stores and user package hives with their transaction logs. On live Windows, Kumade can read [locked FAT32 boot stores](locked-files.md#locked-boot-files-on-fat32). For offline FAT32 data, supply a read-only mounted directory. Image discovery reads NTFS. |
| `windows.storage.encryption` | VeraCrypt and TrueCrypt `Configuration.xml` settings. Check other evidence before concluding that someone mounted a volume. |
| `windows.storage.synctrayzor`, `windows.storage.megacmd` | SyncTrayzor configuration, backups and logs, plus MEGAcmd server logs, sync and backup records and settings. Check timestamps and logs to establish actual transfers. |
| `windows.storage.wsl-config` | The user's `.wslconfig`, collected independently of distribution contents. |
| `windows.storage-content.catroot`, `windows.storage-content.live-kernel` | `.cat` files under `CatRoot` and existing `.dmp` files in `LiveKernelReports` or its immediate subdirectories. Dumps may include sensitive memory. |
| `windows.wsl.disks`, `windows.wsl.rootfs` | WSL 2 virtual disks and WSL 1 trees at known distribution locations. Kumade copies the selected data without opening the Linux filesystem inside a disk. |
| `windows.vss-store-files.catalog`, `windows.vss-store-files.stores` | The VSS catalog and store files with the VSS identifier under `System Volume Information`. Other files in that directory require separate definitions. |

**Shell history on early Windows 10 installations.** The [original WSL beta](https://learn.microsoft.com/en-us/archive/blogs/wsl/wsl-file-system-support) stored `home` and `root` alongside `rootfs` under `%LOCALAPPDATA%\lxss`. Use `--wsl` on the Windows volume or image to collect all three. Look for `home\<user>\.bash_history` and `root\.bash_history`. These directories can outlive the distribution, so their presence alone does not confirm that WSL is still installed.

## Limits and verification

- **Choose the right VSS operation.** Use `--create-vss-snapshot` for a new snapshot or `--vss-snapshots` for earlier versions of selected files on Windows. The backing-file option alone creates and mounts nothing. Restoring a point in time can require the original volume and other stores. A live store can change during collection.
- **Check coverage.** Review `Coverage.csv`, `DiscoveryIssues.csv` and `Errors.csv`. Access controls, locked files, unmounted partitions or custom paths can leave gaps. Check registry values in a parser after acquiring the hives.
- **Keep sensitive data in scope.** The storage definitions omit the MEGAcmd sign-in session and EFS private-key directories. Active pagefiles remain part of [RAM capture](../memory-acquisition.md). The catalog targets Windows Vista and Windows Server 2008 or later, excluding the earlier System Restore layout.

## References

Adapted from Michael Abbassat’s [Windows Storage reference](https://artefacts.sh/#windows?section=storage), 2026-12-19, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Kumade groups related paths, restricts file types and adds WSL locations. The tests use synthetic examples.

See Microsoft’s documentation on [WSL disks](https://learn.microsoft.com/en-us/windows/wsl/disk-space), [WSL settings](https://learn.microsoft.com/en-us/windows/wsl/wsl-config), [kernel live dumps](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/kernel-live-dump-code-reference) and [Volume Shadow Copy Service](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service).
