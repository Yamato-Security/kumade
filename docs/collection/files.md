# Windows file activity and transfers

To investigate a suspected upload, establish which account used the computer, which client handled the file and what state the client recorded. Start with the indexes. Add document content only when you need it and are authorized to collect it.

## Choose the scope

| Optional switch | Definitions | Evidence |
|---|---|---|
| [`--file-activity`](catalogue.md#file-activity) | 14 | File History catalogs, Office recent items, ShareX history, viewer indexes and selected sync client databases, journals, settings and logs. |
| [`--transfer-history`](catalogue.md#transfer-history) | 12 | Selected IBM Aspera Connect, Usenet and peer-to-peer client queues, histories, settings and transfer logs. |
| [`--file-content`](catalogue.md#file-content) | 5 | Office recovery files and cache, screenshots, AceText clips, selected peer-to-peer content, incomplete downloads, backups and specific incident staging paths. |
| [`--sync-content`](catalogue.md#sync-content) | 4 | Local OneDrive, Dropbox, Google Drive, Box and Box Sync folders with recognized names, plus DriveFS cached and unsynced files. Live Windows collection skips placeholder folders. Use a DD or E01 image for supported downloaded OneDrive data in those folders. Potentially very large. |

These groups are off by default. `--file-activity` adds to the usual disk selection. `-a windows.file-activity` selects that group. A file selected by several definitions is copied once. The [wizard](../collection-wizard.md) estimates size before acquisition. The same choices are available in [custom-collector](../commands/custom-collector.md), where the target size is unknown.

## Investigate transfers

Standard collection already includes recent shortcuts and Jump Lists, the Recycle Bin, thumbnail and icon caches, Windows Search, OneDrive logs and settings, selected Google Drive metadata and registry hives. Use the following commands to estimate the extra cost of client histories and to collect the usual set with these histories.

```powershell
.\kumade.exe collect-test -w --file-activity --transfer-history -o E:\Plan
.\kumade.exe collect -w --file-activity --transfer-history -o E:\Evidence
```

For a focused review, select one client. These examples skip live inventory (`-L`) and persistence hunting (`-P`). Database files are acquired alongside their known recovery files where present. A copy from a live system can still change between reads.

```powershell
.\kumade.exe collect -w -L -P -a windows.file-activity.dropbox -o E:\Dropbox
.\kumade.exe collect -w -L -P -a windows.transfer-history.qbittorrent -o E:\Transfers
```

A torrent file or a queue entry may describe a transfer that never completed. With qBittorrent check both `BT_backup` and `torrents.db`, depending on the storage mode. A country lookup database only supplies context. For sync clients compare local metadata, completed transfer records, file hashes and provider audit logs. Files in Google Drive’s `lost_and_found` may have failed to upload.

## Preserve local content

Preview the selection before copying. For one service, use `-a windows.sync-content.onedrive` or `-a windows.sync-content.google-drive`. These locations can include confidential files. Logs and settings can also contain private data. Protect both the plan and the collection.

```powershell
.\kumade.exe collect-test -w --file-content --sync-content -o E:\ContentPlan
.\kumade.exe collect -w -L -P -a windows.file-content.office -o E:\Office
```

The catalog targets specific locations, even with all four groups enabled. It does not copy entire profiles, `AppData`, `ProgramData` or all temporary folders. Custom sync locations may require a separate catalog. An Office recovery file can contain unsaved edits. A screenshot can show content from another computer. Corroborate both with user and time information.

## Check collection limits

Check the contents of `windows.file-activity.tablacus` matches before attributing them to Tablacus Explorer. Other programs can also write files such as `config\window.xml` under a temporary folder.

On Windows, Kumade skips reparse directories before enumerating their contents. These include Files On-Demand folders even when some files have been downloaded. The wizard estimate can therefore be low or zero. Selected directories that were skipped appear as `Excluded` in `DiscoveryIssues.csv`. Native file reads also refuse reparse payloads. In a [DD or E01 image](offline.md#compressed-files-and-reparse-points), Kumade can read supported downloaded OneDrive files and directories. Data stored only online is absent from the image. Check discovery issues, the manifest and provider records before concluding a file never existed.

`Zone.Identifier` is an NTFS alternate data stream. For selected files on Windows, archive and remote collection can inventory streams on supported file systems. Verify that the stream appears in the manifest. Plain directory output and ordinary file matching inside disk images do not automatically preserve this stream. Its absence cannot rule out a download.

When Windows denies access or locks a file during stream enumeration, Kumade tries to list its named data streams directly from the same NTFS volume or snapshot. If both methods fail, check the discovery warning and the main file’s separate manifest status. The main stream may still have been acquired.

## References

Kumade adapts locations from Michael Abbassat’s [Windows Files reference](https://artefacts.sh/#windows?section=files) (20 December 2026, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). The catalog limits broad searches, separates optional groups and includes additional layouts and synthetic tests.

- [Microsoft File History](https://support.microsoft.com/en-us/windows/experience/backup-recovery/backup-and-restore-with-file-history)
- [Microsoft on synced files in Explorer](https://support.microsoft.com/en-gb/sharepoint/sync/work-with-synced-files-in-file-explorer)
- [Google Drive for desktop sync errors](https://support.google.com/drive/answer/2565956)
- [Nextcloud desktop sync journals](https://docs.nextcloud.com/server/stable/admin_manual/desktop/troubleshooting.html)
- [qBittorrent session storage](https://github.com/qbittorrent/qBittorrent/discussions/23385)
