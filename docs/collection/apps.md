# Windows applications

Use application records to investigate what someone copied, opened, synchronized or backed up. For example, TeraCopy can retain the paths in a copy job after the source files have disappeared. Check its job status and compare the paths with the file system timeline before concluding that the transfer succeeded.

Kumade offers **81 activity definitions and 15 content definitions across 82 products**. Both groups are off by default. A product can have separate definitions for its history and its larger files.

## Choose the scope

| Goal | Add to the command |
|---|---|
| Add history, logs, databases and settings to the current selection | `--apps` |
| Add selected caches, recordings, documents and backups independently | `--app-content` |
| Limit disk collection to application activity | `-a windows.apps` |
| Limit disk collection to application content | `-a windows.app-content` |
| Select one product or combine specific definitions | Repeat `-a` with the individual IDs |

Start with a preview. Check paths, sizes and matching IDs in `Plan-Files.csv` before copying anything.

```powershell
.\kumade.exe collect-test -a windows.apps -a windows.app-content --plan-format csv -o E:\Plans\Apps
```

For a normal Windows collection with additional application activity, run the following command.

```powershell
.\kumade.exe collect -w --apps -o E:\Evidence
```

For an investigation of transfers, narrow the scope to TeraCopy, AzCopy and rclone metadata. Here `-L` and `-P` also turn off live inventory and persistence file collection.

```powershell
.\kumade.exe collect -w -L -P -a windows.apps.teracopy -a windows.apps.azcopy -a windows.apps.rclone -o E:\Evidence
```

If you need a specific type of content, select it alongside the activity records. This example collects the Notepad++ session and any saved copies of unsaved edits.

```powershell
.\kumade.exe collect -w -L -P -a windows.apps.notepad-plus-plus -a windows.app-content.notepad-plus-plus -o E:\Evidence
```

The [wizard](../collection-wizard.md#defaults) and `custom-collector` ask about **Additional application activity** and **Application content and caches** separately. Enter `?` to see which definitions each question controls. The interactive wizard inspects file metadata to estimate sizes before you answer. A noninteractive run searches only the selected definitions. For a restricted selection, the wizard only offers the IDs you selected. The same IDs work with offline volume directories and supported NTFS images.

## What to look for

| Investigative question | Useful selectors | Interpretation |
|---|---|---|
| Which files were queued for transfer? | `windows.apps.teracopy`, `windows.apps.azcopy` | Compare job databases or plans with per-file outcomes and logs. |
| What was synchronized? | `windows.apps.proton-drive`, `windows.apps.syncthing`, `windows.apps.rclone` | Look for mappings, indexes, audit logs and listings. `windows.app-content.rclone` adds available cached file contents. |
| What was open in an editor? | `windows.apps.notepad`, `windows.apps.notepad-plus-plus`, `windows.apps.vscode` | Examine recent files, window state and session records. For chat indexes, see [AI assistants](ai-assistants.md). |
| Which notes and tasks are available locally? | `windows.apps.sticky-notes`, `windows.apps.to-do`, `windows.apps.onenote` | Check local databases and search history. OneNote indexes are available under `windows.app-content.onenote`. |
| What did a backup client record? | `windows.apps.acronis`, `windows.apps.idrive`, `windows.apps.kopia` | Match job times and logs to the files in question. A schedule alone cannot establish completion. |
| Which targets did a scanner remember? | `windows.apps.advanced-ip-scanner`, `windows.apps.advanced-port-scanner` | Compare aliases and favorites across user, service and SYSTEM profiles with network evidence. |
| What ran on a container host? | `windows.apps.docker`, `windows.apps.kubernetes` | Review container, pod and kubelet logs alongside the host event logs. |
| Which media or synchronized documents are relevant? | `windows.app-content.vlc`, `windows.app-content.sugarsync` | Check the preview size. Recordings and shared documents can account for most of a collection. |

The catalog lists every [activity pattern](catalogue.md#applications) and [content pattern](catalogue.md#application-content). Use `list-artifacts --builtin` for a shorter list of names and IDs.

## Coverage and limits

- The [Windows Apps reference](https://artefacts.sh/#windows?section=apps) contained 177 entries with 349 path references on 20 December 2026. Kumade groups multiple records for a product and narrows some paths. An application name in the catalog does not guarantee that every version, plug-in or custom location is covered.
- Of those entries, 153 are represented at least in part by these groups. The remaining 24 include a WinRAR setting in an existing hive, two products covered through logs instead of their configuration, and 21 entries outside the new selectors. These include cryptocurrency application stores, saved connection settings, cryptographic material and cookies.
- `windows.registry.profiles` includes the `NTUSER.DAT` hives holding the WinRAR viewer setting and Advanced IP Scanner state. `windows.eventlogs` includes `Application.evtx` for Docker events. These are normal collection families. Add them explicitly when narrowing a collection if you need the entire hives or event log collection.
- `windows.developer`, `windows.notepad` and `windows.registry.packages` still select their existing records independently. A path matching several selected definitions is copied once with all matching IDs. Review `Kumade/Coverage.csv` and `Kumade/Manifest.jsonl`.
- Database selectors include common SQLite journals, WAL and shared memory files where present. Keep these files beside their database and examine a working copy. Live writes can still change a database during acquisition.
- Kumade checks conventional application folders for configurable locations such as Salesforce Data Loader results, Seafile indexes and Total Commander logs. It does not search every drive for generic result filenames, follow remote links, or copy entire Docker layers, containerd stores or kubelet volumes.
- These groups omit wallet stores, private keys, VS Code cookies and selected connection or proxy configurations. Additional sources include [NetBird connection logs](https://docs.netbird.io/help/troubleshooting-client), [Kopia CLI logs](https://github.com/kopia/kopia/blob/master/internal/logfile/logfile.go) and [Terraform's update cache](https://github.com/hashicorp/terraform/blob/main/checkpoint.go). The configuration of each installation can change these locations.

**Protect the plan and the collection.** Even activity records can contain private notes, source code, account details or access tokens. The switches control path selection and do not redact file contents. Review the scope and consider an [encrypted ZIP](../output/zip.md#post-quantum-encryption).

Locations adapted from Michael Abbassat’s [artefacts.sh](https://artefacts.sh/#windows?section=apps) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Kumade translates volume and profile paths, generalizes account and version identifiers, includes database companions and separates larger content.
