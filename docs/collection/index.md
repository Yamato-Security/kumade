# Collection guide

## What default collection includes

Kumade uses its embedded [artifact catalogue](catalogue.md) to discover supported
files across selected local fixed volumes and profiles. Live-system inventory
is included on a live host. Disk collection includes `swapfile.sys`, `hiberfil.sys`, an existing
`Windows/MEMORY.DMP`, and files under `Windows/Minidump` by default.
See the [wizard defaults](../collection-wizard.md#defaults) for individual switches. New RAM capture requires `--memory`,
which also reads active pagefiles and the Windows swapfile during the RAM phase.

**Check scope before collecting.** Use `list-artifacts --builtin` to see the default and optional choices under each topic. Kumade groups related evidence using the [Windows reference at artefacts.sh](https://artefacts.sh/#windows) as a guide. Each group has its own selection policy. File volatility still determines read order.

Leaving an optional group off lets other definitions collect the same path. For example, the default `windows.developer` definition can include chat history even if you decline additional AI data. Default groups can also include Outlook mailboxes, local chat stores and SSH private keys. Preview the paths with `collect-test` if the investigation has scope restrictions.

To block a path even when another group would select it, use [`--exclude-category` or `--exclude-sensitivity`](policy.md#combine-selections). For example, excluding `Large` can also exclude small history databases inside full browser profiles. To keep the group and limit its total bytes, use [`--max-size`](policy.md#limit-the-size).

Add `--ai` to include [AI assistant activity and Windows Recall](ai-assistants.md). Use `-a windows.ai` to restrict the disk selection to the AI group.

Use `--apps` for [Windows application activity](apps.md) and `--app-content` for selected files and caches. Both are optional. Choose one product with an ID such as `-a windows.apps.teracopy`.

Use `--comms` for [communication activity](comms.md) and `--comms-content` for mailboxes, media and caches. Both are optional. Outlook and collaboration tools remain selected by default. Full Thunderbird profiles require a separate opt-in. To limit disk collection to one client, use a selector such as `-a windows.comms.zoom`.

[Browser history and download records](browsers.md) are on by default for common browsers. Add broader activity with `--browser-activity`, caches with `--browser-content` or whole profiles with `--browser-profiles`.

[Windows server logs and content](servers.md) are separate opt-ins. Add `--server-logs` for logs or `--server-content` for settings, web files and selected stores. Existing server roles stay on by default.

[Windows software](software.md) adds installation and update evidence with `--software`. Caches and large stores (`--software-content`) and recursive package trees (`--appx-packages`) are separate choices. All three default to off.

[Windows storage](storage.md) adds NTFS metadata, boot and package hives and sync records with `--storage`. Choose `--storage-content`, `--wsl` and `--vss-store-files` separately for larger files. The built-in catalog targets evidence layouts from Windows Vista and Windows Server 2008 onward.

[Windows security](security.md) adds endpoint logs, scan records and application control policies with `--security-logs`. Add `--security-content` separately for additional quarantine stores, suspect files and selected settings. Defender quarantine remains part of the default selection.

[Windows network](network.md) covers additional network and VPN logs (`--network-logs`), selected settings (`--network-profiles`), pending print jobs (`--print-jobs`) and Apple device backups (`--mobile-backups`). Each group is off by default.

[Windows remote access](remote.md) separates connection logs and session databases (`--remote-logs`), saved connections (`--remote-profiles`), recordings and transfers (`--remote-content`) and selected programs and scripts (`--remote-binaries`). All four are off by default.

[Windows diagnostic logs](logs.md) include management and Office logs (`--system-logs`), ETW and performance traces (`--system-traces`) and WER attachments (`--wer-content`). Each is optional.

[Windows account activity](accounts.md) separates event and client logs (`--account-logs`), preferences and aliases (`--account-profiles`), and command history (`--account-history`). All three are off by default.

[Windows persistence evidence](persistence.md) adds optional startup files, binaries, drivers and WMI backups. Persistence Hunter also checks the Safe Mode shell and classic Outlook VBA projects.

[Windows file activity and transfers](files.md) separates indexes and transfer histories from recovered documents, screenshots and local sync folders.

[Windows execution and command history](execution.md) separates application traces, shell histories, job output and saved clipboard data.

The default scope does not mean every file on the computer. A catalogue match
is a collection candidate, not a conclusion about malicious activity.

Live Windows discovery skips partitions marked as Windows recovery partitions, including WinRE.
Add `--include-recovery-partitions` to `collect` or `collect-test` to include them alongside other volumes.
To select just one recovery partition, pass its drive letter or volume GUID to `--volume`.
Kumade checks the GPT or MBR partition type. A data volume named “Recovery” remains eligible.
If Windows cannot identify the partition type, Kumade keeps the volume eligible.

The `windows.gpo` definition collects the machine policy cache under
`Windows\System32\GroupPolicy\DataStore` and [Group Policy Preferences history](https://learn.microsoft.com/troubleshoot/windows-server/group-policy/remove-this-item-if-it-is-no-longer-applied-option)
from both `ProgramData\Microsoft\Group Policy\History` and each discovered profile's
`AppData\Local\Microsoft\Group Policy\History`. Windows only retains some preference items here.
For a targeted collection, include `windows.registry.system` and `windows.registry.profiles` as well
to preserve the registry records that identify the policies.

## Plan a narrower collection

Use the [collection policy table](policy.md) to search by category, product or artifact ID. It shows which definitions run by default, their sensitivity, their acquisition order and any OS restrictions.

```powershell
.\kumade.exe collect-test --volume C: --artifact windows.prefetch -o E:\Plans\Prefetch
.\kumade.exe collect --no-wizard --volume C: --artifact windows.prefetch -o E:\Evidence
```

`collect-test` writes a fresh plan without copying payloads or creating VSS snapshots.
Files can change before a later collection. An explicit disk scope does not
implicitly turn off live inventory.

## Keep evidence families together

Registry hives can need transaction logs; ESE and SQLite databases can need
companions for recovery. Catalogue patterns generally select their containing
stores to preserve those relationships. Keep collected companions rather than
choosing only the most recognizable filename.

## Decide how to handle live data

Read [acquisition order](../acquisition-order.md), [locked files](locked-files.md),
[VSS](../vss.md) and [RAM/pagefiles](../memory-acquisition.md). Review each
collection's source limitations; neither raw access nor a snapshot guarantees
complete or structurally valid evidence.

For investigation concepts and artifact interpretation, use the
[Juntei artifact guides](https://yamato-security.github.io/juntei/) alongside
Kumade's collection reports.
