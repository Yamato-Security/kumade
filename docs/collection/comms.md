# Windows communications

If a user received a suspicious file in a chat, first look for a conversation or transfer record around the time the file appeared. Then decide whether you need the actual attachment. This can avoid copying a large mailbox or months of meeting recordings.

Kumade has **19 communication activity definitions** and **13 separate content definitions**. Both groups are off by default. Activity can include message bodies, calls and contacts.

## Choose the scope

| Goal | Option |
|---|---|
| Add message databases, communication history and logs to the current selection | `--comms` |
| Add selected mailboxes, attachments, downloads, recordings and caches independently | `--comms-content` |
| Limit disk collection to communication activity | `-a windows.comms` |
| Limit disk collection to communication content | `-a windows.comms-content` |
| Select just the clients and data you need | Repeat `-a` with the individual IDs below |

**Check the other selections.** Normal collection includes `windows.outlook`, `windows.collaboration` and the history databases in `windows.browsers.webcache`. `windows.outlook` includes attachment copies under `INetCache/Content.Outlook` even when both `--comms-content` and [browser caches](browsers.md) are off. Use an explicit list of IDs to exclude unrelated mail or chat data.

**Signal.** With `--comms` or `-a windows.comms.signal`, Kumade preserves `config.json` alongside the database and its companion files. This configuration can contain sensitive key material needed for later analysis. Protect it with the database. Kumade does not decrypt messages, and retaining the file alone does not guarantee decryption. `--comms-content` alone selects the attachment cache for Signal.

**Thunderbird.** Normal collection skips Thunderbird. The two communication groups select the history or mail listed below and omit the profile's `logins.json` and `key4.db`. Full profiles, including saved logins, require a separate Yes in the wizard or an explicit `-a windows.thunderbird`. Selecting Mail or `--dpapi` leaves this choice off.

Preview both groups without copying evidence. Check `Plan-Files.csv` for matching paths, sizes and IDs.

```powershell
.\kumade.exe collect-test -a windows.comms -a windows.comms-content --plan-format csv -o E:\Plans\Communications
```

To add activity to a normal collection, run the following command.

```powershell
.\kumade.exe collect -w --comms -o E:\Evidence
```

To collect only Zoom logs and plug-in settings, leave out its recordings. The flags `-L` and `-P` also disable live inventory and collection of files identified by the persistence hunt.

```powershell
.\kumade.exe collect -w -L -P -a windows.comms.zoom -o E:\Evidence
```

For a WhatsApp transfer investigation, include both the activity records and the locally available media.

```powershell
.\kumade.exe collect -w -L -P -a windows.comms.whatsapp -a windows.comms-content.whatsapp -o E:\Evidence
```

The [collection wizard](../collection-wizard.md#defaults) shows the estimated size and file count for each group with matches. Press `?` to see the definitions. Category estimates can overlap. The final transfer estimate counts each file once. The `custom-collector` wizard offers the same choices without inspecting the computer that creates the shortcut.

## Select a client

Append the ID suffix to `windows.comms.` for activity or `windows.comms-content.` for content. A dash means there is no separate content definition. The catalog lists every [activity path](catalogue.md#communication-activity) and [content path](catalogue.md#communication-content).

| Client or service | ID suffix | Activity | Content |
|---|---|---|---|
| Cisco Jabber | `jabber` | Chat and call databases | — |
| Discord | `discord` | Local storage and logs | Cached files |
| HexChat | `hexchat` | Logs and scrollback | — |
| IceChat | `icechat` | Conversation logs | — |
| Mattermost | `mattermost` | IndexedDB | — |
| Microsoft Outlook | `outlook` | Personal address books and new Outlook logs | PST, OST, NST, temporary attachments and selected new Outlook offline stores |
| Microsoft Teams | `teams` | Classic and new client logs, local databases and selected settings | Classic and WebView caches |
| mIRC | `mirc` | Conversation logs | — |
| Phone Link | `phone-link` | Indexed databases for messages, calls and notifications | Selected indexed images and video |
| Session | `session` | Message database and logs | Attachment cache |
| Signal | `signal` | Message database, `config.json` and logs | Attachment cache |
| Skype | `skype` | Classic, desktop and Store conversation databases | Desktop cache |
| Slack | `slack` | Local databases, download history and logs | Cached files |
| SMS Router | `sms-router` | Windows message store under `ProgramData` | — |
| Telegram Desktop | `telegram` | Diagnostic logs | Local downloads |
| Thunderbird | `thunderbird` | Profile list, preferences, contacts, calendars, indexes and history | Local and IMAP inboxes and attachment folders |
| Viber | `viber` | Settings, calls and conversation databases | Avatars, backgrounds and thumbnails |
| WhatsApp | `whatsapp` | Desktop and Store databases and logs | Shared transfers, profile pictures and cached files |
| Zoom | `zoom` | Client logs and Outlook plug-in settings | Local recordings and transcripts |

## Interpret the evidence

- A cached attachment may have arrived through synchronization or automatic download. To check whether someone opened it, compare its name and timestamps with shortcuts, Jump Lists and application history. A log entry alone does not establish delivery.
- Keep SQLite files with their `-wal`, `-shm` and `-journal` companions. Preserve LevelDB directories together. Examine a working copy. A live database may change while its files are being collected.
- The same paths work with supported Windows volume directories and NTFS images. Kumade checks discovered profiles and the selected volume. It cannot retrieve cloud-only messages, follow every redirected folder or decrypt application databases.
- Review `Kumade/Coverage.csv` and `Kumade/Manifest.jsonl`. A file selected by more than one definition is copied once with all matching IDs. Protect the report and data, and consider an [encrypted ZIP](../output/zip.md#post-quantum-encryption).

## Coverage and limits

The [Windows Communications reference](https://artefacts.sh/#windows?section=comms) lists 66 entries with 74 path references in the 19 December 2026 dataset. The two groups cover 65 entries in full or in part. The remaining entry, Thunderbird saved logins, falls under the separate full-profile selection.

The new groups select specific locations within broad Session, Telegram, Phone Link, Slack, new Outlook and Teams folders. For example, Telegram activity covers diagnostic logs and leaves out the session store. Storage layouts vary by client and version. Even a narrow selection may contain sensitive information.

Locations adapted from Michael Abbassat’s [artefacts.sh](https://artefacts.sh/#windows?section=comms) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Kumade groups records by client, narrows paths, accounts for profile and package variations, includes database companions and separates larger content. Further reading includes [Teams cache locations](https://learn.microsoft.com/en-us/troubleshoot/microsoftteams/teams-administration/clear-teams-cache), [new Outlook offline storage](https://jpmessaging.github.io/blog/Offline-Cache-in-New-Outlook/) and [Phone Link data](https://www.researchgate.net/publication/334060412_Digital_forensic_artifacts_of_the_Your_Phone_application_in_Windows_10).
