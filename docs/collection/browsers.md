# Windows browsers

To investigate a suspicious download, start with the browser history. Look for the source URL, the destination path, the time and the completion status. Then check the file system and execution records. A download entry alone cannot establish that the file reached disk or ran.

## Choose the scope

| Selection | Default | What Kumade copies |
|---|---|---|
| [History and download records](catalogue.md#browser-history-and-download-records) | **Yes** | Core history databases, download records and their recovery files at the locations below. |
| [Additional activity](catalogue.md#browser-activity) · `--browser-activity` | No | History from additional products and channels, bookmarks, sessions, preferences and extension metadata where available. |
| [Caches and site storage](catalogue.md#browser-content) · `--browser-content` | No | Selected caches, website storage and extensions. A single site can account for many files. |
| [Full profiles](catalogue.md#browser-profiles) · `--browser-profiles` | No | All files within the listed profile roots, including histories, caches, cookies and saved logins where present. |

These switches add to the normal selection. Full profiles already include the matching caches and activity inside those profiles. Declining the cache question does not remove a cache from an explicitly selected full profile. The [collection wizard](../collection-wizard.md) shows the estimated size of each available group. The total counts each matching file once. A `custom-collector` shortcut saves the same choices without reading the target or estimating sizes.

**Privacy.** Even a small history database can contain private URLs, search terms and local paths. Sessions and site storage can contain private account data. Check authorization before broadening the scope and protect the output. Kumade copies the files as evidence. It does not decrypt browser data.

With `--browser-profiles`, Kumade copies Chromium’s `User Data/Local State` and the `.store` and numbered `.store.*` files in `Safe Browsing` alongside active databases. Browser updates can replace those files before the rest of the profile is copied. Ordinary caches stay in the bulk stage. If a file disappears before Kumade can read it, the report identifies the missing file.

## What the core selection includes

| Existing ID | Locations and files |
|---|---|
| `windows.browsers.chromium` | Chrome, Edge, Brave, Vivaldi and Opera. Includes `History`, `Archived History`, `DownloadMetadata` and `Download Metadata` in standard profiles. |
| `windows.browsers.firefox` | Firefox `places.sqlite` and older `downloads.sqlite` stores. Firefox keeps bookmarks and history together in the same database. |
| `windows.browsers.webcache` | Legacy Windows `WebCacheV*.dat` databases and supporting recovery files. These databases can contain several kinds of records, including cookie metadata. |

The core selection includes matching SQLite databases and their `-wal`, `-shm` and `-journal` companions. Keep them together for analysis. A recent visit may exist only in the write-ahead log. Copying separate files from a running browser cannot guarantee a single point in time.

Browser collection does not follow the destination paths in download records. A different selection or scan can collect a downloaded file independently.

**Office files in `INetCache`.** The default selection keeps three Office locations even when browser caches are off. Outlook mailboxes and opened attachments (`windows.outlook`) collects classic Outlook's cached attachment copies under `Content.Outlook`. File and folder opening artifacts (`windows.office-cache`) collect cached Office documents under `Content.MSO` and Word temporary files under `Content.Word`. A cached copy alone cannot prove that someone opened or ran the file. If you also select the containing browser cache, Kumade copies each file once and records all matching IDs.

## Examples

Preview the normal selection with extra browser activity and compare the size before adding caches.

```powershell
.\kumade.exe collect-test --browser-activity -o E:\Plans\Activity
.\kumade.exe collect-test --browser-activity --browser-content -o E:\Plans\WithCaches
```

For a focused Windows collection, limit disk selection with `-a`. These examples also turn off the live inventory with `-L` and the persistence hunt with `-P`.

```powershell
.\kumade.exe collect -w -L -P -a windows.browser-activity.edge -o E:\Evidence
.\kumade.exe collect -w -L -P -a windows.browser-activity.firefox -a windows.browser-content.firefox -o E:\Evidence
```

On a disk image, collect the activity group across all supported browsers and add the system and user hives for registry context.

```bash
./kumade collect -w -P -i case.E01 -a windows.browser-activity -a windows.registry.system -a windows.registry.profiles --zip browser-evidence.zip
```

## Update existing scripts

The three core IDs now collect less data. **If your script needs full profiles, change its selection.** For example, replace a broad Firefox collection with `-a windows.browser-profiles.firefox`. For Chrome and Edge, use `-a windows.browser-profiles.chrome -a windows.browser-profiles.edge`. To collect the old Windows internet cache without a full profile, use `-a windows.browser-content.ie`. Check the plan first because product-specific roots and channels can differ from the former directory patterns.

## Select a browser

Use `-a windows.browser-activity`, `-a windows.browser-content` or `-a windows.browser-profiles` to select one group across all products. Append a dot and one suffix below for one product. The 51 suffixes cover product families and layouts. Some group several channels. Each has three optional definitions, for 153 in total.

| Product or family | ID suffix |
|---|---|
| Google Chrome, Microsoft Edge and their Beta, Dev and Canary channels | `chrome`, `edge` |
| Other common Chromium browsers | `brave`, `chromium`, `opera`, `vivaldi`, `arc` |
| Firefox and LibreWolf | `firefox`, `librewolf` |
| Internet Explorer, Windows WebCache and legacy Edge | `ie`, `edge-legacy` |
| Other layouts | `safari`, `puffin`, `qutebrowser` |
| Additional browser families | `360se`, `7star`, `amigo`, `avast`, `avg`, `blisk`, `ccleaner`, `cent`, `chedot`, `citrio`, `coccoc`, `coolnovo`, `coowon`, `dragon`, `elements`, `epic`, `iridium`, `kinza`, `kometa`, `liebao`, `maxthon`, `orbitum`, `prisma`, `qip`, `qq`, `salamweb`, `sleipnir`, `slimjet`, `sputnik`, `supermium`, `torch`, `uc`, `ur`, `uran`, `wave`, `yandex`, `ziniao` |

## Coverage and limits

The [catalogue](catalogue.md) lists the exact paths. Kumade checks discovered user and service profiles. Portable installations, redirected profiles, custom data directories and data held only in the cloud can fall outside these locations. Absence of a matching file cannot rule out use of a browser.

The path definitions adapt Michael Abbassat’s [Windows Web browsers reference](https://artefacts.sh/#windows?section=browsers) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Kumade groups the paths by product and separates activity, cached content and full profiles. We tested one synthetic example for each of the 944 file references in the 19 December 2026 snapshot using a directory, an NTFS DD image and an E01 image. With full profiles enabled, all examples matched. Some references point to the same file. This tests path selection and copying. It does not validate every browser version.

The other 36 references describe registry keys or values. The normal system and user hive definitions collect the containing `SOFTWARE` and `NTUSER.DAT` files. Examine the hives separately to confirm which values are present.

For more detail, see the [Chromium user data directory](https://chromium.googlesource.com/chromium/src/%2B/HEAD/docs/user_data_dir.md), [Firefox profile contents](https://support.mozilla.org/en-US/kb/profiles-where-firefox-stores-user-data) and [SQLite write-ahead logging](https://www.sqlite.org/wal.html).
