# Collection policy

Use the **selector** in the table with `collect` or `collect-test`. A name such as `ServerRoles` covers the whole category. A name such as `ServerRoles.IIS` covers just one part. The wizard and HTML report use the longer display labels.

## Choose a starting point

| Goal | Add to the command |
| --- | --- |
| Start with the usual evidence | No extra option |
| Add a group to the defaults | `--include-category Browsers.Activity` |
| Drop one group | `--exclude-category Accounts.DPAPI` |
| Start with every compatible definition across all four tags | `-A` or `--all-artifacts` |
| Limit the starting set to exact artifact IDs | `-a windows.iis -a windows.eventlogs` |

Preview the selection before a large collection. The second command selects all compatible definitions and narrows browser collection to the core history and download records. The third keeps the default set, adds browser activity and limits the space allocated to IIS files.

```powershell
.\kumade.exe list-artifacts --builtin
.\kumade.exe collect-test -A --exclude-category Browsers --include-category Browsers.Chromium,Browsers.Firefox,Browsers.WebCache -o E:\Plan
.\kumade.exe collect -w --include-category Browsers.Activity --max-size ServerRoles.IIS=512MiB -o E:\Evidence
```

!!! warning "Check the scope of all artifacts"
    `-A` includes credential stores, personal data, large disk files and potentially malicious content. Use a suitable destination. It leaves RAM capture, snapshot creation, historical snapshots, entropy checks, unsigned EXE checks and both YARA scans at their usual off defaults. Live inventory and Persistence Hunter keep their existing defaults.

## Category table

**Policy** shows whether Kumade collects a group automatically. **Sensitivity** describes how to handle the evidence. The `Default` tag means the group has no special handling tags. For example, Windows event logs and WinGet settings both carry `Default`. Event logs are on by default, while WinGet settings are opt-in. `-A` includes `Default`, `Sensitive`, `PotentiallyMalicious` and `Large`, subject to your exclusions and source OS.

Expand a selector for the artifact IDs and their [matching paths](catalogue.md). **No filter** means Kumade does not impose a build or edition restriction. A program or Windows feature may still be absent. The numbers show the usual [disk acquisition stages](#acquisition-order).

<!-- generated: policy -->

## Combine selections

- Repeat the options or give a comma-separated list. Names are case-insensitive. `--include-category` adds to the starting set. `--exclude-category` removes matches even when another switch enabled them.
- The narrower selector wins. For example, `--exclude-category ServerRoles --include-category ServerRoles.IIS` keeps IIS while removing the other server groups. Listing the exact same name on both sides is an error.
- `--include-sensitivity` adds groups matching **any** requested tag. `--exclude-sensitivity` takes precedence over every inclusion. Use `Default` for groups without a special handling tag, `Sensitive` for groups that can contain private data or credentials, `PotentiallyMalicious` for possible payloads, and `Large` for groups with a high storage cost. A group can have multiple tags.
- A direct exclusion blocks overlapping paths, including later scan additions. For example, `--exclude-category Browsers.Profiles` also blocks history files inside those profiles. To keep specific histories, exclude `Browsers` and add the desired children as shown above. Leaving an opt-in group off does not veto shared paths.
- `-a` and `-A` are mutually exclusive. Existing group flags still work. For example, `--dpapi` adds the credential group. In a custom catalogue, known IDs keep their built-in policy. Review the paths and handling of any custom IDs without a built-in mapping.

```powershell
.\kumade.exe collect-test -A --exclude-category ServerRoles --include-category ServerRoles.IIS -o E:\Plan
.\kumade.exe collect-test --include-sensitivity Sensitive --exclude-sensitivity Large,PotentiallyMalicious -o E:\Plan
```

These labels guide disk selection. They cannot guarantee that captured data is free of secrets or malware. Live queries, RAM and its companion files have their own controls. A scanner can still read an excluded file and record a match. To keep a path out of the file scan itself, use `--yara-exclude`.

## Choose YARA Forge bundles

**Both scans are opt-in, even with `-A`.** On live Windows, choose the file bundle with `-f` / `--scan-files` and the process bundle with `-p` / `--scan-processes`. Each accepts `core`, `extended` or `full`. The wizard asks for each enabled scan separately. `-Y` / `--no-yara-file-scan` skips the file-scan question.

```powershell
.\kumade.exe collect -w -A -f core -p extended -o E:\Evidence
.\kumade.exe collect -w -f -p -R full -o E:\Evidence
.\kumade.exe collect -w -f -p -r E:\Rules\local.yar -o E:\Evidence
```

The first command chooses different bundles. The second shares one bundle. `-R` / `--yara-ruleset` supplies the bundle for enabled scans without an individual choice. With a bare scan switch Kumade uses the embedded bundle, or Core in a standard build. A missing bundle can require a download. `-r` / `--yara-rules` uses local rules for both scans and cannot be combined with a bundle name.

Process scanning needs live Windows. File scanning accepts local volumes or mounted directories. Direct `--image` input supports neither scan. `collect-test` runs an enabled file scan to find candidate files and only records the process-scan choice.

| Additional payload selector | What starts the check | Policy |
| --- | --- | --- |
| `SuspiciousFiles.YARA` | `-f core` | Opt-in |
| `SuspiciousFiles.Entropy` | `-e` | Opt-in |
| `SuspiciousFiles.UnsignedEXE` | `-u` | Opt-in |
| `Persistence.Hunter` | Persistence Hunter, disabled by `-P` | Default |

The plan and the HTML report show the selected file and process rule sources separately. For the exact pack and rule count actually loaded, check the scan summaries.

The four selectors above apply to **additional copies** after the catalogue. They carry the `PotentiallyMalicious` tag. A matching file already acquired independently stays in the collection. Excluding a payload leaves the detection in the scan report. Including a selector alone never starts a scanner.

## Limit the size

Use the `Large` tag to exclude whole groups. A small file can belong to a large group. In the comparison fixture, `--exclude-sensitivity Large` also removed Chrome’s `History` and Firefox’s `places.sqlite` because they matched full browser profiles. Use a size budget to keep the group eligible.

Use `--max-size NAME=SIZE` repeatedly to set per-category and per-subcategory budgets. Give positive whole bytes or use `KiB`, `MiB`, `GiB`, `TiB` or their decimal counterparts. The following example caps all server evidence at 2 GiB, including at most 512 MiB for IIS, and permits up to 100 MiB of additional file-scan matches.

```powershell
.\kumade.exe collect -w --max-size ServerRoles=2GiB --max-size ServerRoles.IIS=512MiB -f core --max-size SuspiciousFiles.YARA=100MiB -o E:\Evidence
```

Budgets share one pool per selector across all sources, including selected snapshots. Each distinct stream must fit every applicable budget. Shared files count once per budget. Kumade skips a stream if its size is unknown or it is too large, then tries the next one. It never shortens a file to fit the remaining budget. On a live volume, a file that grows after planning, such as an active log, is copied up to its reserved size, and its `Manifest.jsonl` row notes that later data was not collected. On offline or snapshot evidence, a file that grows beyond its reservation fails. Plan estimates exclude packaging, metadata overhead, generated reports and live acquisitions.

Inspect `Plan.json` for the selected policy, detected systems and reserved bytes. `Coverage.csv` and `DiscoveryIssues.csv` explain exclusions. Intentional omissions do not make a run partial. A cap can leave a database without companion logs. Check coverage before using a limited collection.

## Acquisition order

RAM and early volatile queries run first when enabled. On disk, lower numbers run earlier. A matching path can move a file forward, for example when a profile contains an active database or a package contains a registry hive.

| Stage | Evidence |
| --- | --- |
| 1–3 | USN journal, Windows Search logs and small content delivery cache files, then the NTFS transaction log, then MFT and mirror |
| 4–6 | Windows event logs, registry and recovery logs, then active databases and queues |
| 7–8 | Execution traces, then other forensic artifacts |
| 9–10 | Bulk content and caches, then paging files, hibernation and existing dumps |

The process scan and slower live inventory run after stage 6. Additional copies from persistence hunting and optional file scans follow the catalogue.

## Source OS

`--target-os Auto` reads the live Windows registry or the source's `SOFTWARE` hive. Kumade checks product type and build separately. If either is unknown it keeps definitions that cannot be ruled out. On a shared image, a data partition can inherit the single unambiguous installation's version. Independent mounted directories are evaluated separately.

For example, [Windows Server User Access Logging](https://learn.microsoft.com/en-us/windows-server/administration/user-access-logging/get-started-with-user-access-logging) and domain controller files are skipped on known Windows clients. [IIS](https://learn.microsoft.com/en-us/lifecycle/products/internet-information-services-iis) and [SQL Server](https://learn.microsoft.com/en-us/troubleshoot/sql/database-engine/install/windows/use-sql-server-in-windows) can run on clients too. The [PCA text files](https://www.sygnia.co/blog/new-windows-11-pca-artifact/) require a recent build.

The table uses conservative minimum builds and leaves mixed definitions eligible when some paths apply. For example, [Google Password Sync](https://knowledge.workspace.google.com/admin/users/some-user-passwords-arent-syncing) logs belong to domain controllers. [Phone Link](https://support.microsoft.com/en-us/windows/apps/phonelink/phone-link-requirements-and-setup) and the [ChatGPT Windows app](https://help.openai.com/en/articles/9982051-using-the-chatgpt-windows-app) have Windows version requirements. A broad profile or directory definition can still include an older trace.

Use `--target-os Any` for an upgraded computer or mixed collection where you want to look for older traces. An override applies to every input. Supported names are `Win7`, `Win8`, `Win81`, `Win10`, `Win11`, `Server2008R2`, `Server2012`, `Server2012R2`, `Server2016`, `Server2019`, `Server2022` and `Server2025`. Use `Client:22631` or `Server:20348` for an exact build. A release name covers its updates.
