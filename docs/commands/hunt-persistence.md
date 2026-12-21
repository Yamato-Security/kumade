# `hunt-persistence`

Find persistence entries, rate how suspicious they are and save them as CSV.

`hunt-persistence` checks the places where Windows starts programs automatically: Run keys, services, scheduled tasks, startup folders, WMI event subscriptions, COM hijacks, Winlogon, Image File Execution Options, LSA packages, Office add-ins and more, 133 checks in all. Its checks and default severity profile build on Juntei's `persistence-hunter` and Hexastrike's PyrsistenceSniper. [`collect`](collect.md) runs the same hunt by default and also collects the files that define or are launched by these entries.

## Choose the input

Run an elevated, native Windows build to hunt the running system, and save the results on a separate drive. Kumade reads locked registry hives, event logs and the WMI repository through raw NTFS. A separate Kumade worker queries the local WMI service directly through COM in each accessible namespace. It needs no PowerShell for this query. Use `--no-wmi-query` to skip the live query. Disabling `wmi_event_subscription` in the hunt profile also disables this query. Repeat `--volume` to select specific volumes.

```powershell
.\kumade.exe hunt-persistence -o E:\IR\Persistence
.\kumade.exe hunt-persistence --volume C: --min-severity medium -o E:\IR\Alerts
```

To repeat a check against saved evidence, use `-d` for a mounted Windows volume or `--image` for a raw `.dd` file or the first `.E01` segment. Set `--computer` to the source computer. These inputs use only the saved WMI repository.

```bash
./kumade hunt-persistence -d /mnt/windows/C --computer HOST01 -o ./persistence
./kumade hunt-persistence --image HOST01.E01 --computer HOST01 -o ./persistence
```

## How entries are rated

- `MEDIUM` and `HIGH` are alerts. An entry is `MEDIUM` when no allow rule covers it. `HIGH` comes from block rules in your own profile. The built-in profile has none.
- `LOW` means that an allow rule matched the entry but its required signer was not found. `INFO` means an allow rule matched all its conditions. Some require a specific signer. Others record inventory, such as the presence of a classic Outlook VBA project.
- Kumade hashes each program or script that an entry starts where it is, and reads the signer from its embedded signature. For built-in programs without one, the Windows catalogs supply the signer. Signer metadata does not validate a certificate chain. Kumade never executes the target. When a target cannot be opened directly and its size is unknown or above 512 MiB, Kumade streams the hash without staging a copy. `SignerStatus` then reads `streamed_hash_only`.
- `--profile` replaces the built-in allow/block profile with your own YAML profile. `--min-severity` leaves lower entries out of the findings table, and the summary still counts them.
- Change times come from the System, Security, Task Scheduler and Sysmon event logs. Logs larger than 512 MiB are skipped, and `--no-timeline` skips this step. Windows x86 reads event logs with `hayabusa-evtx` at microsecond precision. The 64-bit builds retain the seventh fractional digit when present. For a live hunt, match the build to Windows (x86, x64 or ARM64) to avoid file-system redirection.

## Read the results

| Output | What to check |
|---|---|
| `Persistence.csv` | One row per entry: the check and its ATT&CK ID, the registry value or file, the configured command, the severity and its reason, the program it starts with its SHA-256, signer and LOLBin flag, and the change time with its evidence. `-t jsonl` writes `Persistence.jsonl` instead. |
| `PersistenceCoverage.csv` | Whether each check ran completely, partly or found nothing to read. Check it before treating a missing entry as absent. |
| `WmiSubscriptions.txt` | Every WMI event filter, consumer, binding and timer with all of their properties, by namespace. It is saved when the live query finds a subscription other than the SCM Event Log subscription that Windows creates. |
| `Summary.json` | Counts by severity and check status, the WMI query result and the number of inputs read. `RunStarted.json` lists the sources. A missing summary means that the run did not finish. |

Exit code `0` means the hunt completed within its scope. Code `3` means the hunt was incomplete. Check coverage for unreadable or malformed input, no usable inputs, an interrupted WMI query or other failed checks. A missing optional artifact can appear as `not_collected` without making the run partial. Code `2` indicates a setup or command error. Alerts alone do not change the exit code. Confirm execution and intent with independent evidence.

## Collect the files

To preserve specific [startup files and settings](../collection/persistence.md#how-collection-and-hunting-work-together) regardless of severity, use `collect --startup-files`. For example, the built-in profile records `VbaProject.OTM` as `INFO` and leaves its macros for manual review.

`collect` hunts persistence after the selected artifacts are saved, reading their verified copies where it can. It then collects every file at `LOW` or above that an entry is or starts, such as programs, scripts, task definitions, startup items and PowerShell profiles. A file that is already part of the collection is not copied twice. The collection's `ScanResults` folder also holds `Persistence.csv`, `PersistenceCoverage.csv`, `PersistenceSummary.json` and, when WMI persistence is found, `WmiSubscriptions.txt`. All of them are sealed with the collection.

```powershell
.\kumade.exe collect -w -o E:\Evidence
.\kumade.exe collect -w --persistence-min-severity medium -o E:\Evidence
.\kumade.exe collect -w --no-persistence-files -o E:\Evidence
```

`--persistence-min-severity` changes which files are collected, `--persistence-profile` uses your own profile and `--no-persistence-files` turns the step off. `collect-test` lists the step but does not run it, because the hunt copies registry hives. Run `hunt-persistence` to preview the entries.

## Full command help

Snapshot from `kumade 1.2.0`. Check your binary's `--help` when using a different source/release revision.

??? info "Show Windows help"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.2.0

    Find persistence entries, rate how suspicious they are and save them as CSV

    Usage: kumade.exe hunt-persistence [OPTIONS]

    Options:
      -b, --background   Run without stdout and wait for completion
      -q, --quiet        Suppress progress and routine messages
          --list-checks  List the persistence checks and exit
      -h, --help         Print help

    Input:
      -d, --source <DIR>               Mounted Windows volume directory; repeat for additional volumes
      -i, --image <FILE>               Read a raw .dd image or the first .E01 segment without mounting it
          --map-drive <LETTER=VOLUME>  Assign an image drive letter, e.g. D=Volume-3 (repeatable)
      -D, --volume <VOLUME>            Select a live Windows volume such as C: (repeatable, default: local fixed volumes)
      -c, --computer <COMPUTER>        Computer name for offline evidence

    Analysis:
          --profile <FILE>               Replace the built-in allow/block profile with a YAML profile
          --min-severity <MIN_SEVERITY>  Lowest severity written to the findings table [default: info] [possible values: info, low, medium, high]
          --no-timeline                  Skip dating changes from event logs
          --no-wmi-query                 Do not query the running WMI service for event subscriptions
      -T, --threads <THREADS>            Worker threads [default: 4]

    Output:
      -o, --output <DIR>              New result directory (its parent must exist)
      -t, --format <FORMAT>           Findings table format [default: csv] [possible values: csv, jsonl]
      -X, --allow-same-volume-output  Permit writing the results on a live volume being hunted
    ```

[Windows help](help/hunt-persistence.txt) · [Linux offline help](help/hunt-persistence-linux.txt).
