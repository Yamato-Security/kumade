# Your first collection

Use an evidence destination with enough free space. The examples use `E:`;
replace it with your actual destination. Use an external disk to reduce
writes to the computer you are investigating.

## 1. Check the host and catalogue

```powershell
.\kumade.exe check-support
.\kumade.exe list-artifacts --builtin
```

`check-support` describes available capabilities; it does not guarantee that every
protected file or memory page will be readable.

## 2. Start the wizard

```powershell
.\kumade.exe collect -o E:\Evidence
```

Review the artifact categories and estimated transfer sizes. Defaults collect
the supported catalogue families and live inventory; paging, RAM capture, VSS,
entropy discovery and YARA are optional choices. `-w` (`--no-wizard`) skips the
wizard and applies any options you specify to those defaults.

Run the following command to skip the wizard and use the defaults:

```powershell
.\kumade.exe collect -w -o E:\Evidence
```

To limit the volume scope to `C:`:

```powershell
.\kumade.exe collect --no-wizard --volume C: -o E:\Evidence
```

Without `--volume`, live discovery checks local fixed volumes and mount points. Add `--include-recovery-partitions` to also collect from Windows recovery partitions (WinRE).
Automatic discovery excludes a secondary destination drive. If the destination is a selected source, Kumade stops before writing. Use another drive or explicitly accept the risk with `--allow-same-volume-output`.
See [directory output](../output/directory.md).

## 3. Read the result, including gaps

The new run folder is named with the computer and UTC start time, for example
`HOST01_2026-11-25_09-00-00`. Do not reuse an existing run directory.

Open `Kumade/Summary.json` and `Kumade/Coverage.csv`, then inspect
`Kumade/DiscoveryIssues.csv` and `Kumade/Errors.csv`. Exit code `3` means a
partial result. A stored file may be verified while its source changed during
the read. Review the persistence hunt in `ScanResults/Persistence.csv`, together
with the reports of any optional scans in the same folder. The
[directory layout](../output/directory.md) shows where everything is saved.

## 4. Optional: Verify the collection

```powershell
.\kumade.exe verify E:\Evidence\HOST01_2026-11-25_09-00-00
```

Keep the manifests, seals, recovery companions and original payloads together.
Read [verification semantics](../output/verification.md) before treating a success
message as proof of coverage. Then [analyze the collection](../output/analysis.md).
