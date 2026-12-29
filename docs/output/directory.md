# Directory layout

A run creates a fresh `<Hostname>_YYYY-MM-DD_HH-MM-SS` directory using its UTC
start time. Existing collections are not overwritten. Files sit beneath their
source drive letter with original relative paths; unlettered volumes use a
stable `Volume-<id>` folder.

With `--case IR-042 --case-in-name`, the generated folder ends in `_IR-042`. [Case information](../collection-wizard.md#case-information) otherwise leaves the folder name unchanged.

```text
HOST01_2026-11-25_09-00-00/
  C/
    Windows/System32/config/SYSTEM
    Windows/System32/drivers/etc/hosts
    $MFT
    $Extend/$UsnJrnl/$J
  D/
    $MFT
  LiveInfo/
  Memory/
  ScanResults/
    Persistence.csv
    PersistenceCoverage.csv
    PersistenceSummary.json
    UnsignedPE.csv
    HighEntropyBinaries.csv
    YaraFileDetections.csv
    YaraScan/
  Kumade/
    Plan.json
    Run.json
    Manifest.csv
    Manifest.jsonl
    Coverage.csv
    DiscoveryIssues.csv
    Errors.csv
    Summary.json
    Seal.json
  client_info.json
```

The example is illustrative. Only selected, applicable, successfully retained
paths exist. Optional feature directories depend on the command and its outcome.
Live collection normally checks all selected catalogue families on every fixed
source volume; `D:` is not intrinsically restricted to NTFS metadata.

The top level holds three kinds of content:

- **Evidence.** The drive folders hold the copied files. `LiveInfo` holds the live inventory and `Memory` the RAM capture.
- **`ScanResults`.** Start your review here. It holds the persistence hunt and the reports of the optional scans: `UnsignedPE` for unsigned programs, `HighEntropyBinaries` for packed programs, `YaraFileDetections` for file YARA matches and `YaraScan` for the process scan. Each scan writes its files only when it runs.
- **`Kumade`.** Kumade's own records of the collection: the plan, run settings, manifests, coverage, errors, summary and seal. Open them to find out what was collected, what failed and why. `kumade verify` reads them. [Verification](verification.md) explains each file.

`client_info.json` stays at the top level so that Juntei can recognize the collection and its computer. Kumade 1.1 and earlier saved the records and scan reports at the top level, beside the drive folders. `verify` still accepts those collections.

## Source and destination volumes

Kumade stops before writing if the output is on a volume selected for acquisition. Writing to that volume can change filesystem metadata and overwrite deleted data that an analyst could otherwise recover. Use a different volume, such as an external evidence drive. If the risk is acceptable, explicitly opt in:

```powershell
.\kumade.exe collect --volume C: -o C:\Evidence --allow-same-volume-output
```

This applies to directory, ZIP, VHDX, E01 and `collect-test` output, local SFTP/S3 staging, and separate RAM staging. Automatic live discovery still excludes a secondary drive used for the local output, SFTP/S3 staging or RAM staging. Kumade checks the fixed output or upload workspace before the first wizard prompt. After you choose RAM capture and live inventory, it checks any separate staging directory those choices will use, before asking about VSS or estimating artifact sizes. If you turn both off, its drive stays in scope. Planning alone leaves that drive in scope. The Windows system volume remains in scope by default. An explicitly selected volume is checked even if it is the destination. The override permits sibling directories on the same offline filesystem. Offline source and output trees must still be separate. Partition imaging and live S3 recovery workspaces retain their separate-destination requirements.

Live discovery excludes removable media by default and records volumes whose
filesystem it cannot read, including unformatted and BitLocker-locked volumes.

On each selected fixed volume, Kumade checks for the requested catalogue families.
These can include user profiles listed in `ProfileList`, `$Recycle.Bin`, IIS logs
and SQL Server logs on a data drive. On NTFS it also looks for `$MFT`, `$LogFile`,
the USN journal streams `$J` and `$Max`, `$Secure:$SDS`, `$Boot` and `$Bitmap`.
Use `--artifact <ID>` to narrow the selection. The sealed `client_info.json` lets
Juntei associate the drive folders with one computer. [Analyze a collection](analysis.md)

For IIS, Kumade reads the active `applicationHost.config`, including local shared configuration named in `redirection.config` and external `sites` or `log` sections named by `configSource`. It follows per-site HTTP, FTP, failed-request tracing and central log layouts on the selected volumes. A configuration on D can still refer to the Windows volume with `%SystemDrive%`. For offline directory inputs, use drive labels such as `C` and `D` when they are known. Check the plan’s discovery issues for unavailable drive letters, network shares or unreadable configuration. An unlabeled image partition alone does not establish its Windows drive letter.

On a domain controller, Kumade also reads where Active Directory keeps its database. The `DSA Database file`, `Database log files path` and `DSA Working Directory` values in `HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters` can move `ntds.dit`, its transaction logs and its checkpoint file out of `Windows\NTDS`, often to other drives. Kumade reads these values from the registry on a live system, and from the current control set of the `SYSTEM` hive for directory and image input. In each folder they name, `windows.dc` collects only the database files: `ntds.dit`, `edb*.log`, `edb*.jrs`, `edb.chk`, `temp.edb` and `*.jfm`. It does not collect the whole folder, because a folder such as `C:\Windows\Logs` also holds other logs. For image input, [drive mappings](../collection/offline.md#mapping-windows-drive-letters) let Kumade follow paths across partitions. If the system volume has no assigned letter, NTDS discovery can use `SystemRoot` in the `SOFTWARE` hive to identify paths on that volume. An explicit assignment takes precedence. Unresolved drives, network shares and paths outside the selected evidence appear in the discovery issues with the registry value that names them.

Keep the `SYSTEM` hive and its transaction logs with the collection so a parser can locate the same files. When selecting individual artifacts, use `-a windows.dc -a windows.registry.system`. For offline volumes and VSS snapshots, Kumade uses the control set identified by `Select\Current`. Check `DiscoveryIssues.csv` for missing or invalid locations and hive recovery failures. Kumade checks custom locations even under `Windows\NTDS`. If one NTDS value is unreadable, Kumade reports the failure and still follows the other readable values. If the hive is dirty and cannot be recovered, Kumade still follows readable NTDS settings and reports that they may be stale.

## Names and timestamps

Windows-incompatible names are encoded reversibly. Very long directory-mode
paths can use a manifest-mapped hash path. Read `SourcePath`, `StreamName` and
`RelativeOutputPath` instead of guessing provenance from a shortened filename.

Ordinary directory copying restores source access/modified times where supported;
additional source timestamp/security observations remain in the manifests and
inventories. Do not assume the analyst-visible creation time or ACL is the
original source value. [NTFS containers](../vhdx-output.md) have a different
preservation model and documented limits.


### Windows app execution aliases

On Windows, a file such as `WindowsApps/ActionsMcpHost.exe` can be an app execution alias with an empty unnamed data stream. Kumade saves its complete Windows reparse record (tag `0x8000001B`, header and payload) as an inert binary file under `ReparsePoints/`. In `Manifest.csv`, filter `Method` on `AppExecLink` or `VssAppExecLink`. `SourcePath` identifies the original alias, `RelativeOutputPath` locates the saved record, and `SHA-256` covers those saved bytes. The record can identify the package and target application. It does not establish execution or include the target program's contents.
