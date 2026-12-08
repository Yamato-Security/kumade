# Directory layout

A run creates a fresh `<Hostname>_YYYY-MM-DD_HH-MM-SS` directory using its UTC
start time. Existing collections are not overwritten. Files sit beneath their
source drive letter with original relative paths; unlettered volumes use a
stable `Volume-<id>` folder.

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
  YaraScan/
  client_info.json
  Plan.json
  Run.json
  Manifest.csv
  Manifest.jsonl
  Coverage.csv
  DiscoveryIssues.csv
  Errors.csv
  Summary.json
  Seal.json
```

The example is illustrative. Only selected, applicable, successfully retained
paths exist. Optional feature directories depend on the command and its outcome.
Live collection normally checks all selected catalogue families on every fixed
source volume; `D:` is not intrinsically restricted to NTFS metadata.

## Source and destination volumes

The destination volume is excluded from live discovery unless it also hosts the
running Windows installation. A destination on that system volume remains a
live source: output writes change the endpoint. Prefer external storage and
review the source/destination notices. Kumade compares volume identities, so a
GUID path or another mount point for the same destination counts as the same volume.
Live discovery excludes removable media by default and records volumes whose
filesystem it cannot read, including unformatted and BitLocker-locked volumes.

On each selected fixed volume, Kumade checks for the requested catalogue families.
These can include user profiles listed in `ProfileList`, `$Recycle.Bin`, IIS logs
and SQL Server logs on a data drive. On NTFS it also looks for `$MFT`, `$LogFile`,
the USN journal streams `$J` and `$Max`, `$Secure:$SDS`, `$Boot` and `$Bitmap`.
Use `--artifact <ID>` to narrow the selection. The sealed `client_info.json` lets
Juntei associate the drive folders with one computer. [Analyze a collection](analysis.md)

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
