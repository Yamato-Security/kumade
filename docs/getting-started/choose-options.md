# Choose a collection

## Common jobs

| Goal | Start with | Guide |
|---|---|---|
| Normal unattended artifact collection | `collect --no-wizard -o E:\Evidence` | [First collection](first-collection.md) |
| Run from a script without prompts or standard output | `collect -b -o E:\Evidence` | [Running from a script](../collection-wizard.md#running-from-a-script) |
| Current host state only | `live-info -o E:\Live-Inventory` | [Live inventory](../live-info.md) |
| Select a single disk family | `collect --no-wizard --artifact windows.prefetch -o E:\Evidence` | [Catalogue](../collection/catalogue.md) |
| Include hibernation in a restricted disk selection | `collect --no-wizard --hibernation -o E:\Evidence` | [Hibernation](../hibernation-acquisition.md) |
| Read selected artifacts from a snapshot | `collect --no-wizard --create-vss-snapshot --volume C: -o E:\Evidence` | [VSS](../vss.md) |
| Collect from the newest existing snapshot on each selected volume | `collect --no-wizard --vss-snapshots newest -o E:\Evidence` | [Historical VSS](../vss-existing.md) |
| Acquire new RAM and active pagefiles | `collect --no-wizard --memory --dumpit E:\Tools\DumpIt -o E:\Evidence` | [RAM](../memory-acquisition.md) |
| Native NTFS container | `collect --no-wizard --vhdx E:\Evidence` | [VHDX](../vhdx-output.md) |
| Compressed forensic container | `collect --no-wizard --e01 E:\Evidence` | [E01](../e01-output.md) |
| Stream to a remote evidence server | `collect --sftp SERVER ...` | [SFTP](../SFTP.md) |
| Deliver to an S3 bucket with a protected workspace on `E:` | `collect --no-wizard --s3 s3://example-ir-evidence/cases/IR-042/ --s3-hybrid-dir E:\Evidence` | [S3 credentials and recovery](../S3.md) |
| Add a process-memory hunt | `collect --no-wizard --scan-processes -o E:\Evidence` | [YARA](../yara-process-scan.md) |
| Collect files that match YARA | `collect -w --scan-files -o E:\Evidence` | [File scan](../commands/scan-files.md) |
| Rate persistence entries without collecting | `hunt-persistence -o E:\IR\Persistence` | [Persistence hunt](../commands/hunt-persistence.md) |
| Collect possible packed PE binaries | `collect --no-wizard --high-entropy -o E:\Evidence` | [Entropy](../high-entropy.md) |
| Copy an entire logical partition | `forensic-copy -s C: -o E:\Evidence` | [Partition imaging](../forensic-copy.md) |

These are example argument sets for `kumade.exe`. The SFTP row is abbreviated;
use its complete setup guide for temporary credentials and the pinned host key.
Live inventory still runs with a narrow disk-artifact selection unless disabled.

## Options that add substantial work

RAM/pagefiles add source writes for staging and large payloads. Entropy discovery
walks selected source drives. YARA can scan process memory, files on disk or both. A file scan reads every eligible file on the selected sources. The default persistence step of `collect` copies registry hives and reads the programs that persistence entries start; `--no-persistence-files` turns it off. E01 adds compression
and container readback. Remote delivery adds network transfer and independent readback. Full S3 recovery also needs local space for the entire collection. Combining
features can cost more than adding their isolated timings.

The [benchmarks](../benchmarks/index.md) include both individual options and
combined runs.

## Modes that cannot be combined

Directory output (`-o`), [`--zip`](../output/zip.md), `--vhdx`, `--e01`, `--sftp` and `--s3` are available destinations.
For VHDX or E01 you can also [package and encrypt the image](../output/zip.md#packaging-images).
SFTP streams individual objects to the receiver. `forensic-copy` is a separate
partition-imaging command. Offline directory collection does not run live RAM,
VSS or live process-memory scanning on the analyst's machine.
