# Capabilities and limits

## Choose the right mode

| Capability | Current scope | Important limit |
|---|---|---|
| Live artifact collection | Native Windows, elevated for raw/locked evidence | Inaccessible directories and unsupported raw content remain explicit gaps |
| Offline collection | Mounted Windows directory trees | Does not automatically mount disk images or dump the analyst's RAM |
| Live inventory | Windows providers for current host state | Observations can change during collection; unavailable providers are recorded |
| Physical RAM | Separately supplied, hash-checked DumpIt | Requires native architecture, privileges, compatible driver/security policy and staging |
| VSS | New crash-consistent snapshots plus opt-in existing-copy collection/listing | No application-writer coordination; historical consistency is unknown; only selected artifact paths are copied |
| [YARA process memory scans](../commands/scan-processes.md) | Readable memory in running Windows processes | Protected pages, exits, timeouts and rule semantics limit coverage |
| [YARA file scans](../commands/scan-files.md) | Scan a file, directory or live Windows volume. Add `--scan-files` to `collect` to preserve matches | The default file size limit is 256 MiB. Review skipped and unreadable files before interpreting results |
| Entropy | Readable on-disk PE content | A high-entropy binary is a candidate, not a malware verdict |
| VHDX / E01 | Windows NTFS evidence containers | Additional space/finalization work; fidelity has explicit limits |
| Amazon S3 | Hybrid delivery by default, full staging or direct streaming, with independent readback via `verify-s3` | Hybrid and full recovery need a protected workspace on a separate volume for live Windows collection. Direct mode has no restartable workspace. |
| SFTP | Concurrent collectors and automatic reconnect with the built-in receiver | Needs trusted receiver readback; RAM still needs staging |
| Partition imaging | Logical partition to `.dd` on a separate physical disk | Not a physical whole-disk image or an atomic live acquisition |

Use `kumade check-support` with the binary and architecture you intend to run.
The [validation history](../testing.md) and [benchmarks](../benchmarks/index.md)
state the actual tested environments.


## Current development limits

See [per-file validation](../output/analysis.md#per-file-structural-validation) for the supported parser families.
General raw enumeration of inaccessible directories, application-writer VSS coordination and Azure Blob upload
are not implemented. Standard catalogue paths may miss custom application
stores. The live raw NTFS fallback rejects compressed, encrypted and reparse-backed data. The [offline image reader](../collection/offline.md#compressed-files-and-reparse-points) also handles local WOF compression, app alias metadata and downloaded OneDrive files. After a collector restart, [S3 recovery](../S3.md#hybrid-collection)
can use a retained hybrid or fully staged workspace. Direct S3 and SFTP require a new run. See [implementation status](../implementation-status.md).
