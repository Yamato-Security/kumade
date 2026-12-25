# Capabilities and limits

## Choose the right mode

| Capability | Current scope | Important limit |
|---|---|---|
| Live artifact collection | Native Windows, elevated for raw/locked evidence | Inaccessible directories and unsupported raw content remain explicit gaps |
| [Offline collection](../collection/offline.md) | Point `-d` at a mounted Windows tree or `--image` at a raw DD or E01 image | Direct image collection reads NTFS volumes. The analyst’s live system is outside the collection. |
| [Collection policy](../collection/policy.md) | Start with defaults or `-A`, then include or exclude categories and tags | `--max-size` limits cumulative group size. File and process YARA scans are separate opt-ins. |
| Live inventory | Windows providers for current host state | Observations can change during collection; unavailable providers are recorded |
| Physical RAM | Separately supplied, hash-checked DumpIt | Requires native architecture, privileges, compatible driver/security policy and staging |
| VSS | New crash-consistent snapshots plus opt-in existing-copy collection/listing | No application-writer coordination; historical consistency is unknown; only selected artifact paths are copied |
| [YARA process memory scans](../commands/scan-processes.md) | Readable memory in running Windows processes | Protected pages, exits, timeouts and rule semantics limit coverage |
| [YARA file scans](../commands/scan-files.md) | Scan a file, directory or live Windows volume. Add `--scan-files` to `collect` to preserve matches | The default file size limit is 256 MiB. Review skipped and unreadable files before interpreting results |
| Entropy | Readable on-disk PE content | A high-entropy binary is a candidate, not a malware verdict |
| [ZIP](../output/zip.md) | Optional public-key encryption with `-Z`, including ZIPs containing VHDX or E01 | Protect temporary plaintext images and keep the private key on the analyst’s computer. |
| VHDX / E01 | Collect directly on Windows 8 or Server 2012 and later, or export a verified [SFTP delivery](../SFTP-Receiver.md) on a supported receiver | Windows 7 SP1 and Server 2008 R2 SP1 can use directory, ZIP, SFTP or S3 output. |
| [Interactive HTML summary](../output/html-summary.md) | `--html-summary` saves paths, sizes, live inventory and available alerts for offline review | This separate report remains unencrypted even when the ZIP is encrypted. |
| Amazon S3 | Hybrid delivery by default, full staging or direct streaming, with independent readback via `verify-s3` | Hybrid and full recovery need a protected workspace on a separate volume for live Windows collection. Direct mode has no restartable workspace. |
| SFTP | Concurrent collectors and automatic reconnect with the built-in receiver | Needs trusted receiver readback; RAM still needs staging |
| [Partition imaging](../commands/forensic-copy.md) | Write a logical partition to a local `.dd` on a separate disk or stream it over SFTP | Images one partition at a time. Data on a live partition may change during acquisition. |

Use `kumade check-support` with the binary and architecture you intend to run.
The [validation history](../testing.md) and [benchmarks](../benchmarks/index.md)
state the actual tested environments.


## Current development limits

See [per-file validation](../output/analysis.md#per-file-structural-validation) for the supported parser families.
General raw enumeration of inaccessible directories, application-writer VSS coordination and Azure Blob upload
are not implemented. Standard catalogue paths may miss custom application
stores. The live raw NTFS fallback rejects compressed, encrypted and reparse-backed data. The [offline image reader](../collection/offline.md#compressed-files-and-reparse-points) also handles local WOF compression, app alias metadata and downloaded OneDrive files. After a collector restart, [S3 recovery](../S3.md#hybrid-collection)
can use a retained hybrid or fully staged workspace. Direct S3 and SFTP require a new run. See [implementation status](../implementation-status.md).
