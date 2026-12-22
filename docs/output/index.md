# Output guide

Choose one destination per collection. The hostname/UTC naming and manifests
keep provenance, but the modes have different storage and fidelity behavior.

| Mode | How to select it | Useful for | Important differences |
|---|---|---|---|
| Directory | `-o E:\Evidence` | Straightforward parser input and browsing | Payloads plus separate provenance; generic ADS discovery/fidelity is limited |
| [ZIP](zip.md) | `--zip E:\Evidence` | One portable compressed archive | SHA-256 readback, drive folders, and separate source-metadata records |
| [Split ZIP](zip.md#split-archives) | `--zip E:\Evidence --zip-split-mib 1024` | Fit a FAT32 drive or an upload limit | Numbered files of at most the given size. 7-Zip opens the first file. |
| [Encrypted ZIP](zip.md#post-quantum-encryption) | `--zip E:\Evidence -Z .\encryption-key.pub` | Protect contents and filenames in transit | Decrypt `.zip.age` with the private key before extraction |
| NTFS VHDX | `--vhdx E:\Evidence` | Native NTFS streams and metadata in one image | Dynamic NTFS container; needs creation, finalization and headroom |
| E01 | `--e01 E:\Evidence` | Compressed segmented container | Same selected NTFS collection model, with compression and readback work |
| [Image ZIP](zip.md#packaging-images) | `--vhdx E:\Evidence --zip` or `--e01 E:\Evidence -Z .\encryption-key.pub` | Transfer an image as a single file | Optional encryption. Needs an NTFS drive, and a VHDX ZIP needs twice the collection size in free space. Protect the temporary unencrypted image as well. |
| Amazon S3 | `--s3 s3://BUCKET/PREFIX/` | Hybrid collection into a separate prefix per host | Retains volatile evidence and streams disk files. Use `resume-s3` for recovery and `verify-s3` for readback |
| SFTP | `--sftp SERVER ...` | Stream to remote evidence storage | The receiver verifies the objects and can [export VHDX or E01](../SFTP-Receiver.md#export-a-verified-delivery-to-e01) |

A VHDX/E01 artifact collection contains selected evidence. Use [forensic-copy](../forensic-copy.md) for a bit-for-bit copy of the source partition.

## Read the output correctly

- [Directory layout](directory.md) explains the run and drive folders.
- [HTML summary](html-summary.md) shows the collected files, their sizes, host details and live inventory in a standalone report.
- [Verification](verification.md) explains manifests, seals and completeness.
- [VHDX](../vhdx-output.md) and [E01](../e01-output.md) describe native metadata fidelity.
- [Amazon S3](../S3.md) covers the three upload modes, temporary credentials, recovery and independent readback.
- [SFTP](../SFTP.md) and the [receiver](../SFTP-Receiver.md) describe delivery and readback.
- [Analysis handoff](analysis.md) explains what to preserve for downstream tools.

File lengths, compressed bytes, allocated blocks, virtual container capacity
and temporary peak usage are different measurements. The [benchmarks](../benchmarks/index.md)
show those differences on the tested VM.
