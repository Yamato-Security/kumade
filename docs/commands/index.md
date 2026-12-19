# Commands

Run `kumade.exe` or `kumade.exe -h` for the command list. Run `kumade.exe check-support` for the support report. Add `-h` to any command to see its usage and options. Collection flags also work without writing the `collect` subcommand.

[Short option reference and examples](../getting-started/common-use-cases.md#short-options)

| Command | Purpose |
|---|---|
| [`check-support`](check-support.md) | Check platform support and acquisition prerequisites |
| [`collect`](collect.md) | Collect DFIR artifacts |
| [`collect-test`](collect-test.md) | Discover files and write a plan without copying evidence |
| [`create-encryption-keys`](create-encryption-keys.md) | Generate a post-quantum key pair for encrypted ZIP collections |
| [`custom-collector`](custom-collector.md) | Ask the collection questions and save a Windows shortcut that runs them |
| [`decrypt`](decrypt.md) | Decrypt an encrypted collection to a ZIP on the analyst computer |
| [`forensic-copy`](forensic-copy.md) | Create a bit-for-bit image of a partition on Windows or Linux |
| [`hunt-persistence`](hunt-persistence.md) | Find persistence entries, rate how suspicious they are and save them as CSV |
| [`list-artifacts`](list-artifacts.md) | List supported DFIR artifacts |
| [`list-vss`](list-vss.md) | List local Volume Shadow Copies |
| [`live-info`](live-info.md) | Capture live Windows response data |
| [`receive-sftp`](receive-sftp.md) | Receive evidence through a temporary upload-only SFTP account |
| [`resume-s3`](resume-s3.md) | Resume phased S3 uploads from a protected workspace without reading original sources |
| [`scan-files`](scan-files.md) | Scan live Windows volumes, a directory or a file with YARA |
| [`scan-processes`](scan-processes.md) | Scan running Windows processes with YARA Forge or local YARA rules |
| [`sigma-scan`](sigma-scan.md) | Scan IIS web logs with Sigma rules, live or from offline evidence |
| [`update-rules`](update-rules.md) | Download or update a compressed YARA Forge rule package |
| [`verify`](verify.md) | Verify the integrity of a local Kumade collection |
| [`verify-delivery`](verify-delivery.md) | Verify an SFTP delivery locally and optionally reconstruct files |
| [`verify-s3`](verify-s3.md) | Verify an S3 collection against its delivery hash and optionally restore it |

[Windows command list](help/kumade.txt) · [Linux command list](help/kumade-linux.txt). Linux supports raw imaging of unmounted partitions and artifact collection from mounted Windows volumes. Live inventory, VSS and process-memory scanning require Windows. See [offline collection](../collection/offline.md).

These pages describe current source behavior. A release sharing the same version label may predate recent flags.

Start with [installation](../getting-started/index.md) or [your first collection](../getting-started/first-collection.md).
