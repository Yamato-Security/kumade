# Redistributable acquisition fixtures

`ntfs-testfs1.img` is the synthetic NTFS filesystem `testdata/testfs1` from
Colin Finck's `ntfs` crate, version 0.4.0 (MIT OR Apache-2.0).

- Source: https://github.com/ColinFinck/ntfs/tree/3110cafc0440a84f2593b5d3691e0b23b68ccb8f/testdata
- Included notice: `NTFS-LICENSE-MIT`
- Contains synthetic numeric strings, sparse data, empty files and directories;
  no private case evidence.

Kumade's tests read the fixture without mounting it or modifying its contents.

## Synthetic hibernation acquisition fixture

`hibernation-ntfs.img.gz` is a 16 MiB NTFS filesystem generated for Kumade with
`mkntfs -F -Q -L KUMADE-TEST` and `ntfscp -f`. Its sole user payload is
`/hiberfil.sys`: 131,089 synthetic bytes, with byte `i` equal to `i % 251`.
These are deliberately not a valid Windows hibernation image and contain no
case evidence or memory captured from a computer. The authored test data is
provided under this repository's RPL-1.5 license.

The test decompresses the fixture into a temporary file and reads its
nonresident NTFS data directly, without mounting a drive. The normal filesystem
view has no `hiberfil.sys`, forcing the same raw NTFS fallback used when native
reads are unavailable. This checks acquisition, not hibernation decompression.

- Gzip SHA-256: `d141f02a4f8adf383942d3630620b13ec8785f15cbb83e02a39a1e856faa7b7d`
- Decompressed image SHA-256: `b512c4389918d7044f724a7d25bdcd8ef13d7af2532156b115cf3bfca754efbd`

## Synthetic signature envelopes

The base64 fixtures contain test signatures, with an ephemeral self-signed
ECDSA P-256 certificate. Neither contains a program or a private key.
The inert PE32 headers and data in the unsigned PE test have an Authenticode
SHA-256 digest of
`51f6c216378922921f845327d1aa0301c0397a3b168a3bab05007cd51b8edc0d`.
The embedded certificate table intentionally repeats a certificate and
includes zero alignment padding. The signed test catalog has a single
member with the same digest. Both exercise content integrity independently
of trust in the signing certificate.

## Windows application path examples

`windows-apps.tsv` contains synthetic paths and expected catalog IDs. It
contains no application data. The examples adapt Windows locations from
Michael Abbassat’s [artefacts.sh Apps reference](https://artefacts.sh/#windows?section=apps)
under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), with
fictional users, versions and filenames. Additional locations are linked in
the [collection guide](../../docs/collection/apps.md).

## Windows communication path examples

`windows-comms.tsv` contains synthetic paths and expected catalog IDs. The
examples adapt locations from Michael Abbassat’s [Windows Communications
reference](https://artefacts.sh/#windows?section=comms) under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). They use
fictional user, account and file names and include database companions
and client variants. See the [collection guide](../../docs/collection/comms.md)
for scope and additional sources.

## Windows browser path examples

`windows-browsers.tsv` pairs each browser activity and cache selection with
its full-profile selection. The synthetic paths adapt Michael Abbassat’s
[Windows Web browsers reference](https://artefacts.sh/#windows?section=browsers)
under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). For products
listed only by directory, examples use representative files in that layout.
The [browser guide](../../docs/collection/browsers.md) describes the limits.

## Windows server path examples

`windows-servers.tsv` pairs synthetic Windows paths with their expected
server log or content definition. The examples adapt Michael Abbassat’s
[Windows Servers reference](https://artefacts.sh/#windows?section=servers)
under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). We substituted
example installation roots, users, versions, log rotations and filenames.
The fixture contains paths only. See [Windows servers](../../docs/collection/servers.md)
for scope and additional references.

## Windows software path examples

`windows-software.tsv` pairs synthetic files with their expected optional
collection IDs. It adapts Michael Abbassat’s [Windows Software reference](https://artefacts.sh/#windows?section=software)
and [MSIX hives](https://artefacts.sh/#windows?section=storage) (WIN-1737 and WIN-1738)
under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). We substituted
example profiles, package names and filenames and added database journals.
The application, browser and communication examples also list overlapping
package IDs. See [Windows software](../../docs/collection/software.md) for scope.

## Windows storage path examples

`windows-storage.tsv` adapts Michael Abbassat’s [Windows Storage reference](https://artefacts.sh/#windows?section=storage)
under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Examples use
synthetic profiles, distribution names and filenames. They omit pre-Vista
restore points and include additional WSL paths. The two shell history examples
follow Microsoft's [original WSL filesystem layout](https://learn.microsoft.com/en-us/archive/blogs/wsl/wsl-file-system-support).
The application and software examples also cover overlapping boot and package
stores. See the [storage guide](../../docs/collection/storage.md).

`windows-security.tsv` adapts Michael Abbassat’s [Windows Security reference](https://artefacts.sh/#windows?section=security)
under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Examples use
synthetic names and paths, group related files by product and include additional
database journals, product variants and application control policies.
The [Windows security guide](../../docs/collection/security.md) links to the
vendor references. No product binaries or quarantine data are included.

`windows-network.tsv` adapts Michael Abbassat’s [Windows Network reference](https://artefacts.sh/#windows?section=network)
under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The examples
use synthetic paths, separate logs from sensitive profiles and include
additional log rotations and product variants. The [Windows network guide](../../docs/collection/network.md)
lists further sources. No VPN settings, print contents or device backups are included.

`windows-remote.tsv` adapts Michael Abbassat’s [Windows Remote reference](https://artefacts.sh/#windows?section=remote)
under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). These synthetic
paths separate logs, profiles, session content and program files. They include
additional client layouts and database journals. See the [remote access guide](../../docs/collection/remote.md)
for product references. For WIN-1960, the examples use the Windows service library
`System32/termsrv.dll` in place of the listed `termsrv.exe` and cover both client paths.
No real remote sessions, programs or secrets are included.

`windows-logs.tsv` adapts Michael Abbassat’s [Windows Logs reference](https://artefacts.sh/#windows?section=logs)
under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
Examples include rotated ETL and client logs and separate WER attachments. For scope and limitations, see
[Windows diagnostic logs](../../docs/collection/logs.md). All example paths are synthetic.

`windows-accounts.tsv` adapts Michael Abbassat’s [Windows Accounts reference](https://artefacts.sh/#windows?section=accounts)
under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
Examples separate diagnostic records, client settings and histories, including SQLite companions. For scope and limitations, see
[account activity](../../docs/collection/accounts.md). All example paths are synthetic.

`windows-persistence.tsv` adapts Michael Abbassat’s [Windows Persistence reference](https://artefacts.sh/#windows?section=persistence)
under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
Examples cover startup scripts, named library locations, driver files and numbered WMI backups. For scope and limitations, see
[persistence evidence](../../docs/collection/persistence.md). All example paths are synthetic.

`windows-files.tsv` adapts Michael Abbassat’s [Windows Files reference](https://artefacts.sh/#windows?section=files)
under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
Examples separate file indexes and transfer queues from documents, screen captures and local sync content. For scope and limitations, see
[file activity and transfers](../../docs/collection/files.md). All example paths are synthetic.

`windows-execution.tsv` adapts Michael Abbassat’s [Windows Execution reference](https://artefacts.sh/#windows?section=execution)
under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
Examples separate PowerShell job definitions from output, saved histories from startup files and clipboard records from pictures. For scope and limitations, see
[execution and command history](../../docs/collection/execution.md). All example paths are synthetic.
