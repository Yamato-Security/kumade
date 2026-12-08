# Collect from offline directories

Offline mode accepts mounted Windows volume roots. The directory should contain
paths such as `Windows`, `Users` and `ProgramData` for that source volume.
Do not point it at an arbitrary parent folder and assume automatic image discovery.

```powershell
.\kumade.exe collect --no-wizard -d D:\Case\C --computer HOST01 -o E:\Evidence
```

Repeat `--source` / `-d` for disjoint volume roots. Use `--profile-root` for
nonstandard profile paths that remain within a selected source.

```sh
./kumade collect-test -d /cases/HOST01/C --computer HOST01 -o /cases/plans/HOST01
./kumade collect --no-wizard -d /cases/HOST01/C --computer HOST01 -o /cases/collected
# Replace the example directory with the one reported by collect.
./kumade verify /cases/collected/HOST01_2026-11-25_09-00-00
```

On Linux, use the static `linux-x64-musl` or `linux-aarch64-musl` release
package (see [Install Kumade](../getting-started/index.md)). Mount the evidence
volume read-only and pass the mount point with `-d`. Run `./kumade --help` for the
[Linux command list](../commands/help/kumade-linux.txt) or `./kumade collect -h`
for [offline collection options](../commands/help/collect-linux.txt).
For a byte-for-byte partition image, leave the source unmounted and use [Linux forensic-copy](../forensic-copy.md#linux-live-boot). Save to a separate external drive or [stream to an SFTP receiver](../forensic-copy.md#stream-directly-to-an-analyst-workstation).
On macOS, use the [Apple Silicon or Intel package](../getting-started/index.md#macos-packages).
Offline mode does not automatically read the analyst computer's Windows stores
or acquire its RAM. Live inventory, VSS and live process YARA are not offline
artifact analysis features. Entropy discovery can inspect offline PE files.

Kumade does not currently expose a VHDX/E01 **input** CLI. Mount or export an
image with an appropriate read-only forensic workflow, then supply its volume
root. Direct acquisition to VHDX/E01 is a Windows capability. A macOS or Linux receiver can also [export a verified SFTP delivery to VHDX](../SFTP-Receiver.md#export-a-verified-delivery-to-vhdx) or [E01](../SFTP-Receiver.md#export-a-verified-delivery-to-e01).

Existing, overlapping or source-contained offline destinations are refused.
Keep the original evidence immutable and use a new output directory.
