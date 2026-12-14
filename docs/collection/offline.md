# Collect from offline directories and disk images { #collect-from-offline-directories }

## Disk images

Use `--image` with the first physical E01 segment or a single raw DD file.
Keep the E01 segments together under their original names. Kumade opens the
image read-only and streams catalog matches without mounting it or writing a raw disk copy.

```sh
kumade collect-test --image workstation.E01 -o plan
kumade collect -w --image workstation.E01 --computer HOST01 -o evidence
kumade collect -w --image partition.dd --artifact windows.ntfs.mft --zip mft.zip
```

Kumade reads allocated files in a standalone NTFS partition or the NTFS volumes on an MBR or GPT disk. Each volume gets a folder such as `Volume-1`. The byte offset and length in `Plan.json` identify the volume even when its original Windows drive letter is unknown. The catalog can select NTFS metadata and named streams, including `$MFT` and `$Extend/$UsnJrnl:$J` when present.

Preview [unsigned EXE candidates](../commands/collect.md#collect-unsigned-exe-files) without mounting the image with `kumade collect-test --image workstation.E01 -u -o plan`. To collect the candidates, run `kumade collect -w --image workstation.E01 -u -o evidence`.

Image input supports directory, ZIP, SFTP and S3 output. The manifest records the bytes collected, their SHA-256 and available NTFS timestamps. File ACLs and arbitrary alternate streams are outside the scope of image extraction. To scan for high-entropy files, use a read-only mounted volume with `-d`. Kumade can't read BitLocker-encrypted or ReFS volumes. Each one it finds is listed as a discovery error and the collection is marked `Partial`. Use a decrypted image for a BitLocker volume.

Kumade reports missing or truncated partitions and keeps artifacts it can still read. It supports native 4 KiB-sector NTFS. Selected files backed by reparse points are listed as `Unsupported` in the plan and make the collection `Partial`. Directory junctions are skipped. Kumade never follows them into another location.

## Mounted volumes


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

Direct acquisition to VHDX/E01 is a Windows capability. A macOS or Linux receiver can also [export a verified SFTP delivery to VHDX](../SFTP-Receiver.md#export-a-verified-delivery-to-vhdx) or [E01](../SFTP-Receiver.md#export-a-verified-delivery-to-e01).

Existing, overlapping or source-contained offline destinations are refused.
Keep the original evidence immutable and use a new output directory.
