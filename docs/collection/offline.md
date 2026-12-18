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

Kumade reads allocated files in a standalone NTFS partition or the NTFS volumes on an MBR or GPT disk. A volume with a verified or manually assigned letter gets a folder such as `D`. Other volumes keep a numbered folder such as `Volume-1`. The byte offset and length in `Plan.json` identify the volume even when its original Windows drive letter is unknown. The catalog can select NTFS metadata and named streams, including `$MFT` and `$Extend/$UsnJrnl:$J` when present.

Preview [unsigned EXE candidates](../commands/collect.md#collect-unsigned-exe-files) without mounting the image with `kumade collect-test --image workstation.E01 -u -o plan`. To collect the candidates, run `kumade collect -w --image workstation.E01 -u -o evidence`.

Image input supports directory, ZIP, SFTP and S3 output. The manifest records the bytes collected, their SHA-256 and available NTFS timestamps. File ACLs and arbitrary alternate streams are outside the scope of image extraction. To scan for high-entropy files, use a read-only mounted volume with `-d`. Kumade can't read BitLocker-encrypted or ReFS volumes. Each one it finds is listed as a discovery error and the collection is marked `Partial`. Use a decrypted image for a BitLocker volume.

Kumade reports missing or truncated partitions and keeps artifacts it can still read. It supports native 4 KiB-sector NTFS.

### Mapping Windows drive letters

An NTDS database on `D:` may use logs on `E:`. Kumade checks `SYSTEM\MountedDevices` from the single Windows installation in the image, replaying the hive's logs when needed. It matches each drive letter to a GPT partition GUID or to an MBR disk signature and byte offset. Only unique matches count. The registry can describe devices that are absent from this image.

Start with `collect-test`. Inspect `Sources.csv` for the offsets, `ImageDriveLetter` and `ImageDriveLetterSource`. In `Plan.json` the equivalent fields are `DriveLetter` and `DriveLetterSource` under each source's `Image`. The source is `MountedDevices` or `Manual`. A missing assignment leaves the volume numbered.

If independent evidence confirms that `D:` was the third readable NTFS volume, supply `--map-drive D=Volume-3`. Numbering starts at one and skips unreadable and non-NTFS partitions. Check the byte offset before overriding a letter. Repeat the option for other volumes. Each letter and volume may appear only once. An explicit assignment takes precedence over automatic matches. The option also works with `hunt-persistence` and `sigma-scan` on an image.

If an image contains two Windows installations, both may call their own volume `C:`. Assigning `C=Volume-1` lets Kumade follow paths in the first installation's IIS and NTDS settings. Kumade records an ambiguous drive in the discovery issues if a setting in the second installation would point into the first. To check both installations, run `collect-test` separately for each mapping and compare the volume offsets. You can still map a shared data partition explicitly.

```sh
kumade collect-test --image dc.E01 -t csv -o plan
kumade collect-test --image dc.E01 --map-drive D=Volume-3 -o checked
kumade collect -w --image dc.E01 --map-drive D=Volume-3 -o evidence
```

### Compressed files and reparse points

For NTFS inside a DD or E01 image, Kumade checks what each reparse point represents.

- Windows Overlay Filter (WOF) files with local `WofCompressedData` use XPRESS4K, XPRESS8K, XPRESS16K or LZX. Kumade reads the logical bytes on demand for collection, hashing, configuration discovery and the optional `-u` signature check. The unnamed stream alone can look like an empty sparse file.
- If a custom catalog selects a named stream on a reparse point in `RawPaths`, Kumade exports that stream separately under `_KumadeStreams/`. You can request both a file and its original `WofCompressedData` stream.
- Files and folders of other providers whose data is all on the volume, such as downloaded OneDrive files and OneDrive folders, are read like ordinary files and folders. Kumade never calls the provider. An online-only file has no local data and is reported instead.
- An application execution alias selected by the catalog is metadata. The manifest records `ImageAppExecLink` and the original path. Its inert buffer is saved as `ReparsePoints/<id>.appexeclink.bin`. The logical size can be zero while the saved buffer has a positive size. An alias is never an unsigned EXE candidate.
- Junctions, symbolic links and mount points are excluded from traversal. An unsupported file provider, data that isn't all on the volume, a missing backing stream or a decoding error on a selected file is reported and can make the collection `Partial`. Kumade never resolves a target path or fetches external content.

An NTFS range beyond the initialized length reads as zeros, even on an LZNT1-compressed file. These are the logical bytes Windows exposes. Retain the disk image if you also need the on-disk allocation or compressed stream.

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
