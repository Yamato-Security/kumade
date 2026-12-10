# Raw partition imaging

`forensic-copy` creates an uncompressed, byte-for-byte image of **one logical
partition**. It reads every byte the operating system exposes for that partition,
including allocated files, filesystem metadata, slack and unallocated space.
This is separate from `collect`, which copies selected forensic artifacts.

## Windows usage

Run Kumade as Administrator. Attach an external destination disk with enough free space:

```powershell
.\kumade.exe forensic-copy -s C: -o E:\Evidence
```

`-s, --source <VOLUME>` accepts a drive letter (`C:` or `C:\`), a raw volume alias
(`\\.\C:`), or a volume GUID (`\\?\Volume{GUID}\`). It never accepts a physical
whole-disk device or an ordinary source file. Use a volume GUID for partitions
without a drive letter. Directory mount points and GUID aliases in the
**destination** are resolved to their actual volume and disk identities.

`-o, --output <DIR>` is a directory on the external disk. Kumade creates it if
necessary, then creates a fresh hostname/UTC-start directory. Repeating a run
with the same name fails instead of overwriting it. There is no raw-disk
write/format mode and no overwrite switch.

By default Kumade copies the partition in one pass and checks the saved length.
To also verify a write-blocked or read-only source, add `--verify-sha256`. The source
must be visible to Windows as a logical volume. For example:

```powershell
.\kumade.exe forensic-copy -s D: -o E:\Evidence --verify-sha256
```

To read a crash-consistent VSS view, add `--create-vss-snapshot` (native elevated Windows):

```powershell
.\kumade.exe forensic-copy --create-vss-snapshot -s C: -o E:\Evidence
```

The original live volume still supplies the physical source identity for destination
checks. The receipt gains `Snapshot` provenance and states the different consistency
scope. Hashing remains opt-in for snapshots. This is a logical snapshot image: data omitted by VSS is not reconstructed,
and it is not an exact representation of the live physical media. See [VSS acquisition](vss.md).

Other options:

- `--reserve-mib <MiB>`: leave this much space free (default: 2048 MiB).
- `--create-vss-snapshot`: Take a VSS snapshot and read from that to reduce risk of corrupted data.
- `--vss-timeout <SECONDS>`: async snapshot wait (default 120; requires `--create-vss-snapshot`).
- `-q, --quiet`: suppress the banner, progress and routine results; errors remain visible.
- `-b, --background`: run without prompts and leave stdout empty. Errors and the SFTP delivery receipt (`Delivery` and `Delivery SHA256`) go to stderr. With `--sftp`, supply the password with `--sftp-password-stdin`.

The command is sequential and uses bounded buffers; it does not allocate memory
proportional to the partition size. No installed runtime, imaging helper or mount
driver is required by the command.

## Linux live boot

Boot Linux and use `lsblk -o NAME,TYPE,SIZE,TRAN,MOUNTPOINTS` to identify the source
partition and the separate external destination disk. Leave the source partition
unmounted. Mount the destination filesystem and pass its directory with `-o`.
The source may contain NTFS, BitLocker ciphertext or another filesystem. Kumade reads
the partition as bytes and does not need to mount or decrypt it.

```sh
sudo ./kumade forensic-copy -s /dev/nvme0n1p3 -o /mnt/evidence --verify-sha256
```

With that source, the run directory on the destination contains `nvme0n1p3.dd`
and `ForensicCopy.json`. Its hostname identifies the live Linux environment.
The default copies once and checks the length. With `--verify-sha256`, Kumade also
syncs the image, reopens it for buffered readback and compares its SHA-256.
`sha256sum nvme0n1p3.dd` can independently verify the image later.

Kumade opens the partition read-only and holds an exclusive block-device claim
during copying. Unmount even a read-only filesystem before starting. A hardware
write blocker can provide additional protection. The partition must be directly
identifiable through sysfs. Whole-disk sources, loop devices, LVM/device-mapper
and software RAID devices are outside the supported scope.

Use a directly mounted USB, FireWire, SD or removable disk with an ext-family,
XFS, kernel NTFS, exFAT or FAT filesystem. FAT limits each file to less than
4 GiB. FUSE mounts (including ntfs-3g), network shares and storage with
unresolved physical backing are unsupported. Kumade checks the underlying disks
before creating the output directory. In a virtual machine, those identities
come from the guest kernel. Use independent backing disks at the hypervisor.
VSS options apply to Windows only.

## Stream directly to an analyst workstation

With an updated Kumade on both ends, the collector can send a partition to an
upload-only SFTP receiver without an external drive or a temporary local image.
On the analyst's Linux workstation, start the receiver. Replace the example
address with the workstation's reachable IP:

```sh
./kumade receive-sftp --listen 192.0.2.10:2222 -o /srv/evidence --expires 8h --max-stored-gib 550 --max-uncompressed-gib 550
```

On the Linux live system, leave the source partition unmounted. Substitute the
temporary username and pinned SSH fingerprint printed by the receiver. Kumade
prompts for the password:

```sh
sudo ./kumade forensic-copy -s /dev/nvme0n1p3 --sftp 192.0.2.10 --sftp-port 2222 --sftp-user '<username>' --sftp-host-key 'SHA256:<fingerprint>'
```

On Windows, run the same command as Administrator with `-s C:` and optionally
`--create-vss-snapshot`. The sender hashes the bytes as they are read, compresses
them with gzip by default and streams them in bounded buffers. Use
`--sftp-no-compression` for an uncompressed upload. Choose a credential lifetime
long enough for the transfer. Size both receiver quotas for the partition plus
metadata. The defaults are 100 GiB stored and 1,024 GiB decoded.

After upload, compare the collector's **Delivery SHA256** with the receiver's
`ReadbackReceipt.json`. A successful receiver reports `VerifiedPartitionImage`
and records the hash of the decoded image in `PartitionImageSHA256`. To restore
the ordinary `.dd` and `ForensicCopy.json` on the workstation:

```sh
./kumade verify-delivery --incoming '<session>/incoming' --delivery '<UUID>-delivery.json' --delivery-sha256 '<collector-delivery-sha256>' --uploader-revoked --receipt ./restore-receipt.json --restore ./restored-image --max-uncompressed-gib 550
```

The protected session directory is printed by the receiver. Allow extra space
for the restored image. `ForensicCopy.json` records the sender's observations,
so its readback stays pending even after the receiver issues its own receipt.
A running sender can reconnect after a brief interruption using the built-in
receiver. Restarting either process requires a fresh acquisition. A short
source read or exhausted retries leave the run incomplete. See the
[receiver guide](SFTP-Receiver.md) for quotas and recovery details.

## Local output and verification

```text
E:\Evidence\HOST01_2026-11-20_15-23-12\
  C.dd
  ForensicCopy.json
```

GUID-only sources use `Volume.dd`. The image contains the logical volume, not an
outer MBR/GPT disk or other partitions. Volume-relative offsets start at zero in
the image; the original disk number, partition start and length are in the receipt.
Raw filesystem bytes retain their embedded timestamps, security descriptors and
other metadata; they are not reconstructed files with newly assigned metadata.

During acquisition the file is `C.dd.partial`. In both modes Kumade flushes the
image to storage, checks its length against the partition size and closes the
write handle. It publishes `C.dd` without overwriting an existing file.

| Mode | What happens before publication | Successful receipt |
|---|---|---|
| Default | One copy pass. No SHA-256 calculation or destination readback. | `Status: Copied`, `Verified: false`, `Readback: None`. Both digests are `null`. |
| `--verify-sha256` | Kumade hashes the acquired stream, reopens the saved image, checks its length again and compares its SHA-256 with the acquisition hash. | `Status: Verified`, `Verified: true`. Both digests match. |

For `--verify-sha256`, `Readback` is `Unbuffered` when Kumade can bypass the Windows
file cache. It is `Buffered` when the destination sector size does not divide
the image length, such as a 4 KiB destination with a 512-byte-sector source.

A read, write, flush, verification or finalization error stops acquisition and
returns nonzero. The partial image is retained; there is no silent bad-sector
zero filling. `ForensicCopy.json` records `Failed` and the number of bytes written
when possible. An interrupted/killed process or disconnected destination can
leave an `InProgress` receipt or prevent saving the final error. Treat anything
without the final successful receipt as incomplete until independently checked.
The receipt is not digitally signed and is not tamper-proof.

To independently check an image acquired with `--verify-sha256`:

```powershell
Get-FileHash -LiteralPath 'E:\Evidence\HOST01_<UTC>\C.dd' -Algorithm SHA256
Get-Content -Raw -LiteralPath 'E:\Evidence\HOST01_<UTC>\ForensicCopy.json' | ConvertFrom-Json
```

Compare the hash to `AcquiredSha256` and `ImageSha256`, and the file length to
`ExpectedBytes` and `BytesCopied`. The generic `kumade verify` command is for
artifact collections, not these raw-image receipts.

## Destination protection

The destination must be a different external physical disk, not merely a different
letter or partition on the source disk. On Windows, Kumade queries Windows volume extents and
storage descriptors instead of comparing path strings. It rejects:

- The same volume, including GUID/drive-letter aliases.
- Any destination extent on a source physical disk, including a second partition.
- Internal destinations not reported as removable/hotplug storage.
- Network shares, unknown disk identities and unsupported storage topology.
- Insufficient free space, capacity arithmetic overflow, and images beyond FAT32's
  single-file size limit. Use NTFS or exFAT for large images.

External detection uses Windows-reported USB, FireWire, SD/MMC, removable or
hotplug characteristics. A misreported device can be refused; hardware reporting
is not proof of where an enclosure is physically located. The reverse also
applies: an internal SATA disk on a hot-plug capable port can be reported as
hotplug and accepted, in which case the physical-disk separation check is what
still protects the source. There is no bypass flag. The actual opened output
file's volume is checked again before copying bytes.

This first implementation supports single-extent source partitions. The
destination must be a plain disk: RAID, iSCSI, Storage Spaces, file-backed and
other virtual destinations are refused because their backing storage may overlap
the source. Hardware-RAID sources are supported. iSCSI, Storage Spaces, file-backed and
other virtual sources remain refused: exported disk numbers alone cannot prove
that their backing storage is independent of the destination. Supporting them
requires resolving that backing storage, rather than assuming separate exported
numbers identify separate physical media.
It does not currently support splitting output, compression, resume or continuing
past unreadable sectors. Windows must expose the source volume through its local
volume APIs; this is not a recovery tool for unrecognized partition tables.

## Live-source consistency

Kumade opens the source for **read access only**, with sharing required for live
Windows volumes. By default it leaves the volume online and reads it without a snapshot. Windows and
applications can change a writable source while it is being imaged. The output
therefore represents the sequentially observed bytes, not necessarily a single
point-in-time filesystem state. Hash verification proves that the saved image
matches the acquired byte stream; it does not prove the live source stayed static.
For consistent evidence, use an offline/read-only source or an appropriate
write-blocking workflow. `--create-vss-snapshot` provides a crash-consistent logical snapshot instead; it does not coordinate application writers.

On Windows, the image reflects bytes exposed by the Windows logical-volume stack. Encryption
filters can affect that view; it is not a guarantee of the original encrypted
physical-disk representation, and it is not a whole-disk image.

## Receipt fields

All JSON keys use PascalCase. On Linux, `Source` and `Destination` contain the block device name, device and parent disk major:minor numbers, parent disk name, byte offset and byte length. On Windows, they include `VolumeName`,
`Extents` (`DiskNumber`, `StartingOffset`, `Length`) and `Disks` (`DiskNumber`,
`BusType`, `Removable`, `Hotplug`). `BusType` is the Windows `STORAGE_BUS_TYPE` value.

Other fields are `SchemaVersion`, `Version`, `Computer`, `StartedUtc`, `FinishedUtc`,
`Status`, `ExpectedBytes`, `BytesCopied`, `LogicalSectorSize`, `Image`,
`HashRequested`, `AcquiredSha256`, `ImageSha256`, `Readback`, `Verified`, `Consistency` and `Error`. `Image` is
relative to the run directory. `StartedUtc`/`FinishedUtc` are UTC timestamps.
`Verified` describes stored-byte integrity, not acquisition consistency or authenticity.

## Implementation references

- [Microsoft: CreateFile and raw volume handles](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)
- [Microsoft: physical disk extents of a volume](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-ioctl_volume_get_volume_disk_extents)
- [Microsoft: access to a partition's final sectors](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_allow_extended_dasd_io)

- [Linux open(2): exclusive block-device claims](https://man7.org/linux/man-pages/man2/open.2.html)
