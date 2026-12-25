# Locked files and raw NTFS

Windows services can hold registry hives, logs and databases open while the
computer is running. Normal file APIs may refuse those reads. For supported
NTFS sources, Kumade can fall back to read-only volume access and obtain
resident/nonresident data, named streams and sparse logical content.

## What the fallback means

The manifest records the acquisition method. Raw reads require suitable
privileges, source access and a supported stream representation. They preserve
captured bytes; they do not make an active database transaction-consistent.
Compressed, encrypted or reparse-backed raw content is rejected rather than
returned as incorrectly decoded logical bytes.

Directory discovery still matters. Raw file fallback is not a general raw walk
of every inaccessible directory. If the normal walk never discovers a file,
that is a coverage gap to inspect in the discovery report.

## Locked boot files on FAT32

On a live Windows host, run as administrator and select `--storage` or
`--software`. Kumade can read a discovered EFI system volume without assigning
it a drive letter. If Windows keeps a boot file locked, Kumade asks Windows for
the file's disk locations and reads those clusters from the same volume.
It checks the file identity, allocation map, size and timestamps again before
saving the bytes. Look for `RawFAT32` in the `Method` column of `Manifest.csv`.

This fallback covers `BCD`, `BCD.LOG`, `BCD.LOG1` and `BCD.LOG2` under `Boot`,
`EFI\Microsoft\Boot` and `EFI\Microsoft\Recovery`. It handles stores and logs up
to 64 MiB each and respects any smaller collection budget. If Windows cannot
confirm the layout, review `Errors.csv`. Kumade leaves the boot configuration
and the volume mount points unchanged. The fallback never substitutes live
data for an offline image or a shadow copy.

When a ZIP, VHDX or E01 collection includes the metadata inventory,
the `CaptureStatus` column of `NTFS-Metadata.csv` shows `FAT32Basic` for FAT32
files. The inventory includes file times, attributes and identity. FAT32
has no alternate data streams, persistent access control lists or extended
attributes to copy. Kumade checks the filesystem on the open handle before
skipping those checks.

## NTFS metadata

The catalogue includes `$MFT`, `$LogFile`, USN `$J`/`$Max`, `$Secure:$SDS`, `$Boot`
and `$Bitmap`. They are different from copying every file they describe.
A large sparse `$J` can have a much larger logical length than allocated data.
Keep original streams and manifests for parsers such as Juntei.

## Consider snapshots separately

`--create-vss-snapshot` reads selected evidence from owned crash-consistent snapshots. It can
reduce live-file inconsistencies, but it does not coordinate application writers
or acquire every older restore point. Follow [VSS acquisition](../vss.md) and
review actual results rather than assuming an atomic machine image.
