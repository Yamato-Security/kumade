# ZIP archive

Use ZIP to transfer a collection as a single file. The archive contains one hostname and UTC start-time folder. Under it, `C/`, `D/` and any other source folders sit beside the manifests and reports.

```powershell
# Create HOSTNAME_YYYY-MM-DD_HH-MM-SS.zip under E:\Evidence
.\kumade.exe collect --no-wizard --zip E:\Evidence

# Choose a filename
.\kumade.exe collect --no-wizard --zip E:\Evidence\case-017.zip
```

A bare `--zip` uses `Kumade-Results` beside the executable. Choose an external evidence destination with enough free space. Kumade refuses to replace an existing archive. Deflate compression and ZIP64 support large members, archive offsets and entry counts. Use a ZIP64-capable extractor and a destination filesystem that supports your largest file.

## Acquisition and verification

Kumade streams ordinary disk files and raw NTFS streams into the destination archive one member at a time. The separate source drive and snapshot paths remain in the manifest. Source changes, failures and missing artifacts follow the normal collection accounting. If a source read stops early, Kumade keeps the bytes from that read under `NAME.OBSERVATIONID.partial`. If the suffix would exceed a filesystem filename limit, the partial file goes under `_KumadePartial/`. Its exact location is in `RelativeOutputPath`. Kumade uses temporary destination space for one copy of that member’s compressed prefix while replacing the ZIP header. The manifest records the source error, `Failed` status, byte count and SHA-256 of the retained prefix.

Generated reports and providers that require a real file, including DumpIt, still need staging space. Budget for the staged RAM and paired paging files alongside the archive if those options are enabled. For an interrupted or failed finalization, inspect the temporary workspace path printed by Kumade. The workspace records individual disk acquisition results in `ZipPending.jsonl` ahead of the verification pass. A file ending in `.zip.partial` can lack a central directory.

Kumade reads back the archived disk payloads before sealing the manifest. It then reopens the finished ZIP, decompresses its members, and checks their sizes and SHA-256 hashes against the collection records before publishing the requested filename. A verified archive can still hold a partial collection. Check `Summary.json`, `Errors.csv` and `DiscoveryIssues.csv`.

To verify another copy after transport, extract it to a fresh directory and pass the extracted host folder to `verify`:

```powershell
Expand-Archive -LiteralPath E:\Evidence\case-017.zip -DestinationPath E:\Restored
.\kumade.exe verify E:\Restored\HOST01_2026-12-05_09-00-00
```

## Original Windows metadata

Use the UTC timestamps and file identity in `Manifest.jsonl` or `Manifest.csv` for source observations. On Windows, `NTFS-Metadata.jsonl` and `NTFS-Metadata.csv` record available additional source metadata and capture limitations. Discovered named streams have separate members under `_KumadeStreams/`. An extractor creates ordinary files and applies its own timestamp and permission handling. ZIP modification timestamps have limited precision.

Use the collected `$MFT` to examine original NTFS timestamp attributes when available. Choose [VHDX](../vhdx-output.md) or [E01](../e01-output.md) to inspect captured metadata and named streams on a reconstructed NTFS volume.
