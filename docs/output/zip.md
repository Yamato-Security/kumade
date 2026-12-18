# ZIP archive

Use ZIP to transfer a collection as a single file. The archive contains one hostname and UTC start-time folder. Under it, `C/`, `D/` and any other source folders sit beside the manifests and reports.

```powershell
# Create HOSTNAME_YYYY-MM-DD_HH-MM-SS.zip under E:\Evidence
.\kumade.exe collect --no-wizard --zip E:\Evidence

# Choose a filename
.\kumade.exe collect --no-wizard --zip E:\Evidence\case-017.zip
```

A bare `--zip` uses `Kumade-Results` beside the executable. Choose an external evidence destination with enough free space. Kumade refuses to replace an existing archive. Deflate compression and ZIP64 support large members, archive offsets and entry counts. Use a ZIP64-capable extractor and a destination filesystem that supports your largest file.

## Post-quantum encryption

Use `-Z` or `--zip-recipient` with `--zip` to encrypt the entire archive, including its filenames, manifests and reports. Kumade accepts one hybrid ML-KEM-768 + X25519 public key. The default ZIP is unencrypted.

**1. Prepare the key on the analyst workstation.** Install [age](https://github.com/FiloSottile/age) 1.4 or later. Create a key pair in a protected directory and export the public key.

```powershell
age-keygen -pq -o analyst.key
age-keygen -y -o analyst.pub analyst.key
```

Keep `analyst.key` and a protected backup on the analyst side. **Copy only `analyst.pub` to the collection kit.** Anyone with that public key can encrypt a file for you. Keep the kit trusted and confirm the recipient with a trial collection before deployment. Losing the private key means losing access to the evidence.

**2. Collect on the endpoint.** Kumade handles encryption internally. It needs no password, private key or additional executable.

```powershell
.\kumade.exe collect -w --zip E:\Evidence\case-017.zip -Z .\analyst.pub
```

The result is `case-017.zip.age`. You can also specify that exact filename or a directory. The outer filename and file size remain visible. Use a neutral filename if the hostname and collection time are sensitive.

The recipient can be an `age1pq1…` public key or a UTF-8 file of up to 8 KiB containing one public key. Blank lines and comments beginning with `#` are allowed. A missing file, a private key or a classic X25519 recipient stops an unattended run. The displayed SHA-256 fingerprint covers the public key text without a trailing newline. The [collection wizard](../collection-wizard.md) also offers encryption. A [custom shortcut](../commands/custom-collector.md) stores the public key itself.

**3. Decrypt on the analyst workstation.** Use a protected working directory. Check that `age-inspect` reports a `mlkem768x25519` recipient. Wait for decryption to succeed before extracting the ZIP. Substitute the actual host folder in the last command.

```powershell
age-inspect E:\Evidence\case-017.zip.age
age -d -i .\analyst.key -o .\case-017.zip E:\Evidence\case-017.zip.age
Expand-Archive -LiteralPath .\case-017.zip -DestinationPath .\Restored
.\kumade.exe verify .\Restored\HOST01_2026-12-05_09-00-00
```

Kumade streams the ZIP into age and uses a one-time key in memory to read it back before publishing it. It never writes a complete plaintext ZIP. It stages one compressed member at a time so that partial reads can be named correctly. Above 1 MiB, the temporary member is encrypted on the destination. Allow extra space for the largest compressed member.

**Protect the workspace too.** Temporary reports, the recovery journal and files produced by tools such as DumpIt can contain plaintext. A failed run can retain these files. Use an encrypted destination and protect any separate staging volume. A `.zip.age.partial` file may be incomplete. Encryption alone does not establish who collected the evidence.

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
