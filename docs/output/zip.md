# ZIP archive

Use ZIP to transfer a collection as a single file. A standard file collection contains one hostname and UTC start-time folder. Under it, `C/`, `D/` and any other source folders sit beside the manifests and reports.

```powershell
# Create HOSTNAME_YYYY-MM-DD_HH-MM-SS.zip under E:\Evidence
.\kumade.exe collect --no-wizard --zip E:\Evidence

# Choose a filename
.\kumade.exe collect --no-wizard --zip E:\Evidence\case-017.zip
```

A bare `--zip` uses `Kumade-Results` beside the executable. Choose an external evidence destination with enough free space. Kumade refuses to replace an existing archive. Deflate compression and ZIP64 support large members, archive offsets and entry counts. Use a ZIP64-capable extractor and a destination filesystem that supports your largest file.

## Post-quantum encryption

Use `-Z` or `--zip-recipient` with `--zip` to encrypt the entire archive, including its filenames, manifests and reports. Kumade accepts one hybrid ML-KEM-768 + X25519 public key. The default ZIP is unencrypted.

**Protect the separate [HTML summary](html-summary.md).** `--html-summary` writes an unencrypted file outside the archive, even when `--zip-recipient` is set. Store it in a restricted location.

**1. Create the keys on the analyst workstation.** Run [`create-encryption-keys`](../commands/create-encryption-keys.md) in a trusted, encrypted working directory. Kumade handles generation, encryption and decryption without a separate installation. The format is compatible with [age](https://github.com/FiloSottile/age) 1.4.

```powershell
.\kumade.exe create-encryption-keys -o .\keys
```

The `keys` directory must be new. Kumade checks that the saved pair matches and prints the public key fingerprint. **Copy only `encryption-key.pub` to the collection kit.** Compare the fingerprint with the one shown during collection.

Keep `private-encryption-key` and a protected backup on the analyst side. The private key file is unencrypted. Anyone with a copy can decrypt your archives, and losing every copy makes recovery impossible. On Windows, choose NTFS. Kumade refuses to create keys on volumes without persistent permissions, such as exFAT.

**2. Collect on the endpoint.** Kumade handles encryption internally. It needs no password, private key or additional executable.

```powershell
.\kumade.exe collect -w --zip E:\Evidence\case-017.zip -Z .\encryption-key.pub
```

The result is `case-017.zip.age`. You can also specify that exact filename or a directory. The outer filename and file size remain visible. Use a neutral filename if the hostname and collection time are sensitive.

The recipient can be an `age1pq1…` public key or a UTF-8 file of up to 8 KiB containing one public key. Blank lines and comments beginning with `#` are allowed. A missing file, a private key or a classic X25519 recipient stops an unattended run. The displayed SHA-256 fingerprint covers the public key text without a trailing newline. The [collection wizard](../collection-wizard.md) also offers encryption. A [custom shortcut](../commands/custom-collector.md) stores the public key itself.

**3. Decrypt on the analyst workstation.** Run [`decrypt`](../commands/decrypt.md) with the path to your private key and a new plaintext ZIP filename. Keep the working directory protected. Kumade checks the authentication tags and the ZIP directory before publishing the file. It leaves the encrypted input untouched. After a successful run, extract the ZIP and substitute the actual host folder in the last command.

```powershell
.\kumade.exe decrypt -f E:\Evidence\case-017.zip.age -k .\keys\private-encryption-key -o .\case-017.zip
Expand-Archive -LiteralPath .\case-017.zip -DestinationPath .\Restored
.\kumade.exe verify .\Restored\HOST01_2026-12-05_09-00-00
```

During collection, Kumade streams the ZIP into age and uses a one-time key in memory to read it back before publication. The collector never writes a complete plaintext ZIP. For standard file collections it stages one compressed member at a time so that partial reads can be named correctly. Above 1 MiB, the temporary member is encrypted on the destination. Allow extra space for the largest compressed member.

**Protect the workspace too.** Decryption stages a plaintext ZIP in a restricted temporary directory beside the output. A crash can leave temporary data behind. Temporary reports, the recovery journal and files produced by tools such as DumpIt can contain plaintext. A failed run can retain these files. Use an encrypted destination and protect any separate staging volume. A `.zip.age.partial` file may be incomplete. Encryption alone does not establish who collected the evidence.

## Packaging images

On Windows, use an elevated shell and choose one image format. Supply the image filename or directory once. Add `--zip` (`-z`) to create a plain ZIP, or `--zip-recipient` (`-Z`) with your public key to encrypt it. With either image format, `-Z` implies `--zip`. Omit both options to keep the original image output.

```powershell
.\kumade.exe collect -w --vhdx E:\Evidence\case-017.vhdx --zip
.\kumade.exe collect -w --vhdx E:\Evidence\case-018.vhdx -Z .\encryption-key.pub
.\kumade.exe collect -w --e01 E:\Evidence\case-019.E01 --zip
.\kumade.exe collect -w --e01 E:\Evidence\case-020.E01 -Z .\encryption-key.pub
```

| Result | What you get after extraction |
|---|---|
| `case-017.vhdx.zip` | One VHDX, compressed with Deflate |
| `case-018.vhdx.zip.age` | The VHDX after decryption and extraction |
| `case-019.E01.zip` | Every E01 segment and `case-019.E01.json` |
| `case-020.E01.zip.age` | The complete segment set and its report after decryption and extraction |

The wizard and `custom-collector` ask whether to package the selected image, then whether to encrypt it. Both choices default to No. A directory destination uses the usual hostname and UTC time for the image name. The outer archive name remains visible.

**Use an NTFS drive.** Plain `--vhdx` and `--e01` output can go to an exFAT USB drive. To package the image in a ZIP, format the destination drive as NTFS. Kumade stops before collection if the drive has no persistent access controls, such as exFAT or FAT32, even for an unencrypted ZIP.

**Allow twice the space for a VHDX.** Kumade keeps the finished VHDX until the ZIP is written and verified. A VHDX ZIP therefore needs free space of at least twice the collection size, plus the `--reserve-mib` reserve. For E01, Kumade deletes its temporary NTFS disk before writing the ZIP, so the ZIP reuses that space.

**Protect the staging disk.** Use an encrypted local volume with persistent access controls, such as a BitLocker-protected NTFS drive. Kumade creates the unencrypted image in a restricted temporary directory beside the archive. A finalized image streams into age without a plaintext ZIP or an extra copy of the encrypted archive. Temporary plaintext may remain after interruption or failure. Check the path reported by Kumade before releasing the drive.

Kumade stores the already-compressed E01 segments without recompressing them. It checks each segment against the E01 writer’s SHA-256 and reads every ZIP member back before publishing the archive. Packaging preserves the original collection status, including partial results.

**Opening an image.** For encrypted output, first run the following command on the analyst computer.

```powershell
.\kumade.exe decrypt -f E:\Evidence\case-020.E01.zip.age -k .\keys\private-encryption-key -o .\case-020.zip
```

Extract the entire ZIP with a ZIP64-capable tool. Open the VHDX read-only or open the first E01 segment with the others in the same directory. For a local triage collection, run `kumade verify` on the host folder inside the mounted NTFS volume. Use the [receiver instructions](../SFTP-Receiver.md#package-a-receiver-image) for SFTP exports.

## Split archives

Add `--zip-split-mib` to save the archive as numbered files of at most that many MiB, for example to fit a FAT32 drive, an upload limit or removable media. It works with plain, encrypted and image ZIPs. With `--vhdx` or `--e01`, it implies `--zip`.

```powershell
.\kumade.exe collect -w --zip E:\Evidence\case-021.zip --zip-split-mib 1024
.\kumade.exe collect -w --zip E:\Evidence\case-022.zip -Z .\encryption-key.pub --zip-split-mib 1024
.\kumade.exe collect -w --vhdx E:\Evidence\case-023.vhdx --zip-split-mib 4095
```

| Result | Contents |
|---|---|
| `case-021.zip.001`, `case-021.zip.002`, … | One ZIP in 1,024 MiB pieces |
| `case-022.zip.age.001`, `case-022.zip.age.002`, … | One encrypted archive in 1,024 MiB pieces |
| `case-023.vhdx.zip.001`, `case-023.vhdx.zip.002`, … | One VHDX ZIP in 4,095 MiB pieces |

Every volume except the last is exactly the chosen size. Kumade writes the volumes directly and applies the same limit to temporary encrypted members and partial-read ZIPs. It verifies the whole set before publishing it and refuses to overwrite existing volumes.

**Check the destination filesystem.** On FAT32, use `4095` MiB or less per volume. RAM dumps, paging files, reports, journals and disk images can still need individual staging files larger than this limit. Image ZIPs require NTFS. When joining volumes or decrypting, choose a destination that can hold the complete ZIP as one file.

**Opening a split ZIP.** Keep all the volumes together. Open `case-021.zip.001` directly in 7-Zip. To create an ordinary ZIP for other tools, run these commands in the volume directory with a new `Joined` folder. 7-Zip follows the part numbers through `.100`, `.1000` and beyond. The second command tests the joined archive.

```powershell
7z x -tsplit -oJoined -aos case-021.zip.001
7z t Joined/case-021.zip
```

In Bash, you can also join the parts in numeric order. Set `last` to the final number shown by Kumade, without leading zeros. This example expects 103 volumes. If a part is missing, the loop stops and the incomplete output must be discarded.

```bash
last=103
(
    set -C
    for ((n=1; n<=last; n++)); do
        printf -v part 'case-021.zip.%03d' "$n"
        cat "$part" || exit 1
    done > case-021.zip
) && unzip -t case-021.zip
```

**Decrypting a split archive.** Pass the exact `.zip.age.001` file to [`decrypt`](../commands/decrypt.md). Kumade checks all numbered files in the folder for gaps, invalid numbering and inconsistent sizes. It reads the parts in order and authenticates the archive before publishing the decrypted ZIP.

```powershell
.\kumade.exe decrypt -f E:\Evidence\case-022.zip.age.001 -k .\keys\private-encryption-key -o .\case-022.zip
```

The wizard and `custom-collector` don't ask about splitting. Add `--zip-split-mib` to the command line.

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
