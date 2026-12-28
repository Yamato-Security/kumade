# Common use cases { #common-use-cases }

Run the live Windows examples in an elevated PowerShell with the native Kumade binary. Here, `E:` is an external evidence drive and `E:\Evidence` is an existing directory. Substitute your own paths. For direct disk-image input, use a build that lists `--image` in `collect -h`. [Build from source](build.md) if your binary predates that option.

[Short option reference and examples](#short-options)

## 1. Collect Windows artifacts to a USB drive { #usb }

**With the wizard.** Choose a directory or an NTFS VHDX. Run one of these commands. At the RAM prompt, choose **No** for disk artifacts and live inventory, or **Yes** to capture physical memory first. For RAM, place the supported DumpIt toolkit under `tools/DumpIt/` beside Kumade so the wizard can offer it.

```powershell
.\kumade.exe collect -o E:\Evidence
```

```powershell
.\kumade.exe collect --vhdx E:\Evidence
```

**Without the wizard.** Choose one row. Directory output creates a case folder named after the host and UTC start time. Passing a directory to `--vhdx` uses the same naming convention for the container. A triage VHDX contains the selected evidence files. For every sector of a partition, use the next workflow.

| USB output | Capture RAM | PowerShell command |
|---|---|---|
| Directory | No | `.\kumade.exe collect -w -o E:\Evidence` |
| Directory | Yes | `.\kumade.exe collect -w -m --dumpit E:\Tools\Comae-Toolkit -o E:\Evidence` |
| [Encrypted ZIP](../output/zip.md#post-quantum-encryption) | No | `.\kumade.exe collect -w --zip E:\Evidence -Z .\encryption-key.pub` |
| [Encrypted VHDX ZIP](../output/zip.md#packaging-images) | No | `.\kumade.exe collect -w --vhdx E:\Evidence -Z .\encryption-key.pub` |
| [ZIP containing all E01 segments](../output/zip.md#packaging-images) | No | `.\kumade.exe collect -w --e01 E:\Evidence --zip` |
| [ZIP split into 1 GiB files](../output/zip.md#split-archives) | No | `.\kumade.exe collect -w --zip E:\Evidence --zip-split-mib 1024` |
| VHDX | No | `.\kumade.exe collect -w --vhdx E:\Evidence` |
| VHDX | Yes | `.\kumade.exe collect -w -m --dumpit E:\Tools\Comae-Toolkit --vhdx E:\Evidence` |

With `-m`, Kumade also attempts to capture active pagefiles and the Windows swapfile while DumpIt runs. Allow space for these as well as RAM. [RAM acquisition](../memory-acquisition.md) · [VHDX output](../vhdx-output.md)

**For encrypted ZIPs**, run [`create-encryption-keys`](../commands/create-encryption-keys.md) on the analyst workstation. Copy only `encryption-key.pub` to the USB drive. After collection, return to the analyst workstation and run [`decrypt`](../commands/decrypt.md) with `private-encryption-key`. [See all three commands](../output/zip.md#post-quantum-encryption).

**Preview filters and save a report.** The first command previews every compatible definition except those tagged `Sensitive`, `PotentiallyMalicious` or `Large`. Check the plan before using the second command. These [filters](../collection/policy.md) apply to disk artifacts. Live inventory can still contain private data. Keep the separate, unencrypted [HTML report](../output/html-summary.md) in a protected location and give it a new name for each run.

```powershell
.\kumade.exe collect-test -A --exclude-sensitivity Sensitive,PotentiallyMalicious,Large -o E:\Plans\HOST01
.\kumade.exe collect -w -A --exclude-sensitivity Sensitive,PotentiallyMalicious,Large --zip E:\Evidence --html-summary E:\Evidence\HOST01.html
```

## 2. Image a partition over SFTP as DD or E01 { #partition-over-sftp }

**On the analyst’s 64-bit Linux or macOS receiver**, start the listener on its reachable IP. Put the receiver binary on your PATH and use an existing, protected evidence directory. Set the credential lifetime for the expected transfer time. The default limits are 100 GiB stored after compression and 1,024 GiB at full uncompressed size during verification, per source. For a 512 GiB partition, the example allows 550 GiB for each so the upload can finish even if the data compresses poorly. You can omit either option when its default is sufficient.

```sh
kumade receive-sftp --listen 192.0.2.10:2222 -o /srv/evidence --expires 8h --max-stored-gib 550 --max-uncompressed-gib 550
```

**On the Windows source**, replace the example IP, username and pinned host-key fingerprint with the values supplied by the receiver operator. Enter the temporary password at the hidden prompt. This streams all sectors of `C:` without creating an image file on the source. A live partition can change during the read. Add `--create-vss-snapshot` if the acquisition should use a new Windows shadow copy.

```powershell
.\kumade.exe forensic-copy -s C: --sftp 192.0.2.10 --sftp-port 2222 --sftp-user 'RECEIVER_USERNAME' --sftp-host-key 'SHA256:RECEIVER_FINGERPRINT'
```

**Back on the receiver**, wait for upload credentials to be revoked and readback to finish. Set these variables using the receiver’s actual incoming directory and the collector’s **Delivery** object name and **Delivery SHA256**. The acquisition hash is a separate value. Run the export from a writable case directory outside the incoming directory.

```sh
incoming='/srv/evidence/RECEIVER_SESSION/incoming'
delivery='UUID-delivery.json'
digest='COLLECTOR_DELIVERY_SHA256'
```

For a **raw DD**, restore into a new directory. A Windows drive-letter source such as `C:` produces `C.dd` and `ForensicCopy.json`.

```sh
kumade verify-delivery --incoming "$incoming" --delivery "$delivery" --delivery-sha256 "$digest" --uploader-revoked --receipt ./dd-receipt.json --restore ./restored --max-uncompressed-gib 550
```

For a **compressed E01**, export the same delivery directly on the receiver. Kumade reopens the segment set and checks its decoded media SHA-256 against the acquisition hash. Keep all segments together. Either export can be run against the same upload. Allow receiver space for working files and final output. [Partition imaging](../forensic-copy.md) · [Receiver and readback](../SFTP-Receiver.md)

```sh
kumade verify-delivery --incoming "$incoming" --delivery "$delivery" --delivery-sha256 "$digest" --uploader-revoked --receipt ./e01-receipt.json --e01 ./HOST01-C.E01 --max-uncompressed-gib 550
```

## 3. Upload triage evidence to S3 from a script { #background-s3 }

Set `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN` in the collector’s environment using temporary STS credentials. Use your bucket, case prefix and bucket region. The default hybrid mode needs a protected, writable workspace on a separate evidence volume. Keep the stderr log alongside the case for the phase URIs, verification hashes and errors.

```powershell
.\kumade.exe collect --background --s3 s3://example-ir-evidence/cases/IR-042/ --s3-region ap-northeast-1 --s3-hybrid-dir E:\Evidence 2> E:\Evidence\IR-042-s3-stderr.txt
$LASTEXITCODE
```

`--background` suppresses prompts and stdout and enables [low priority](../collection-wizard.md#low-priority) with up to two acquisition workers. The calling script waits for completion. Exit code `0` means complete, `3` means partial and `2` means an error. Use a fresh stderr filename per run and retain the recovery workspace until verification. [S3 setup, recovery and verification](../S3.md)

## 4. Update YARA rules and scan only running processes { #yara-only }

Download the latest Core pack on a connected workstation. For a wider ruleset choose `extended` or `full`. On the Windows host, give the scanner the exact ZIP path printed by the updater. You can carry that ZIP on USB for an offline scan. Use a new output directory.

```powershell
.\kumade.exe update-rules --ruleset core -o E:\Rules
```

```powershell
$rules = Read-Host 'Path to the downloaded rules ZIP on this host'
.\kumade.exe scan-processes --rules "$rules" -o E:\Evidence\HOST01-YARA
```

Review `YaraDetections.csv` for matches and `YaraProcesses.csv` for coverage, including processes that could only be partially scanned. If you also want the normal artifact collection, add `-p --yara-rules` and the ZIP path to `collect`. [Process scanning](../yara-process-scan.md)

For a [file scan](../commands/scan-files.md), use the same ZIP. The first command reports hits from one directory. The second preserves hits across the selected volumes with the usual collection.

```powershell
.\kumade.exe scan-files -d C:\Users\Public --rules "$rules" -o E:\Evidence\HOST01-Files
.\kumade.exe collect -w --scan-files --yara-rules "$rules" -o E:\Evidence
```

## 5. Capture only live-response inventory { #live-only }

For a snapshot of live state, including processes, network connections, DNS cache and accounts, run the standalone inventory command. It writes CSV tables into a new directory. Normal live `collect` runs already include this inventory by default.

```powershell
.\kumade.exe live-info -o E:\Evidence\HOST01-LiveInfo -t csv
```

For a smaller, network-focused capture, select just the process and TCP connection tables. [Live inventory and datasets](../live-info.md)

```powershell
.\kumade.exe live-info --dataset Processes --dataset TcpConnections -t jsonl -o E:\Evidence\HOST01-Network
```

## 6. Extract triage artifacts from a DD or E01 image { #offline-images }

On the analyst machine, choose the input format below. Kumade reads the NTFS volumes in the image read-only and copies matching artifacts to the output. There is no need to mount the source or convert E01 to raw. Supply the original host name if known.

```powershell
.\kumade.exe collect -w --image D:\Images\HOST01.dd --computer HOST01 -o E:\Evidence
```

```powershell
.\kumade.exe collect -w --image D:\Images\HOST01.E01 --computer HOST01 -o E:\Evidence
```

For segmented E01, select the first `.E01` and keep the remaining segments beside it with their original names. Raw input accepts a single DD file. BitLocker volumes must be decrypted first. Check `Kumade/Manifest.csv` and `Kumade/Errors.csv` in the reported collection directory. On Linux and macOS, use `./kumade` and native paths with the same options. [Offline images and supported filesystems](../collection/offline.md)

## Short option reference { #short-options }

Short options are case-sensitive. The long forms still work. Run `kumade <COMMAND> -h` to see the options available for that command on your platform.

For example, select Windows event logs and Prefetch, skip live inventory and persistence hunting, then preview the plan as CSV before saving the evidence to a ZIP archive.

```powershell
.\kumade.exe collect-test -D C: -a windows.eventlogs -a windows.prefetch -L -P -t csv -o E:\Plans\HOST01
.\kumade.exe collect -w -D C: -a windows.eventlogs -a windows.prefetch -L -P -z E:\Evidence
```

**Check the case of `-x` and `-X`.** Lowercase `-x` selects VHDX output. Uppercase `-X` allows writing to a source volume. Prefer a separate volume to avoid overwriting recoverable evidence.

| Task | Short and long forms | Commands |
|---|---|---|
| Choose a drive | `-D`, `--volume` | `collect`, `collect-test`, `list-vss`, `scan-files`, `hunt-persistence`, `sigma-scan` |
| Read a mounted directory | `-d`, `--source` | `collect`, `collect-test`, `hunt-persistence`, `sigma-scan` |
| Read a disk image | `-i`, `--image` | `collect`, `collect-test`, `hunt-persistence`, `sigma-scan` |
| Name the offline host | `-c`, `--computer` | `collect`, `collect-test`, `hunt-persistence`, `scan-files`, `sigma-scan` |
| Load a catalog | `-C`, `--catalog` | `collect`, `collect-test`, `list-artifacts` |
| Select artifact families (repeatable) | `-a`, `--artifact` | `collect`, `collect-test` |
| Select all compatible catalog definitions across all tags | `-A`, `--all-artifacts` | `collect`, `collect-test` |
| Skip the collection wizard | `-w`, `--no-wizard` | `collect` |
| Include DPAPI keys and saved credentials (off by default) | `-k`, `--dpapi` | `collect`, `collect-test` |
| Skip live inventory | `-L`, `--no-live-info` | `collect`, `collect-test` |
| Skip persistence hunting and its associated files | `-P`, `--no-persistence-files` | `collect`, `collect-test` |
| Allow same-volume output | `-X`, `--allow-same-volume-output` | `collect`, `collect-test`, `scan-files`, `hunt-persistence` |
| Set the plan format | `-t`, `--plan-format` | `collect-test` |
| [Save an HTML summary](../output/html-summary.md) | `-H`, `--html-summary` | `collect` |
| Write a ZIP archive | `-z`, `--zip` | `collect`, `verify-delivery` |
| Encrypt a ZIP for an age public key | `-Z`, `--zip-recipient` | `collect`, `verify-delivery` |
| Write a VHDX or E01 | `-x`, `--vhdx`<br>`-E`, `--e01` | `collect`, `verify-delivery` |
| Capture RAM with DumpIt | `-m`, `--memory` | `collect`, `collect-test` |
| Compress RAM (requires `-m`) | `-M`, `--memory-compress` | `collect`, `collect-test` |
| Read from a new snapshot | `-S`, `--create-vss-snapshot` | `collect`, `forensic-copy` |
| List snapshots on all volumes | `-a`, `--all` | `list-vss` |
| Include historical snapshots | `-s`, `--vss-snapshots` | `collect`, `collect-test` |
| Scan running processes with YARA | `-p`, `--scan-processes` | `collect`, `collect-test` |
| Scan files with YARA | `-f`, `--scan-files` | `collect`, `collect-test` |
| Skip the YARA file scan prompt | `-Y`, `--no-yara-file-scan` | `collect`, `collect-test` |
| Collect high-entropy PE candidates | `-e`, `--high-entropy` | `collect`, `collect-test` |
| Check executable signatures | `-u`, `--unsigned-pe` | `collect`, `collect-test` |
| Use local YARA rules or a Forge package | `-r`, `--yara-rules`<br>`-R`, `--yara-ruleset` | `collect`, `collect-test` |
| Use local rules | `-r`, `--rules` | `scan-files`, `scan-processes`, `sigma-scan` |
| Select a Forge package | `-R`, `--ruleset` | `scan-files`, `scan-processes`, `update-rules` |
| Select a process (repeatable) | `-p`, `--pid` | `scan-processes` |
| Read IIS or HTTPERR logs | `-l`, `--logs` | `sigma-scan` |
| Set the results format | `-t`, `--format` | `sigma-scan`, `hunt-persistence`, `scan-files`, `scan-processes`, `live-info`, `list-vss` |
| List or select datasets | `-l`, `--list`<br>`-d`, `--dataset` | `live-info` |
| Set the SFTP listener address | `-l`, `--listen` | `receive-sftp` |
| Set the SFTP server | `-F`, `--sftp` | `collect`, `forensic-copy` |
| Specify the S3 URI | `-B`, `--s3` | `collect`, `resume-s3`, `verify-s3` |
