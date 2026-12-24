# Install Kumade

## Download a release package

The download examples use **Kumade v1.2.0 — Winter Release**. This guide also covers features in development builds.
Look for the matching version on the [GitHub Releases page](https://github.com/Yamato-Security/kumade/releases). For builds awaiting publication, download the artifact for your platform from a successful [Release packages run](https://github.com/Yamato-Security/kumade/actions/workflows/release.yml) and check the version with `kumade --version`.

**Upgrading from v1.2.0?** In that release, `-H` selected historical VSS snapshots. In this build, `-H` writes the HTML report and `-s` selects snapshots. Use `--vss-snapshots` in existing scripts. Check `kumade collect --help` for `--html-summary` before using it.

| Computer | Package name |
|---|---|
| 64-bit Intel/AMD Windows | `win-x64` |
| 64-bit Windows 7 SP1, 8.1, Server 2008 R2 and 2012 R2 | `win-x64-legacy` |
| ARM64 Windows | `win-aarch64` |
| 32-bit Windows | `win-x86` |
| 32-bit Windows 7 SP1 and 8.1 | `win-x86-legacy` |
| 64-bit Intel/AMD Linux | `linux-x64-musl` |
| ARM64 Linux | `linux-aarch64-musl` |
| Apple Silicon Mac | `macos-aarch64` |
| Intel Mac | `macos-x64` |

Each platform has a standalone executable (`.exe` on Windows) and a ZIP containing only that executable.
`LICENSES.txt` is a separate release asset. Choose the architecture of the computer that will run Kumade.
The `win-x64`, `win-aarch64` and `win-x86` packages need Windows 10 or Windows Server 2016 and later.
Native 32-bit live acquisition requires further testing even when a package builds successfully.

Optional: check the downloaded file against its entry in `SHA256SUMS.txt`:

```powershell
Get-FileHash .\kumade-1.2.0-win-x64.exe -Algorithm SHA256
```

Rename your executable to `kumade.exe` for the examples in this site.
No Python or .NET runtime installation is required for the collector itself.
The optional RAM provider is separate; follow [RAM setup](../memory-acquisition.md).

### Older Windows versions

Use `win-x64-legacy` on 64-bit Windows 7. On our test VM, the x86 build running under WOW64 missed the native Windows event logs, registry hives and scheduled tasks. Process memory scanning and VSS also require the native build. See [what worked on Windows 7](../testing.md#windows-7-live-validation) before planning a remote collection.

If PowerShell lacks `Get-FileHash`, compare the SHA-256 printed by this command with the matching entry in `SHA256SUMS.txt` before running the collector.

```powershell
certutil.exe -hashfile .\kumade-1.2.0-win-x64-legacy.exe SHA256
```

Rust's standard Windows targets require Windows 10, so Kumade builds the `win-x64-legacy` and `win-x86-legacy` packages from the same source with Rust's Windows 7 targets. The supported targets are Windows 7 SP1, Windows 8.1, Windows Server 2008 R2 and Windows Server 2012 R2. Windows refuses to start a program that imports a missing function, so the release build fails if either executable imports a Windows function that hasn't been reviewed for Windows 7.

- VHDX and E01 output need Windows 8 or Windows Server 2012. On Windows 7 and Server 2008 R2, Kumade stops before collecting anything if you choose them. Use directory, ZIP, SFTP or S3 output instead.
- Live inventory needs Windows PowerShell 3.0 or later. Windows 8.1 and Server 2012 R2 include 4.0. On the original PowerShell 2.0, use `-L` (`--no-live-info`) with `collect` to skip those queries. Leave the evidence host's software unchanged.
- Legacy builds check the PowerShell version once per collection using the deadline set by `collect --live-info-timeout` or `live-info --timeout`. If PowerShell is too old or the check fails, Kumade skips the queries and records the reason for each dataset in `LiveInfo/Manifest.csv`. The `collect` command continues collecting disk evidence.
- If the destination is an SMB share on the same computer, Kumade compares the source and destination volumes. By default, it stops before writing if it cannot confirm they are separate. Choose a different drive by its drive letter or use a share on another computer.
- Even with a newer PowerShell, the network, SMB, scheduled task, storage, firewall and Defender datasets use cmdlets from Windows 8 and Windows Server 2012 or later. Kumade reports them as unsupported where the cmdlets are missing.
- Both legacy packages also pass the automated tests on Windows Server 2025. Live testing on 32-bit Windows, Windows 8.1, Server 2008 R2 and Server 2012 R2 remains outstanding.
- Windows Vista and earlier aren't supported.

### Linux packages

The Linux executables are statically linked with musl, so they run on any
distribution without installing libraries. Use them to
[collect from an E01, a DD image or a mounted Windows volume](../collection/offline.md), to [image an unmounted partition](../forensic-copy.md#linux-live-boot), to verify a
collection, and for the [SFTP receiver](../commands/receive-sftp.md) and S3
verification. Live Windows acquisition, raw NTFS access to a live Windows volume, VSS and direct collection into VHDX/E01 require Windows. A Linux receiver can [export a verified SFTP delivery to VHDX](../SFTP-Receiver.md#export-a-verified-delivery-to-vhdx) or [E01](../SFTP-Receiver.md#export-a-verified-delivery-to-e01).

```sh
sha256sum kumade-1.2.0-linux-x64-musl
chmod +x kumade-1.2.0-linux-x64-musl
mv kumade-1.2.0-linux-x64-musl kumade
./kumade --version
```

### macOS packages

Download the ZIP for your Mac and extract it to keep the executable permission.
For example, on Apple Silicon:

```sh
unzip kumade-1.2.0-macos-aarch64.zip
./kumade-1.2.0-macos-aarch64 --version
```

For a standalone download, run `chmod +x` on the executable first. To check its
hash against `SHA256SUMS.txt`, use `shasum -a 256 <filename>`. A Mac can
[receive and verify SFTP evidence](../SFTP-Receiver.md) or
[collect from an E01, a DD image or a mounted Windows volume](../collection/offline.md).

## Check the binary before collecting

Open PowerShell as Administrator for live/raw acquisition:

```powershell
.\kumade.exe --version
.\kumade.exe check-support
.\kumade.exe collect --help
```

Continue with [your first collection](first-collection.md).
