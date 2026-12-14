# Install Kumade

## Download a release package

These instructions are for **Kumade v1.0.0 — Official Release**.
Look for the matching version on the [GitHub Releases page](https://github.com/Yamato-Security/kumade/releases). For builds awaiting publication, download the artifact for your platform from a successful [Release packages run](https://github.com/Yamato-Security/kumade/actions/workflows/release.yml) and check the version with `kumade --version`.

| Computer | Package name |
|---|---|
| 64-bit Intel/AMD Windows | `win-x64` |
| 64-bit Windows 8.1 and Windows Server 2012 R2 | `win-x64-2012r2` |
| ARM64 Windows | `win-aarch64` |
| 32-bit Windows | `win-x86` |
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
Get-FileHash .\kumade-1.0.0-win-x64.exe -Algorithm SHA256
```

Rename your executable to `kumade.exe` for the examples in this site.
No Python or .NET runtime installation is required for the collector itself.
The optional RAM provider is separate; follow [RAM setup](../memory-acquisition.md).

### Windows 8.1 and Server 2012 R2

Rust's standard Windows targets require Windows 10, so Kumade builds the `win-x64-2012r2` package from the same source with Rust's Windows 7 target. Windows refuses to start a program that imports a missing function, so the release build fails if the executable imports a Windows function that hasn't been reviewed for Windows 8.1.

- The package is for 64-bit Windows only. There is no package for 32-bit Windows 8.1.
- Live inventory needs Windows PowerShell 3.0 or later. Windows 8.1 and Server 2012 R2 include 4.0. Kumade reports a dataset as unsupported when its cmdlets are missing, such as the Defender datasets on Server 2012 R2.
- The package passes Kumade's tests on Windows Server 2025, but it hasn't been tested on a live Windows 8.1 or Server 2012 R2 system yet.
- Windows 7 and Server 2008 R2 aren't supported. VHDX and E01 output need Windows 8, and most live inventory cmdlets need Windows 8 or Server 2012.

### Linux packages

The Linux executables are statically linked with musl, so they run on any
distribution without installing libraries. Use them to
[collect from an E01, a DD image or a mounted Windows volume](../collection/offline.md), to [image an unmounted partition](../forensic-copy.md#linux-live-boot), to verify a
collection, and for the [SFTP receiver](../commands/receive-sftp.md) and S3
verification. Live Windows acquisition, raw NTFS access to a live Windows volume, VSS and direct collection into VHDX/E01 require Windows. A Linux receiver can [export a verified SFTP delivery to VHDX](../SFTP-Receiver.md#export-a-verified-delivery-to-vhdx) or [E01](../SFTP-Receiver.md#export-a-verified-delivery-to-e01).

```sh
sha256sum kumade-1.0.0-linux-x64-musl
chmod +x kumade-1.0.0-linux-x64-musl
mv kumade-1.0.0-linux-x64-musl kumade
./kumade --version
```

### macOS packages

Download the ZIP for your Mac and extract it to keep the executable permission.
For example, on Apple Silicon:

```sh
unzip kumade-1.0.0-macos-aarch64.zip
./kumade-1.0.0-macos-aarch64 --version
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
