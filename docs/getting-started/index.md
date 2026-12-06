# Install Kumade

## Download a release package

The [v0.1.0 release](https://github.com/Yamato-Security/kumade/releases/tag/v0.1.0) provides Windows executables and `SHA256SUMS.txt`.
For Linux, open a successful [Release packages run](https://github.com/Yamato-Security/kumade/actions/workflows/release.yml) and download `package-linux-x64-musl` or `package-linux-aarch64-musl` from its **Artifacts** section.

| Computer | Package name |
|---|---|
| 64-bit Intel/AMD Windows | `win-x64` |
| ARM64 Windows | `win-aarch64` |
| 32-bit Windows | `win-x86` |
| 64-bit Intel/AMD Linux | `linux-x64-musl` |
| ARM64 Linux | `linux-aarch64-musl` |

Each platform has a standalone executable (`.exe` on Windows) and a ZIP containing only that executable.
`LICENSES.txt` is a separate release asset. Choose the architecture of the
computer being collected; emulation is not a substitute for native acquisition.
Native 32-bit live acquisition and older Windows versions require further
qualification even when a package builds successfully.

Check the downloaded file against its entry in `SHA256SUMS.txt`:

```powershell
Get-FileHash .\kumade-0.1.0-win-x64.exe -Algorithm SHA256
```

Rename your executable to `kumade.exe` for the examples in this site.
No Python or .NET runtime installation is required for the collector itself.
The optional RAM provider is separate; follow [RAM setup](../memory-acquisition.md).

### Linux packages

The Linux executables are statically linked with musl, so they run on any
distribution without installing libraries. Use them to
[collect from a mounted Windows volume](../collection/offline.md), to [image an unmounted partition](../forensic-copy.md#linux-live-boot), to verify a
collection, and for the [SFTP receiver](../commands/receive-sftp.md) and S3
verification. Live Windows acquisition, raw NTFS artifact access, VSS and VHDX/E01 output require Windows.

```sh
sha256sum kumade-0.1.0-linux-x64-musl
chmod +x kumade-0.1.0-linux-x64-musl
mv kumade-0.1.0-linux-x64-musl kumade
./kumade --version
```

## Check the binary before collecting

Open PowerShell as Administrator for live/raw acquisition:

```powershell
.\kumade.exe --version
.\kumade.exe check-support
.\kumade.exe collect --help
```

This site describes the current `main` branch. A published release with the
same version label may predate recent features. The v0.1.0 release packages
predate S3. For S3 collection, use a Windows artifact from a matching
[Release packages run](https://github.com/Yamato-Security/kumade/actions/workflows/release.yml)
or [build the matching source](build.md). Check that `collect --help` lists `--s3`.

Continue with [your first collection](first-collection.md).
