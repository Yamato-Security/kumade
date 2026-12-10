# `forensic-copy`

Create a bit-for-bit image of a partition on Windows or Linux.

This is separate from artifact collection. It writes a logical partition image
and a receipt, not the physical whole disk and not only catalogue files.
Use a destination on a different external physical disk, or stream directly with `--sftp`.

```powershell
.\kumade.exe forensic-copy -s C: -o E:\Evidence
.\kumade.exe forensic-copy -s C: --create-vss-snapshot -o E:\Evidence
.\kumade.exe forensic-copy -s D: -o E:\Evidence --verify-sha256
```

From a Linux live boot, mount the external destination and leave the source partition unmounted:

```sh
sudo ./kumade forensic-copy -s /dev/nvme0n1p3 -o /mnt/evidence --verify-sha256
```

SFTP always hashes the image and the trusted receiver verifies it. See [streaming and restoration](../forensic-copy.md#stream-directly-to-an-analyst-workstation).

Local output defaults to a single copy pass and checks the saved image length.
For a read-only source, add `--verify-sha256` to compare the acquired stream's SHA-256
with an independent readback of the saved image. A live volume can change
during either mode. See [partition imaging](../forensic-copy.md).

## Full command help

Snapshot from `kumade 1.0.0`. Check your binary's `--help` when using a different source/release revision.

??? info "Show Windows help"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.0.0

    Create a bit-for-bit image of a logical Windows partition

    Usage: kumade.exe forensic-copy [OPTIONS] --source <VOLUME> <--output <DIR>|--sftp <HOST>>

    Options:
      -b, --background  Run without prompts or stdout and wait for completion (errors and remote receipts go to stderr)
      -q, --quiet       Suppress progress and routine console messages
      -h, --help        Print help

    Input:
      -s, --source <VOLUME>  Logical volume to read, for example C: or a volume GUID

    Output:
      -o, --output <DIR>               Destination directory on a different external physical drive
          --verify-sha256              Reread the saved local image and compare SHA-256 with the acquisition hash (automatic for SFTP)
          --reserve-mib <RESERVE_MIB>  Keep this much destination space free (MiB) [default: 2048]

    SFTP Upload:
          --sftp <HOST>                      Stream evidence to this SFTP host (no local payload copies)
          --sftp-user <SFTP_USER>            Temporary upload-only account name
          --sftp-host-key <SFTP_HOST_KEY>    Required pinned SSH host-key fingerprint, e.g. SHA256:... from the server administrator
          --sftp-port <SFTP_PORT>            SFTP port (default: 22)
          --sftp-directory <SFTP_DIRECTORY>  Pre-provisioned upload directory inside the server chroot (default: /incoming)
          --sftp-password-stdin              Read the password from the first stdin line instead of a hidden terminal prompt
          --sftp-timeout <SFTP_TIMEOUT>      Per-operation network deadline in seconds (default: 60)
          --sftp-retries <SFTP_RETRIES>      Maximum reconnect attempts per collection with a resume-capable receiver (default: 3)
          --sftp-no-compression              Disable gzip payload compression (sparse zero ranges will use network bandwidth)

    Volume Shadow Copies:
          --create-vss-snapshot        Create a temporary VSS snapshot and image the partition from it
          --vss-timeout <VSS_TIMEOUT>  VSS snapshot creation deadline in seconds
    ```

[Windows help](help/forensic-copy.txt) · [Linux offline help](help/forensic-copy-linux.txt).
