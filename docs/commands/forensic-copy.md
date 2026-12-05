# `forensic-copy`

Create a bit-for-bit image of a logical Windows partition.

This is separate from artifact collection. It writes a logical partition image
and a receipt, not the physical whole disk and not only catalogue files.
Use a destination on a different external physical disk.

```powershell
.\kumade.exe forensic-copy -s C: -o E:\Evidence
.\kumade.exe forensic-copy -s C: --create-vss-snapshot -o E:\Evidence
.\kumade.exe forensic-copy -s D: -o E:\Evidence --hash
```

The default performs a single copy pass and checks the saved image length.
For a read-only source, add `--hash` to compare the acquired stream's SHA-256
with an independent readback of the saved image. A live volume can change
during either mode. See [partition imaging](../forensic-copy.md).

## Full command help

Snapshot from `kumade 0.1.0`. Check your binary's `--help` when using a different source/release revision.

??? info "Show full help"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 0.1.0

    Create a bit-for-bit image of a logical Windows partition

    Usage: kumade forensic-copy [OPTIONS] --source <VOLUME> --output <DIR>

    Options:
      -q, --quiet  Suppress progress and routine console messages
      -h, --help   Print help

    Input:
      -s, --source <VOLUME>  Logical volume to read, for example C: or a volume GUID

    Output:
      -o, --output <DIR>               Destination directory on a different external physical drive
          --hash                       Hash the acquired bytes with SHA-256 and verify them by reading back the saved image
          --reserve-mib <RESERVE_MIB>  Keep this much destination space free (MiB) [default: 2048]

    Volume Shadow Copies:
          --create-vss-snapshot        Create a temporary VSS snapshot and image the partition from it
          --vss-timeout <VSS_TIMEOUT>  VSS snapshot creation deadline in seconds
    ```

[Download plain-text help](help/forensic-copy.txt).
