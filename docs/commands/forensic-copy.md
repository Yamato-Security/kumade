# `forensic-copy`

Image a logical partition.

This is separate from artifact collection. It writes a logical partition image
and a receipt, not the physical whole disk and not only catalogue files.
Use a destination on a different external physical disk.

```powershell
.\kumade.exe forensic-copy -s C: -o E:\Evidence
.\kumade.exe forensic-copy -s C: --create-vss-snapshot -o E:\Evidence
```

The command enforces source/destination separation, reserve checks and readback
hashing. Review [partition imaging](../forensic-copy.md) before running it;
live bytes can change and VSS remains crash-consistent.

## Full command help

Snapshot from `kumade 0.1.0`. Check your binary's `--help` when using a different source/release revision.

??? info "Show full help"

    ```text
    ┏┓┏━┓┓ ┏┓━┓┏━┓━━━┓━━━┓━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┛━━━┛┛┗┛┗┛┛ ┗┛━━━┛━━━┛
        by Yamato Security

    Version: 0.1.0

    Image a logical partition to a raw file on a different external drive

    Usage: kumade forensic-copy [OPTIONS] --source <VOLUME> --output <DIR>

    Options:
      -s, --source <VOLUME>            Logical volume to read, for example C: or a volume GUID
      -o, --output <DIR>               Destination directory on a different external physical drive
          --create-vss-snapshot        Create a temporary VSS snapshot and image the partition from it
          --vss-timeout <VSS_TIMEOUT>  VSS snapshot creation deadline in seconds
          --reserve-mib <RESERVE_MIB>  Keep this much destination space free (MiB) [default: 2048]
      -q, --quiet                      Suppress progress and routine console messages
      -h, --help                       Print help
    ```

[Download plain-text help](help/forensic-copy.txt).
