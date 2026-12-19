# `verify-delivery`

Verify an SFTP delivery locally and optionally reconstruct files.

Use the trusted receiver's files after the upload credential is revoked.
Obtain the final delivery object's name and SHA256 independently from the
collector. A new receipt is required; restoration is optional and needs extra space.

```powershell
.\kumade.exe verify-delivery --incoming D:\Evidence\SESSION\incoming `
  --delivery UUID-delivery.json --delivery-sha256 COLLECTOR_PRINTED_SHA256 `
  --receipt D:\Evidence\NewReceipt.json --uploader-revoked
```

Add `--restore D:\Evidence\RestoredCase` for a separate working copy, or use `--e01 FILE` or `--vhdx FILE` for a verified receiver-side image. On macOS and Linux, Kumade writes the image directly using its built-in libraries. See [E01 export](../SFTP-Receiver.md#export-a-verified-delivery-to-e01) and [VHDX layouts and metadata](../SFTP-Receiver.md#export-a-verified-delivery-to-vhdx). Replace
all example identifiers and paths. Do not reconstruct files over the originals.
The verifier checks stored/decoded hashes and metadata bindings; it does not
prove source authenticity or atomic acquisition.

For an [image ZIP on the receiver](../SFTP-Receiver.md#package-a-receiver-image), add `--zip` or `-Z encryption-key.pub` to the image export. The independent `--receipt` file stays in plaintext.

See [SFTP receiver verification/restoration](../SFTP-Receiver.md#independent-readback-and-restoration)
and [remote output](../SFTP.md).

## Full command help

Snapshot from `kumade 1.1.2`. Check your binary's `--help` when using a different source/release revision.

??? info "Show full help"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.1.2

    Verify an SFTP delivery locally and optionally reconstruct files

    Usage: kumade verify-delivery [OPTIONS] --incoming <INCOMING> --delivery <DELIVERY> --delivery-sha256 <SHA256> --uploader-revoked --receipt <RECEIPT>

    Options:
      -h, --help  Print help

    Delivery Verification:
          --incoming <INCOMING>       Flat incoming object directory from an SFTP delivery
          --delivery <DELIVERY>       Final UUID-delivery.json object name
          --delivery-sha256 <SHA256>  Delivery SHA256 printed by the collector (compare independently)
          --uploader-revoked          Confirm upload credentials have been revoked and existing sessions ended

    Output and Restore:
          --receipt <RECEIPT>                            New readback receipt path (will not overwrite an existing file)
          --restore <RESTORE>                            Optional new directory in which to reconstruct files (extra server disk space)
      -x, --vhdx <FILE>                                  Export the verified delivery to a new VHDX on the receiver
      -E, --e01 <FILE>                                   Export the verified delivery to a new compressed E01 segment set on the receiver
      -z, --zip                                          Package the exported VHDX or E01 set in one verified ZIP
      -Z, --zip-recipient <KEY_OR_FILE>                  Encrypt the image ZIP with a post-quantum age public key or key file (implies --zip)
          --max-uncompressed-gib <MAX_UNCOMPRESSED_GIB>  Maximum uncompressed GiB to verify, including sparse zero ranges [default: 1024]
    ```

[Download plain-text help](help/verify-delivery.txt).
