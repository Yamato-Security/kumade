# `decrypt`

Decrypt an encrypted collection to a ZIP on the analyst computer.

Use the private key from [`create-encryption-keys`](create-encryption-keys.md) on a trusted analyst computer. Choose a protected location with room for the plaintext ZIP.

```powershell
.\kumade.exe decrypt -f E:\Evidence\case-017.zip.age -k .\keys\private-encryption-key -o .\case-017.zip
```

`-f` selects the encrypted file. `-k` takes a **file path** to one hybrid age private key. `-o` must name a new `.zip` file. Kumade checks the authentication tags and opens the ZIP directory before publishing the file. It leaves the encrypted original intact and never overwrites an existing output. For a [split archive](../output/zip.md#split-archives), pass the first volume, such as `case-017.zip.age.001`. Kumade reads the remaining volumes in order.

The result is an **unencrypted archive**. No files are extracted automatically. Use a ZIP64-capable extractor in a protected directory and run [`verify`](verify.md) on the extracted host folder. See the [encrypted ZIP walkthrough](../output/zip.md#post-quantum-encryption) for examples.

For [packaged images](../output/zip.md#packaging-images), extract the VHDX or the complete E01 set first. Open the image read-only to access the NTFS volume.

## Full command help

Snapshot from `kumade 1.3.0`. Check your binary's `--help` when using a different source/release revision.

??? info "Show full help"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.3.0

    Decrypt an encrypted collection to a ZIP on the analyst computer

    Usage: kumade decrypt --file <FILE> --private-key <FILE> --output <ZIP>

    Options:
      -f, --file <FILE>         Encrypted collection (.zip.age)
      -k, --private-key <FILE>  Path to the analyst's private key file (private-encryption-key)
      -o, --output <ZIP>        New plaintext ZIP to write after authentication
      -h, --help                Print help
    ```

[Download plain-text help](help/decrypt.txt).
