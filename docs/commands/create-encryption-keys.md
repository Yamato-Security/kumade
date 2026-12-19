# `create-encryption-keys`

Generate a post-quantum key pair for encrypted ZIP collections.

Run this once on the analyst computer in a trusted, encrypted workspace. Kumade generates a hybrid ML-KEM-768 + X25519 key pair locally. No additional tool or online service is required.

```powershell
.\kumade.exe create-encryption-keys -o .\keys
```

`-o` names a **new** directory. Kumade reads both files back and checks that the keys match before publishing the directory. It refuses to replace an existing directory or to use a filesystem without suitable access controls.

| File | Where it belongs |
|---|---|
| `keys\encryption-key.pub` | Copy this public key to the collection kit. Compare its SHA-256 fingerprint with the one printed by `collect`. |
| `keys\private-encryption-key` | Keep this unencrypted private key and a protected backup on the analyst side. Anyone with a copy can decrypt collections made with that public key. |

On the endpoint, pass the public key to `collect --zip` with `-Z`. Back on the analyst computer, run [`decrypt`](decrypt.md). See the [encrypted ZIP walkthrough](../output/zip.md#post-quantum-encryption) for the complete workflow. Keep old private keys for as long as you need to read older cases.

## Full command help

Snapshot from `kumade 1.2.0`. Check your binary's `--help` when using a different source/release revision.

??? info "Show full help"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.2.0

    Generate a post-quantum key pair for encrypted ZIP collections

    Usage: kumade create-encryption-keys --output <DIR>

    Options:
      -o, --output <DIR>  New protected directory for encryption-key.pub and private-encryption-key
      -h, --help          Print help
    ```

[Download plain-text help](help/create-encryption-keys.txt).
