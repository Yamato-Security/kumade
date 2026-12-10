# `forensic-copy`

Windows または Linux で、パーティションのビット単位のイメージを作成します。

このコマンドは、アーティファクトの収集とは別の機能です。物理ディスク全体でも、カタログに定義されたファイルだけでもなく、論理パーティションのイメージと記録ファイルを書き出します。保存先には別の外部物理ディスクを使うか、`--sftp` で直接転送してください。

```powershell
.\kumade.exe forensic-copy -s C: -o E:\Evidence
.\kumade.exe forensic-copy -s C: --create-vss-snapshot -o E:\Evidence
.\kumade.exe forensic-copy -s D: -o E:\Evidence --verify-sha256
```

Linux のライブ環境から起動した場合は、外部の保存先をマウントし、収集元のパーティションはマウントせずに実行します。

```sh
sudo ./kumade forensic-copy -s /dev/nvme0n1p3 -o /mnt/evidence --verify-sha256
```

SFTP では常にイメージのハッシュを計算し、信頼できる受信サーバーが検証します。[直接転送と復元](../forensic-copy.md#stream-directly-to-an-analyst-workstation)を参照してください。

ローカルへの出力では、既定で 1 回だけコピーし、保存したイメージの長さを確認します。読み取り専用の収集元では、`--verify-sha256` を付けると、取得したデータの SHA-256 を、保存したイメージを別途読み戻した結果と照合します。どちらのモードでも、稼働中のボリュームはコピー中に変化する可能性があります。[パーティションのイメージ取得](../forensic-copy.md)を参照してください。

## コマンドヘルプ全文 { #full-command-help }

`kumade 1.0.0` 時点のスナップショットです。別のソースやリリースのリビジョンを使う場合は、お使いのバイナリの `--help` を確認してください。

??? info "Windows のヘルプを表示"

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

[Windows 版のヘルプ](help/forensic-copy.txt) · [Linux 版（オフライン収集）のヘルプ](help/forensic-copy-linux.txt)。
