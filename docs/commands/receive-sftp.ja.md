# `receive-sftp`

アップロード専用の一時 SFTP アカウントで証拠を受信します。

1 台の収集端末から受信する場合はリスナーを 1 つ起動し、複数のコンピューターから受信する場合は `--collectors N` を追加します。収集元ごとに、アップロード専用の一時的な認証情報、個別の保存領域、独立した読み戻し検証が割り当てられます。受信サーバーは、すべての収集元で共通のホストキーのフィンガープリントを 1 つ表示します。

```powershell
.\kumade.exe receive-sftp --listen 0.0.0.0:2222 --allow-ip 192.0.2.20 --output D:\Evidence --expires 2h
```

例の接続元アドレスは、収集端末の実際のアドレスに置き換えてください。パスワードは 1 回だけ表示されます。共有するログには残さないでください。表示されたホストキーを、収集端末側で固定（ピン留め）してください。既定の待ち受けアドレスはループバックです。リモートから収集する場合は、インターフェースを明示的に指定する必要があります。

受信サーバーは、Linux でソースからビルドすることもできます。容量制限、有効期限、受領記録、復旧については、[受信サーバーのガイド](../SFTP-Receiver.md)の手順に従ってください。ネットワークが途切れた後に自動で再接続させるには、収集端末と受信サーバーの両方を実行したままにしてください。

## コマンドヘルプ全文 { #full-command-help }

`kumade 1.0.0` 時点のスナップショットです。別のソースやリリースのリビジョンを使う場合は、お使いのバイナリの `--help` を確認してください。

??? info "ヘルプ全文を表示"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.0.0

    Receive evidence through a temporary upload-only SFTP account

    Usage: kumade receive-sftp [OPTIONS] --output <OUTPUT>

    Options:
      -h, --help  Print help

    Listener and Access:
          --listen <LISTEN>                    Bind address (explicitly select a network interface for remote collection) [default: 127.0.0.1:2222]
          --collectors <COUNT>                 Number of independent collectors to issue temporary credentials to [default: 1]
          --expires <EXPIRES>                  Credential lifetime: seconds, or a suffix s/m/h (maximum: 7 days) [default: 2h]
          --allow-ip <ALLOW_IPS>               Accept connections only from these exact IP addresses; repeat
          --max-connections <MAX_CONNECTIONS>  Maximum simultaneous SSH connections (authenticated or not) [default: 8]

    Storage and Limits:
      -o, --output <OUTPUT>                              Evidence parent; creates a new protected session directory
          --reserve-mib <RESERVE_MIB>                    Keep this much free disk space in MiB [default: 2048]
          --max-stored-gib <MAX_STORED_GIB>              Maximum GiB stored per source, measured after any upload compression [default: 100]
          --max-uncompressed-gib <MAX_UNCOMPRESSED_GIB>  Maximum uncompressed GiB to verify per source [default: 1024]
          --max-upload-objects <MAX_UPLOAD_OBJECTS>      Maximum upload objects per source, including journals and probes [default: 100000]
    ```

[ヘルプのテキスト版をダウンロード](help/receive-sftp.txt)。
