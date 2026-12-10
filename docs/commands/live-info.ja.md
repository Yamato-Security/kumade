# `live-info`

稼働中の Windows からライブレスポンス情報を取得します。

通常のディスク上のアーティファクトは取得せずに、現在のプロセス、ネットワーク、アカウント、サービス、セキュリティ、地域設定の情報を収集します。

```powershell
.\kumade.exe live-info --list
.\kumade.exe live-info -o E:\Live-Inventory
.\kumade.exe live-info --dataset Processes --dataset TcpConnections -t jsonl -o E:\Live-Network
```

出力には新しいディレクトリを使ってください。単体で実行した場合、クエリの同時実行数は既定で 2 ワーカーです。収集に組み込んで実行する場合も、最大 2 ワーカーです。プロバイダーが失敗した場合は、空の結果を成功として扱わず、失敗として明示します。[稼働中のシステム情報](../live-info.md)と、その[自動生成のフィールドリファレンス](../collection/live-datasets.md)を参照してください。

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

    Capture live Windows response data

    Usage: kumade live-info [OPTIONS]

    Options:
      -b, --background         Run without prompts or stdout and wait for completion (errors and remote receipts go to stderr)
      -T, --threads <THREADS>  Concurrent PowerShell queries [default: 2]
          --timeout <TIMEOUT>  Deadline for each query in seconds [default: 90]
      -q, --quiet              Suppress progress
      -h, --help               Print help

    Data Sets:
          --list            List the embedded inventory data sets without querying the system
          --dataset <NAME>  Select a named data set; repeat (default: all)

    Output:
      -o, --output <DIR>     New output directory (existing directories are refused)
      -t, --format <FORMAT>  Output format [default: csv] [possible values: csv, json, jsonl]
    ```

[ヘルプのテキスト版をダウンロード](help/live-info.txt)。
