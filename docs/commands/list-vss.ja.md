# `list-vss`

ローカルのボリュームシャドウコピーを一覧表示します。

ローカルの VSS スナップショットを、作成や削除をせずに一覧表示します。

```powershell
.\kumade.exe list-vss -a
.\kumade.exe list-vss --volume C: -o E:\Snapshots.csv
.\kumade.exe list-vss --volume C: -t jsonl
```

Windows ネイティブのビルドを管理者として実行する必要があります。表には、ボリュームのパス、スナップショット ID、作成時刻（UTC）が表示されます。CSV／JSON／JSONL の出力では、フィールド名は PascalCase です。`-o` を付けずに `-t` を指定すると、バナーを表示せずに構造化データを標準出力に書き出します。[既存のスナップショットからの収集](../vss-existing.md)を参照してください。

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

    List local Volume Shadow Copies

    Usage: kumade list-vss [OPTIONS]

    Options:
      -a, --all              List snapshots from all local volumes
          --volume <VOLUME>  Filter by local source volume; repeat for multiple volumes
      -o, --output <FILE>    Write a fresh CSV/JSON/JSONL file (otherwise display a table)
      -t, --format <FORMAT>  Structured output format; without -o write structured rows to stdout [possible values: csv, json, jsonl]
      -q, --quiet            Hide the banner and summary
      -h, --help             Print help
    ```

[ヘルプのテキスト版をダウンロード](help/list-vss.txt)。
