# `scan-processes`

実行中の Windows プロセスを、YARA Forge またはローカルの YARA ルールでスキャンします。

適切な権限で Windows ネイティブのビルドを実行してください。これは稼働中のメモリのスキャンです。ディスク上のファイルをスキャンする機能や、オフラインで RAM イメージを解析する機能ではありません。

```powershell
.\kumade.exe scan-processes -o E:\Yara-Core
.\kumade.exe scan-processes --ruleset full --rules-release 20261122 -o E:\Yara-Full
.\kumade.exe scan-processes --rules .\local.yar --pid 1234 -t jsonl -o E:\Yara-Selected
```

同梱のルールパックが指定と一致する場合は、オフラインで読み込みます。標準のバイナリは Core をダウンロードします。結果を再現できるようにするには、リリースを固定するか、ローカルの ZIP またはルールのソースを指定してください。保護されたプロセスやアクセスできないプロセス、読み取れなかった範囲、スキャン中に終了したプロセス、タイムアウトは、結果に記録されたまま残ります。一致は調査の手がかりであり、一致しないことは安全の証明にはなりません。評価の仕組み、チャンクの境界、ルール選択の制限については、[プロセスメモリの YARA スキャン](../yara-process-scan.md)を参照してください。

YARA の検出結果には `Level`、`Score`、`Quality` と[イメージ情報](../output/html-summary.md#inspect-a-matched-image)（`Signed`、`OriginalFileName`、`Publisher`、`SHA256`、`ImpHash`）が含まれます。[重大度の判定方法](../output/html-summary.md#yara-levels)と [HTML レポートでのアラートの調べ方](../output/html-summary.md#investigate-alerts)を参照してください。

単体実行では `--ruleset` を使います。収集に組み込む場合は `--scan-processes full` でプロセスに Full を指定します。必要に応じて `--scan-files core` を追加すると、ファイルには Core が使われます。結果ファイルは収集結果と一緒にシールされます。[ルールセットの選択](../collection/policy.md#choose-yara-forge-bundles)を参照してください。

ディスク上のファイルには [`scan-files`](scan-files.md) を使います。プロセスとファイルを 1 回の収集で調べるには `collect -w -p --scan-files -o E:\Evidence` を指定します。

## コマンドヘルプ全文 { #full-command-help }

`kumade 1.3.0` 時点のスナップショットです。別のソースやリリースのリビジョンを使う場合は、お使いのバイナリの `--help` を確認してください。

??? info "ヘルプ全文を表示"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.3.0

    Scan running Windows processes with YARA Forge or local YARA rules

    Usage: kumade scan-processes [OPTIONS] --output <DIR>

    Options:
      -b, --background  Run without prompts or stdout and wait for completion (errors and remote receipts go to stderr)
      -q, --quiet       Suppress progress and routine console messages
      -h, --help        Print help

    Process Selection and Scan Limits:
      -p, --pid <PID>              Limit scanning to a PID; repeat (default: all except this collector)
      -T, --threads <THREADS>      Concurrent processes (default: 2 to limit live-system pressure) [default: 2]
          --timeout <TIMEOUT>      Deadline per process in seconds; expired scans retain partial matches [default: 60]
          --chunk-mib <CHUNK_MIB>  Memory read chunk size in MiB; patterns crossing chunks may be missed [default: 16]

    YARA Rules:
      -R, --ruleset <RULESET>              YARA Forge package (bundled selection by default, otherwise core) [default: core] [possible values: core, extended, full]
          --rules-release <RULES_RELEASE>  Forge release tag YYYYMMDD, or latest [default: latest]
      -r, --rules <PATH>                   Use a local Forge ZIP, YARA file or directory of .yar/.yara files offline

    Output:
      -o, --output <DIR>     New result directory (existing directories are refused)
      -t, --format <FORMAT>  Result table format [default: csv] [possible values: csv, jsonl]
    ```

[ヘルプのテキスト版をダウンロード](help/scan-processes.txt)。
