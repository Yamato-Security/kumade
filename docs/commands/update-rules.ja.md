# `update-rules`

圧縮された YARA Forge のルールパッケージをダウンロード・更新します。

バージョン付きの Core、Extended、Full のいずれかの ZIP を 1 つダウンロードし、リリースアセットの SHA-256 と、ルールをコンパイルできることを確認してから保存します。内容の異なるファイルが既にある場合は、保存を拒否します。

```powershell
.\kumade.exe update-rules --ruleset core
.\kumade.exe update-rules --ruleset extended
.\kumade.exe update-rules --ruleset full
```

コマンドが表示した ZIP のパスを、`scan-processes --rules <ZIP>` または `collect --scan-processes --yara-rules <ZIP>` に指定してください。`-o` を指定しない場合は、サブディレクトリを作らずに、実行ファイルと同じ場所へダウンロードします。更新しても、実行ファイルに組み込まれたルールは書き換わりません。[圧縮ルール・オフラインルール](../yara-process-scan.md#compressedoffline-rule-inputs-and-updates)を参照してください。

同じ ZIP は [`scan-files --rules <ZIP>`](scan-files.md) と `collect --scan-files --yara-rules <ZIP>` でもオフラインで利用できます。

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

    Download or update a compressed YARA Forge rule package

    Usage: kumade update-rules [OPTIONS]

    Options:
          --ruleset <RULESET>              YARA Forge ruleset to download [default: core] [possible values: core, extended, full]
          --rules-release <RULES_RELEASE>  Forge release tag YYYYMMDD or latest [default: latest]
      -o, --output <DIR>                   Destination for versioned ZIP files (default: same directory as this executable)
      -q, --quiet                          Suppress routine messages
      -h, --help                           Print help
    ```

[ヘルプのテキスト版をダウンロード](help/update-rules.txt)。
