# `list-artifacts`

対応している DFIR アーティファクトを一覧表示します。

収集対象を絞り込む前に、内蔵のカタログを確認できます。表示されるのは取得の定義であり、コンピューター上で一致するすべてのファイルではありません。

```powershell
.\kumade.exe list-artifacts --builtin
.\kumade.exe list-artifacts --catalog .\custom-catalogue.yaml
```

独自の定義を使う場合は、`--catalog` で明示的に指定してください。Kumade は、実行ファイルと同じ場所にあるカタログを暗黙に読み込むことはありません。[自動生成のアーティファクト一覧](../collection/catalogue.md)を参照してください。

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

    List supported DFIR artifacts

    Usage: kumade list-artifacts [OPTIONS]

    Options:
          --builtin            Show the embedded acquisition catalog
          --catalog <CATALOG>  Load an acquisition catalog from this file
      -h, --help               Print help
    ```

[ヘルプのテキスト版をダウンロード](help/list-artifacts.txt)。
