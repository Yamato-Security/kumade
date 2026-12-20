# `list-artifacts`

対応している DFIR アーティファクトを一覧表示します。

収集対象を絞り込む前に、内蔵のカタログを確認できます。表示されるのは取得の定義であり、コンピューター上で一致するすべてのファイルではありません。

```powershell
.\kumade.exe list-artifacts --builtin
.\kumade.exe list-artifacts --catalog .\custom-catalogue.yaml
```

独自の定義を使う場合は、`--catalog` で明示的に指定してください。Kumade は、実行ファイルと同じ場所にあるカタログを暗黙に読み込むことはありません。[自動生成のアーティファクト一覧](../collection/catalogue.md)を参照してください。

独自の収集定義で `ExcludePatterns` を指定すると、その定義に限り、ボリュームのルートからの相対パスを除外できます。たとえば `Windows/System32/config/*.evt` は、レジストリの収集対象から旧形式のイベントログを除外します。名前付きストリームの場合は、それを含むファイルのパスを照合します。他の定義では同じファイルを引き続き選択できます。

## コマンドヘルプ全文 { #full-command-help }

`kumade 1.2.0` 時点のスナップショットです。別のソースやリリースのリビジョンを使う場合は、お使いのバイナリの `--help` を確認してください。

??? info "ヘルプ全文を表示"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.2.0

    List supported DFIR artifacts

    Usage: kumade list-artifacts [OPTIONS]

    Options:
          --builtin            Show the embedded acquisition catalog
      -C, --catalog <CATALOG>  Load an acquisition catalog from this file
      -h, --help               Print help
    ```

[ヘルプのテキスト版をダウンロード](help/list-artifacts.txt)。
