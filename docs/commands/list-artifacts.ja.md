# `list-artifacts`

対応している DFIR アーティファクトを一覧表示します。

収集対象を絞り込む前に、内蔵のカタログを確認できます。表示されるのは取得の定義であり、コンピューター上で一致するすべてのファイルではありません。

`ServerRoles.IIS` などの指定名、収集順、対象 OS の条件を表示します。詳しくは[収集方針](../collection/policy.md)を参照してください。

```powershell
.\kumade.exe list-artifacts --builtin
.\kumade.exe list-artifacts --catalog .\custom-catalogue.yaml
```

独自の定義を使う場合は、`--catalog` で明示的に指定してください。Kumade は、実行ファイルと同じ場所にあるカタログを暗黙に読み込むことはありません。[自動生成のアーティファクト一覧](../collection/catalogue.md)を参照してください。

分類ごとに収集項目、その項目を有効にする方法、対象の ID が表示されます。**On by default** は既定で収集する項目です。タグはデータの取り扱いの目安です。`Default` は特別な注意区分の指定がないことを表します。`Sensitive` は個人情報や機密情報、`Large` は大量のデータ、`PotentiallyMalicious` は悪意のあるファイルを含む可能性を示します。任意で追加する項目にも `Default` タグが付くことがあります。

組み込みの ID を独自のカタログで使用する場合、`Category` の値を変更しても、追加オプションが必要な定義は自動的に有効になりません。新しい ID の定義は原則として既定で有効です。既存のグループ名だけでは収集を制限できないため、`collect-test` で対象のパスを確認してください。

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
