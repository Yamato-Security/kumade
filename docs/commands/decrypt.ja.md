# `decrypt`

暗号化した収集結果を分析用の端末で ZIP に復号します。

信頼できる分析用の端末で、[`create-encryption-keys`](create-encryption-keys.md) で作成した秘密鍵を使います。平文の ZIP を保存できる空き容量があり、アクセスを制限した場所を選択してください。

```powershell
.\kumade.exe decrypt -f E:\Evidence\case-017.zip.age -k .\keys\private-encryption-key -o .\case-017.zip
```

`-f` に暗号化ファイルを指定します。`-k` に指定するのは、age のハイブリッド方式の秘密鍵を 1 つ保存した**ファイルのパス**です。`-o` には新しい `.zip` ファイル名を指定します。Kumade は認証タグを検証し、ZIP のディレクトリ情報を読み取れることを確認してからファイル名を確定します。元の暗号化ファイルは変更せず、既存の出力も上書きしません。[分割アーカイブ](../output/zip.md#split-archives)の場合は、`case-017.zip.age.001` などの最初のファイルを指定します。残りのファイルは番号順に読み込みます。

出力されるのは**暗号化されていないアーカイブ**です。ファイルは自動的には展開されません。ZIP64 対応のツールを使ってアクセスを制限したディレクトリに展開し、ホストのフォルダーに対して [`verify`](verify.md) を実行します。使用例は [ZIP の暗号化](../output/zip.md#post-quantum-encryption)を参照してください。

[ZIP に格納したイメージ](../output/zip.md#packaging-images)の場合は、まず VHDX または E01 の全セグメントを展開します。イメージを読み取り専用で開いて NTFS ボリュームにアクセスしてください。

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

    Decrypt an encrypted collection to a ZIP on the analyst computer

    Usage: kumade decrypt --file <FILE> --private-key <FILE> --output <ZIP>

    Options:
      -f, --file <FILE>         Encrypted collection (.zip.age)
      -k, --private-key <FILE>  Path to the analyst's private key file (private-encryption-key)
      -o, --output <ZIP>        New plaintext ZIP to write after authentication
      -h, --help                Print help
    ```

[ヘルプのテキスト版をダウンロード](help/decrypt.txt)。
