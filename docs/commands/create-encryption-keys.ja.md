# `create-encryption-keys`

ZIP の暗号化に使う耐量子暗号の鍵ペアを作成します。

分析用の端末で、信頼できる暗号化済みの作業領域を選んで一度実行します。Kumade は ML-KEM-768 と X25519 を組み合わせた鍵ペアを端末内で作成します。別のツールやオンラインサービスは不要です。

```powershell
.\kumade.exe create-encryption-keys -o .\keys
```

`-o` には**新しいディレクトリ**を指定します。Kumade は両方のファイルを読み戻し、鍵の組み合わせが正しいことを確認してからディレクトリ名を確定します。既存のディレクトリは上書きしません。アクセス権を適切に設定できないファイルシステムでは処理を中止します。

| ファイル | 保管場所と用途 |
|---|---|
| `keys\encryption-key.pub` | 収集用のメディアにコピーする公開鍵です。SHA-256 フィンガープリントが `collect` の表示と一致することを確認してください。 |
| `keys\private-encryption-key` | 秘密鍵自体は暗号化されていません。バックアップとともに分析側で厳重に保管してください。秘密鍵を入手した人は、対応する公開鍵で暗号化した収集結果を復号できます。 |

調査対象の端末では `collect --zip` の `-Z` に公開鍵を指定します。分析用の端末に戻ったら [`decrypt`](decrypt.md) を実行します。一連の手順は [ZIP の暗号化](../output/zip.md#post-quantum-encryption)を参照してください。過去の案件を読み出す必要がある間は、古い秘密鍵も保管してください。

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

    Generate a post-quantum key pair for encrypted ZIP collections

    Usage: kumade create-encryption-keys --output <DIR>

    Options:
      -o, --output <DIR>  New protected directory for encryption-key.pub and private-encryption-key
      -h, --help          Print help
    ```

[ヘルプのテキスト版をダウンロード](help/create-encryption-keys.txt)。
