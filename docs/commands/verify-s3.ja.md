# `verify-s3`

S3 上の収集結果を転送時のハッシュで検証し、必要に応じて復元します。

読み取り用の別のロールを使い、収集時に表示された URI と SHA-256 を指定して、転送全体または個々のフェーズを検証します。ローカルの受領記録には新しいパスを指定してください。収集結果を復元するには、`--restore DIR` を追加します。[S3 の設定と検証](../S3.md)を参照してください。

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

    Verify an S3 collection against its delivery hash and optionally restore it

    Usage: kumade verify-s3 [OPTIONS] --s3 <S3> --sha256 <SHA256> --receipt <RECEIPT>

    Options:
      -h, --help  Print help

    Delivery Verification:
          --s3 <S3>          Full s3:// URI of the delivery or phase manifest printed by the collector
          --sha256 <SHA256>  SHA-256 recorded independently from the collector

    S3 Connection:
          --s3-region <S3_REGION>      AWS region (default: AWS_REGION, AWS_DEFAULT_REGION or us-east-1)
          --s3-endpoint <S3_ENDPOINT>  Explicit S3-compatible HTTPS endpoint (HTTP allowed on loopback for testing)

    Output and Restore:
          --receipt <RECEIPT>                            New local receipt file
          --restore <RESTORE>                            Optional new local directory for restored evidence
          --max-uncompressed-gib <MAX_UNCOMPRESSED_GIB>  Maximum uncompressed GiB to verify [default: 1024]
    ```

[ヘルプのテキスト版をダウンロード](help/verify-s3.txt)。
