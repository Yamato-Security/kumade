# `resume-s3`

保護された作業領域から、元の収集元を読み直さずに S3 への段階的なアップロードを再開します。

収集時に表示された保護された作業領域と、元の S3 の保存先を指定します。受信が確認済みのチャンクは再利用され、稼働中の収集元を読み直すことはありません。[ハイブリッド収集](../S3.md#hybrid-collection)と[全体を段階的に復旧できる収集](../S3.md#recoverable-phased-collection)を参照してください。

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

    Resume phased S3 uploads from a protected workspace without reading original sources

    Usage: kumade resume-s3 [OPTIONS] --workspace <WORKSPACE> --s3 <S3>

    Options:
          --workspace <WORKSPACE>      Protected run workspace printed by collect
          --s3 <S3>                    Original s3://BUCKET/PREFIX supplied to collect
          --s3-region <S3_REGION>      AWS region (default: AWS_REGION, AWS_DEFAULT_REGION or us-east-1)
          --s3-endpoint <S3_ENDPOINT>  Explicit S3-compatible HTTPS endpoint (HTTP allowed on loopback for testing)
      -h, --help                       Print help
    ```

[ヘルプのテキスト版をダウンロード](help/resume-s3.txt)。
