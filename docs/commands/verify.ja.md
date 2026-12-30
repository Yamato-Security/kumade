# `verify`

ローカルにある Kumade の収集結果の整合性を検証します。

元の証拠は読まずに、保存された収集結果を読み込み、シールと集計情報を検証して、記録されたデータのハッシュと照合します。

```powershell
.\kumade.exe verify E:\Evidence\HOST01_2026-11-25_09-00-00
```

Kumade は[案件の記録](../output/verification.md#case-records)を照合し、検証に成功すると、入力されている案件 ID、担当者名、メモを表示します。

コンテナの場合は、[出力ガイド](../output/index.md)の手順に従い、読み取り専用でマウントした実行結果のディレクトリを検証します。SFTP の場合は、信頼できる受信サーバーか `verify-delivery` を使います。S3 の場合は、収集時に表示された URI と SHA-256 を指定して `verify-s3` を使います。一部だけの収集結果は、検証に成功しても一部のままです。[検証の仕組み](../output/verification.md)を参照してください。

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

    Verify the integrity of a local Kumade collection

    Usage: kumade verify <DIRECTORY>

    Arguments:
      <DIRECTORY>  Collection directory containing the manifest

    Options:
      -h, --help  Print help
    ```

[ヘルプのテキスト版をダウンロード](help/verify.txt)。
