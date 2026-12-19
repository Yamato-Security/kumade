# `verify-delivery`

SFTP で転送された証拠をローカルで検証し、必要に応じてファイルを復元します。

アップロード用の認証情報を無効にした後で、信頼できる受信サーバー上のファイルを使います。最終的な転送オブジェクトの名前と SHA-256 は、収集端末から別の経路で入手してください。新しい受領記録の出力先が必要です。復元は任意で、追加の空き容量が必要です。

```powershell
.\kumade.exe verify-delivery --incoming D:\Evidence\SESSION\incoming `
  --delivery UUID-delivery.json --delivery-sha256 COLLECTOR_PRINTED_SHA256 `
  --receipt D:\Evidence\NewReceipt.json --uploader-revoked
```

別の作業用コピーを作るには、`--restore D:\Evidence\RestoredCase` を追加します。`--e01 FILE` または `--vhdx FILE` を指定すると、受信側で検証済みのイメージを作成できます。macOS と Linux のどちらでも内蔵のライブラリを使います。[E01 の書き出し](../SFTP-Receiver.md#export-a-verified-delivery-to-e01)と[VHDX のレイアウトとメタデータ](../SFTP-Receiver.md#export-a-verified-delivery-to-vhdx)を参照してください。例の識別子とパスは、すべて実際の値に置き換えてください。元のファイルを上書きする形で復元しないでください。検証では、保存されたデータとデコード後のデータのハッシュ、およびメタデータとの対応関係を確認します。収集元の真正性や、すべてを同一時点で取得したことを証明するものではありません。

[受信側でイメージを ZIP にまとめる](../SFTP-Receiver.md#package-a-receiver-image)には、イメージ出力のオプションに `--zip` または `-Z encryption-key.pub` を追加してください。`--receipt` で指定したファイルは別途平文で保存されます。

[SFTP 受信サーバーでの検証と復元](../SFTP-Receiver.md#independent-readback-and-restoration)と[リモート出力](../SFTP.md)を参照してください。

## コマンドヘルプ全文 { #full-command-help }

`kumade 1.1.2` 時点のスナップショットです。別のソースやリリースのリビジョンを使う場合は、お使いのバイナリの `--help` を確認してください。

??? info "ヘルプ全文を表示"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.1.2

    Verify an SFTP delivery locally and optionally reconstruct files

    Usage: kumade verify-delivery [OPTIONS] --incoming <INCOMING> --delivery <DELIVERY> --delivery-sha256 <SHA256> --uploader-revoked --receipt <RECEIPT>

    Options:
      -h, --help  Print help

    Delivery Verification:
          --incoming <INCOMING>       Flat incoming object directory from an SFTP delivery
          --delivery <DELIVERY>       Final UUID-delivery.json object name
          --delivery-sha256 <SHA256>  Delivery SHA256 printed by the collector (compare independently)
          --uploader-revoked          Confirm upload credentials have been revoked and existing sessions ended

    Output and Restore:
          --receipt <RECEIPT>                            New readback receipt path (will not overwrite an existing file)
          --restore <RESTORE>                            Optional new directory in which to reconstruct files (extra server disk space)
      -x, --vhdx <FILE>                                  Export the verified delivery to a new VHDX on the receiver
      -E, --e01 <FILE>                                   Export the verified delivery to a new compressed E01 segment set on the receiver
      -z, --zip                                          Package the exported VHDX or E01 set in one verified ZIP
      -Z, --zip-recipient <KEY_OR_FILE>                  Encrypt the image ZIP with a post-quantum age public key or key file (implies --zip)
          --max-uncompressed-gib <MAX_UNCOMPRESSED_GIB>  Maximum uncompressed GiB to verify, including sparse zero ranges [default: 1024]
    ```

[ヘルプのテキスト版をダウンロード](help/verify-delivery.txt)。
