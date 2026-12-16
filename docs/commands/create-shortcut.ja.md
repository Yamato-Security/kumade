# `create-shortcut`

収集の質問に答え、その収集を実行する Windows のショートカットを保存します。

ほかの人に実行してもらう収集を準備します。収集の質問に一度答えると、`create-shortcut` は同じ収集を質問なしで実行する Windows のショートカット（`.lnk`）を保存します。ショートカットは、USB ドライブやネットワーク共有など、Kumade のプログラムと同じフォルダーに置いてください。収集対象のコンピューターでショートカットを開き、管理者権限の確認を許可します。

```powershell
.\kumade.exe create-shortcut
.\kumade.exe create-shortcut -o E:\Kumade\Collect.lnk
```

質問は[収集ウィザード](../collection-wizard.md)と同じ順序で表示されます。続いて、結果の保存先とショートカットの起動方法を尋ねます。各質問には `(y/N/?)` のように既定値が大文字で表示されます。Enter キーで既定値を選び、`?` で質問の説明を表示し、`q` で中止します。`create-shortcut` を実行するコンピューターでは確認や探索を行わないため、サイズの見積もりは表示されません。Linux と macOS でも実行できます。

ショートカットは、回答に対応するオプションを付けて `collect --no-wizard --pause-on-exit` を実行します。`--pause-on-exit` は最後にコンソールウィンドウを開いたままにするため、ショートカットを開いた人が結果を確認できます。ファイルを保存する前に、`create-shortcut` はコマンドを表示し、解析できることを確認します。

- **出力先:** ZIP、VHDX、E01、ディレクトリ、SFTP から選びます。ZIP、VHDX、E01 の既定の保存先は、プログラムと同じ場所の `Kumade-Results` フォルダーです。それ以外のフォルダーは `E:\Evidence` や `\\server\share\Evidence` のような絶対パスで指定してください。管理者として実行したプログラムは、収集対象のボリューム上の `C:\Windows\System32` で開始するためです。SFTP の場合、ショートカットにはサーバー、ユーザー、ホストキーのフィンガープリント、ポート、アップロード先のディレクトリを保存し、パスワードはショートカットの実行時に Kumade が尋ねます。S3 は、環境変数で一時的な AWS 認証情報を渡す必要があるため選択できません。
- **管理者として実行:** 既定で有効です。ショートカットを開くたびに Windows が昇格を確認します。無効にした場合は、ショートカットを右クリックして **管理者として実行** を選んでください。
- **プログラム名:** ショートカットと同じフォルダーにある Kumade のプログラムのファイル名です（`kumade.exe` など）。収集対象のコンピューターに合ったビルドを使ってください。

ショートカットは自身のフォルダーからプログラムを探すため、フォルダーごと別のドライブやコンピューターにコピーできます。Windows がそこでプログラムを見つけると、ショートカットにプログラムの場所を記録することがあります。RAM の取得には、プログラムと同じ場所の `tools\DumpIt` に DumpIt も必要です。[RAM の取得](../memory-acquisition.md)を参照してください。

既存のファイルは、確認した場合にのみ置き換えます。ショートカットに保存するのはコマンドラインだけで、パスワードは保存しません。

## コマンドヘルプ全文 { #full-command-help }

`kumade 1.1.0` 時点のスナップショットです。別のソースやリリースのリビジョンを使う場合は、お使いのバイナリの `--help` を確認してください。

??? info "ヘルプ全文を表示"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.1.0

    Ask the collection questions and save a Windows shortcut that runs them

    Usage: kumade create-shortcut [OPTIONS]

    Options:
      -o, --output <FILE>  Save the shortcut to this .lnk file instead of asking where to save it
      -h, --help           Print help
    ```

[ヘルプのテキスト版をダウンロード](help/create-shortcut.txt)。
