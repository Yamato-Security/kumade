# `scan-files`

稼働中の Windows ボリューム、ディレクトリ、または単一のファイルを YARA でスキャンします。

結果だけを確認するには `scan-files` を使います。一致したファイルも通常の証拠と一緒に保全するには [`collect --scan-files`](collect.md) を使います。どちらも Juntei と同じ Rust 製の YARA エンジン Boreal を利用します。稼働中のプロセスメモリの調査には [`scan-processes`](scan-processes.md) を使います。

## 入力の選択 { #choose-the-input }

Windows のローカル固定ボリュームをスキャンするには管理者として実行し、結果は別のドライブに保存します。対象を限定するには `--volume` を指定します。複数指定も可能です。通常は出力先に使うシステム以外のボリュームと回復パーティションを除外します。稼働中の NTFS ボリュームでファイルがロックされている場合は、NTFS からの直接読み取りを試みます。保護されたファイルや暗号化されたファイルは読み取れない場合があります。

```powershell
.\kumade.exe scan-files --volume C: --ruleset core -o E:\IR\Workstation
.\kumade.exe scan-files -d C:\Users\Public -r E:\Rules -t jsonl -o E:\IR\Public
.\kumade.exe scan-files -f C:\Temp\sample.bin -r E:\Rules\triage.yar -o E:\IR\Single
```

`-d` または `-f` を指定すると、Windows、Linux、macOS で通常のファイルアクセスを使います。オフラインの証拠では `--computer` で収集元のコンピューター名を指定できます。入力ツリーの外にある既存の親ディレクトリの下に、新しい出力先を指定します。

```bash
./kumade scan-files -d /mnt/windows --computer HOST01 -r ./rules -o ./file-results
```

## ルールの選択と負荷の調整 { #select-rules-and-control-the-cost }

- `--ruleset core`、`--ruleset extended`、`--ruleset full` のいずれかを選びます。同梱のルールパックが指定と一致する場合はオフラインで動作します。標準版では既定で Core をダウンロードします。再現性を保つには `--rules-release YYYYMMDD` でリリース日を固定します。
- オフラインで使う場合は `--rules` に [Forge の ZIP](update-rules.md)、UTF-8 のルールファイル、またはディレクトリを指定します。ZIP はメモリ上で読み取ります。ディレクトリを指定すると `.yar` と `.yara` を再帰的に探し、名前順に読み込みます。インクルードは無効です。コンパイルエラーが発生するとスキャンを中断します。
- 既定では 2 つのワーカーが合計 256 MiB の入力バッファーを共有します。`--max-file-mib` はファイルごとの上限と共有バッファーの総容量の両方を変更します。ルールのコンパイルや評価には別途メモリが必要です。`-T` で並列数を、`--timeout` でファイルごとの評価時間の上限を秒単位で指定します（既定は 60 秒）。
- `--exclude 'Windows/Temp/**'` のように、収集元からの相対パスを glob パターンで除外できます。複数指定が可能で、大文字と小文字は区別しません。リンク、再解析ポイント、実行中の Kumade 本体、入力ルール、スキャン自身の出力は除外します。
- 対象の通常ファイルごとに、名前のないデータストリーム全体をそのまま読み取ります。アーカイブの展開や削除済みレコードの復元は行いません。MFT 内に常駐するストリームを個別に調べるには、収集した `$MFT` に対して Juntei の `yara-scan` を実行します。

## 結果の読み方 { #read-the-results }

| 出力 | 確認する項目 |
|---|---|
| `YaraFiles.csv` | 収集元からの相対パス、サイズ、SHA-256、読み取り方法、所要時間（ミリ秒）、状態、理由です。一致が 0 件でも `SizeLimit` と `Excluded` を確認します。 |
| `YaraDetections.csv` | ファイルと一致したルールの組み合わせごとに 1 行です。タグ、メタデータ、最大 16 パターンについて最初の一致位置（バイト単位）を確認できます。一致したバイト列は記録しません。 |
| `Summary.json` | ルールの取得元とハッシュ、設定、警告、スキャン済みファイル数、不完全な件数、一致数を確認します。入力元は `RunStarted.json` に記録されます。サマリーがない場合、処理は完了していません。 |

YARA の検出結果には `Level`、`Score`、`Quality` と[イメージ情報](../output/html-summary.md#inspect-a-matched-image)（`Signed`、`OriginalFileName`、`Publisher`、`SHA256`、`ImpHash`）が含まれます。[重大度の判定方法](../output/html-summary.md#yara-levels)と [HTML レポートでのアラートの調べ方](../output/html-summary.md#investigate-alerts)を参照してください。

`-t jsonl` で JSON Lines 形式の表を出力します。終了コード `0` は指定範囲の処理完了、`3` は一部未完了（対象ファイルがない場合も含む）、`2` は設定またはコマンドのエラーです。ルールに一致しただけでは終了コードは変わりません。悪性かどうかはファイルの内容と周辺の証拠を調査して判断します。

## 一致したファイルの保全 { #preserve-matching-files }

収集時に `-f core` を追加すると、ファイルをスキャンします。稼働中のプロセスも別途スキャンするには `-p extended` を追加します。[ルールセットの選択と追加コピーの制限](../collection/policy.md#choose-yara-forge-bundles)を参照してください。

```powershell
.\kumade.exe collect-test --volume C: --scan-files --yara-rules E:\Rules -o E:\Plans\HOST01
.\kumade.exe collect -w --volume C: --scan-files --yara-rules E:\Rules -o E:\Evidence
.\kumade.exe collect -w -p --scan-files --yara-ruleset extended --yara-max-file-mib 512 --yara-file-timeout 120 --yara-exclude "Windows/Temp/**" -o E:\Evidence
```

ファイルスキャンは既定で無効です。カタログの選択とは独立して、選択したボリュームやディレクトリ全体を調べます。`--artifact` で収集対象を絞っても、このスキャンの範囲は狭まりません。`--image` には対応していないため、イメージは読み取り専用でマウントしてディレクトリを指定します。プレビューでもスキャンは実行しますが、ファイルはコピーしません。

## 収集前の設定確認 { #check-the-setup-before-collecting }

`collect` と `collect-test` は、収集対象の探索前に `--yara-rules`、`--yara-release`、`--yara-exclude` を確認します。ローカルのルールを開けない場合、指定したディレクトリ内に `.yar` や `.yara` ファイルがない場合、リリース日や glob パターンが不正な場合は、出力を作成する前に終了コード `2` で停止します。リリースには `latest` または `20261122` のように実在する日付を指定します。単独のスキャンコマンドでは `--rules-release` を使います。

リリースの有無の確認とルールのコンパイルはスキャン時に行います。この段階で通信エラー、指定したリリースの欠落、コンパイルエラーが発生しても、取得済みの証拠にはシールを付け、一部未完了として保存します（終了コード `3`）。ファイルスキャンのエラーは `YaraFileSummary.json` で確認できます。オフラインでは、ローカルのルールパックまたは指定と一致する同梱パックを使ってください。

## 過去の収集結果を再スキャンしないようにする { #avoid-scanning-earlier-collections }

証拠の保存先には別のドライブを推奨します。スキャン対象のボリュームへの出力を許可した場合、プレビュー時も収集時も `-o` の配下にある既存のファイルを調べます。たとえばデスクトップを出力先にしても、デスクトップ上のほかのファイルはスキャン対象です。今回の出力フォルダーは除外し、同じ親フォルダー内に過去の収集結果を示すメタデータがあれば警告します。同じ名前のメタデータがあるフォルダーにも別の証拠が含まれる可能性があります。

除外する収集結果を確認し、`--yara-exclude "Users/Analyst/Desktop/HOST01_2026-12-10_09-30-00/**"` のように収集元からの相対パスで指定します。複数のフォルダーを除外する場合はオプションを繰り返します。除外設定は YARA ファイルスキャンにのみ適用され、カタログに基づく収集には影響しません。

## 収集結果の確認 { #verify-the-collection }

収集時には変化しやすい証拠や通常のカタログのファイルを先に取得します。ファイルとプロセスのスキャンにはそれぞれ異なる YARA Forge のルールセットを指定できます。同じルールを選択した場合はコンパイル済みのルールを再利用し、スキャンごとに適した設定で評価できます。保全済みのコピーを利用できる場合はそのコピーを、それ以外は収集元を読み取ります。同じファイルが複数のルールに一致しても、通常のコピー、ハッシュ計算、転送の対象にはパスごとに 1 回だけ追加します。

収集結果の `ScanResults` フォルダーにある `YaraFileSummary.json` と `YaraFileDetections.csv` を確認します。`ObservationId` でマニフェストと照合し、`SHA256` と `AcquiredSHA256` を比較します。`HashMatchesAnalysis` が false なら、アップロード後にファイルが変化した場合など、バイト列の相違があり、収集結果は一部未完了となります。空欄は取得時のハッシュがないことを示します。失敗やサイズ超過の詳細は `DiscoveryIssues.csv` で確認します。結果は安全に保管し、回収したファイルは実行しないでください。

## コマンドヘルプ全文 { #full-command-help }

`kumade 1.2.0` 時点のスナップショットです。別のバージョンでは、お使いのバイナリの `--help` を確認してください。

??? info "Windows 版のヘルプを表示"

    ```text
    ┏┓┏━┳┓ ┏┳━┓┏━┳━━━┳━━━┳━━━┓
    ┃┃┃┏┛┃ ┃┃ ┗┛ ┃┏━┓┃┓┏┓┃┏━━┛
    ┃┗┛┛┃┃ ┃┃┏┓┏┓┃┃ ┃┃┃┃┃┃┗━━┓
    ┃┏┓┃┃┃ ┃┃┃┃┃┃┃┗━┛┃┃┃┃┃┏━━┛
    ┃┃┃┗┓┗━┛┃┃┃┃┃┃┏━┓┃┛┗┛┃┗━━┓
    ┗┛┗━┻━━━┻┛┗┛┗┻┛ ┗┻━━━┻━━━┛
        by Yamato Security

    Version: 1.2.0

    Scan live Windows volumes, a directory or a file with YARA

    Usage: kumade.exe scan-files [OPTIONS] --output <DIR>

    Options:
      -b, --background  Run without stdout and wait for completion
      -q, --quiet       Suppress progress and routine messages
      -h, --help        Print help

    Input:
      -d, --directory <DIR>              Scan a directory recursively
      -f, --file <FILE>                  Scan one regular file
      -D, --volume <VOLUME>              Select a live Windows volume such as C: (repeatable, default: local fixed volumes)
          --include-recovery-partitions  Include Windows recovery partitions in live discovery
      -c, --computer <COMPUTER>          Identify the computer for an explicit file or directory

    Output:
      -X, --allow-same-volume-output  Permit writing reports on a live volume being scanned
      -o, --output <DIR>              New result directory outside the input
      -t, --format <FORMAT>           Result table format [default: csv] [possible values: csv, jsonl]

    YARA Rules:
      -r, --rules <PATH>                   Use a local Forge ZIP, YARA file or directory of .yar/.yara files offline
      -R, --ruleset <RULESET>              YARA Forge package (bundled selection by default, otherwise core) [default: core] [possible values: core, extended, full]
          --rules-release <RULES_RELEASE>  Forge release tag YYYYMMDD, or latest [default: latest]

    Scan Limits:
      -T, --threads <THREADS>            Parallel file scans [default: 2]
          --timeout <TIMEOUT>            YARA evaluation deadline per file in seconds [default: 60]
          --max-file-mib <MAX_FILE_MIB>  Skip and report larger files instead of scanning a prefix [default: 256]
          --exclude <GLOB>               Skip a source-relative path glob (repeatable, case-insensitive)
    ```

[Windows 版のヘルプ](help/scan-files.txt) · [Linux 版（オフライン収集）のヘルプ](help/scan-files-linux.txt)。
