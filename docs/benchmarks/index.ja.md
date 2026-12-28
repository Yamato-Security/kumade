# ベンチマーク { #benchmarks }

**[Windows 11 でのバックグラウンド収集](background-collection.md)** · 2026 年 12 月 28 日の別のテストでは、`-b` の動作変更により、仮想マシン全体の平均 CPU 使用率は **54.7% から 36.8%** に下がり、収集時間は **56 秒から 1 分 32 秒** に延びました。[グラフで測定結果を確認する（英語）](windows-11-priority.html){ target="_blank" rel="noopener" }。

## 収集オプションと出力サイズ { #what-was-measured }

**2026-12-15** · Windows 11 Pro ARM64 · 4 vCPU · メモリ 4 GiB · Kumade [`4158bae`](https://github.com/Yamato-Security/kumade/commit/4158bae06588e29a751343cee34131aaa2fa1e78)

`C:` を既定の設定で 7 回収集したところ、所要時間の中央値は **1m 06s** でした。ファイルの長さの合計は **7.60 GiB**、NTFS 上の使用量は **5.10 GiB** でした。差の主な要因はスパースファイルです。

EXE の署名検査（`-u`）を加えた収集には **1m 33s** かかりました。すでに収集予定のパスを除くと、**567 ファイル**（2.24 GiB）が追加の収集対象になりました。[対象を絞った場合の比較](windows-11.md#unsigned-executables)も参考にしてください。

**63 回の収集**のうち 62 回が保存後の検証に合格しました。表には、1 回のみの測定ではその値、複数回では中央値を示します。右端の列は、実行回数に対して Kumade が完全と判定した回数を示します。出力形式を比較する際は[検証に失敗したケース](windows-11.md#verification)も確認してください。

<div class="km-bench" markdown>

| 構成 | 時間 | 使用量 (GiB) | 完全 / 実行数 |
|---|---:|---:|---:|
| [既定（C ドライブ）](windows-11.md#default-collection) | 1m 06s<span class="km-bar" aria-hidden="true" style="--width: 28.1%"></span> | 5.10<span class="km-bar" aria-hidden="true" style="--width: 49.9%"></span> | 7/7 |
| [ライブ情報と永続化調査を省略](windows-11.md#default-collection) | 37s<span class="km-bar" aria-hidden="true" style="--width: 15.8%"></span> | 5.00<span class="km-bar" aria-hidden="true" style="--width: 49.0%"></span> | 2/2 |
| [未署名 EXE](windows-11.md#unsigned-executables) | 1m 33s<span class="km-bar" aria-hidden="true" style="--width: 39.6%"></span> | 7.24<span class="km-bar" aria-hidden="true" style="--width: 70.9%"></span> | 1/1 |
| [Users 配下の未署名 EXE](windows-11.md#unsigned-executables) | 1m 17s<span class="km-bar" aria-hidden="true" style="--width: 32.7%"></span> | 6.59<span class="km-bar" aria-hidden="true" style="--width: 64.6%"></span> | 1/1 |
| [高エントロピー](windows-11.md#unsigned-executables) | 3m 20s<span class="km-bar" aria-hidden="true" style="--width: 85.0%"></span> | 5.22<span class="km-bar" aria-hidden="true" style="--width: 51.1%"></span> | 1/1 |
| [未署名 EXE と高エントロピー](windows-11.md#unsigned-executables) | 3m 30s<span class="km-bar" aria-hidden="true" style="--width: 89.1%"></span> | 7.53<span class="km-bar" aria-hidden="true" style="--width: 73.8%"></span> | 1/1 |
| [YARA プロセススキャン（Core）](windows-11.md#yara-scans) | 1m 37s<span class="km-bar" aria-hidden="true" style="--width: 41.1%"></span> | 5.07<span class="km-bar" aria-hidden="true" style="--width: 49.6%"></span> | 0/2 |
| [RAM とページング関連ファイル](windows-11.md#ram-and-shadow-copies) | 2m 27s<span class="km-bar" aria-hidden="true" style="--width: 62.4%"></span> | 10.21<span class="km-bar" aria-hidden="true" style="--width: 100.0%"></span> | 2/2 |
| [圧縮 RAM とページング関連ファイル](windows-11.md#ram-and-shadow-copies) | 2m 11s<span class="km-bar" aria-hidden="true" style="--width: 55.4%"></span> | 7.37<span class="km-bar" aria-hidden="true" style="--width: 72.2%"></span> | 2/2 |
| [新規 VSS スナップショット](windows-11.md#ram-and-shadow-copies) | 1m 36s<span class="km-bar" aria-hidden="true" style="--width: 40.9%"></span> | 5.05<span class="km-bar" aria-hidden="true" style="--width: 49.4%"></span> | 0/2 |
| [VHDX](windows-11.md#output-formats) | 1m 31s<span class="km-bar" aria-hidden="true" style="--width: 38.6%"></span> | 5.25<span class="km-bar" aria-hidden="true" style="--width: 51.4%"></span> | 0/2 |
| [ZIP](windows-11.md#output-formats) | 2m 57s<span class="km-bar" aria-hidden="true" style="--width: 75.3%"></span> | 2.17<span class="km-bar" aria-hidden="true" style="--width: 21.2%"></span> | 0/2 |
| [E01](windows-11.md#output-formats) | 3m 02s<span class="km-bar" aria-hidden="true" style="--width: 77.1%"></span> | 2.31<span class="km-bar" aria-hidden="true" style="--width: 22.6%"></span> | 0/4 |
| [SFTP（既定）](windows-11.md#remote-transfer) | 2m 51s<span class="km-bar" aria-hidden="true" style="--width: 72.5%"></span> | 2.60<span class="km-bar" aria-hidden="true" style="--width: 25.5%"></span> | 0/2 |
| [SFTP、RAM、VSS](windows-11.md#remote-transfer) | 3m 56s<span class="km-bar" aria-hidden="true" style="--width: 100.0%"></span> | 5.12<span class="km-bar" aria-hidden="true" style="--width: 50.2%"></span> | 0/2 |

</div>

棒の長さは 0 から各列の最大値までを示します。構成を選択すると、収集範囲を確認できます。SFTP の時間は送信側の処理が終わるまで、使用量は受信側で測定しました。転送完了の目安には[受信側の検証を含む時間](windows-11.md#remote-transfer)を使ってください。

**[全構成の測定結果、コマンドオプション、収集漏れ、リソース使用量](windows-11.md)**

## 測定データのダウンロード { #download-the-measurements }

[集計 CSV](Windows-11-Summary.csv) · [実行ごとの CSV](Windows-11-Runs.csv) · [スキャン件数 CSV](Windows-11-Scans.csv) · [測定環境 JSON](Windows-11-Environment.json) · [ファイルスキャン CSV](Windows-11-FileScans.csv)

## 数値の読み方 { #how-to-interpret-the-numbers }

- 開発用の仮想マシン 1 台を、キャッシュを消去せずに使用しました。アプリケーション、バックグラウンドでの書き込み、セキュリティ製品、ディスク速度、空きメモリなどによって結果は変わります。
- 検証環境では保存先と一時ファイルの置き場所にシステムボリュームを使いました。実際の調査では別の保存先を使い、最終結果に加えて[一時ファイルの領域](windows-11.md#resources)も確保してください。
- 複数のスキャンが同じパスを選択する場合があります。個別の時間や容量を足し合わせず、組み合わせたときの実測値を使ってください。
- 測定したのは Kumade のみです。[収集ツールの比較](../tool-comparison.md)では機能の対応状況を比較しています。

## 低優先度での収集にかかる時間 { #background-acquisition }

[Windows x64 ランナー](https://github.com/Yamato-Security/kumade/actions/runs/52198938067/job/161415995888) で 512 MiB を収集したときの所要時間の中央値は、`-b` で **22.718 秒**、通常の優先度でワーカー 4 個を使った場合は **5.587 秒** でした。通常の優先度でワーカーを 2 個に減らしても 5.784 秒だったため、この環境では優先度の変更が所要時間の差の大半を占めました。通常の優先度のままプロンプトや進捗表示を省くには `-w -q` を指定し、リモート転送時は受領情報が出力される標準出力も保存してください。

稼働中のサーバーの応答性を優先し、収集に時間をかけられる場合は[低優先度](../collection-wizard.md#low-priority)を選んでください。時間とともに変化する証拠を扱う場合は、収集の遅れで証拠を取り逃す可能性も考慮してください。

上記の Windows 11 の測定とは別のテストです。ワーカー数を減らす効果と優先度を下げる効果を区別するため、通常の優先度でもワーカー 2 個で測定しました。右端の列は、同じホストで通常の優先度でワーカー 4 個を使った場合に対する、低優先度での所要時間の中央値の変化率です。

| 測定環境 | 通常・4 個 | 通常・2 個 | 低優先度・2 個 | 変化率 |
|---|---:|---:|---:|---:|
| Windows Server 2025 x64、論理 CPU 4 個 | 5.587 秒 | 5.784 秒 | 22.718 秒 | +306.6% |
| Linux ARM64 仮想マシン、論理 CPU 8 個 | 0.255 秒 | 0.419 秒 | 0.436 秒 | +71.2% |

さらに Linux で Kumade と CPU 負荷の高い別の処理を同じ仮想 CPU 1 個に固定し、128 MiB を収集しました。所要時間は通常の優先度でワーカー 4 個の場合が 0.499 秒、2 個の場合が 0.588 秒、`-b` では 1.059 秒でした。もう一方の処理が使えた CPU 時間の割合の中央値は、順に 68%、73%、84% でした。実際の値はストレージやほかの処理の負荷、OS のスケジューラによって変わります。

**測定方法**　2026 年 12 月 28 日に、各 2 MiB のテスト用ファイル 256 個を同じ一時ボリューム内の別のフォルダーにオフラインで収集しました。各設定で 1 回ずつ予備実行し、実行順の偏りが出ないように順番を変えて各 6 回測定しました。収集から封印までを計測し、毎回計測後に全ファイルのハッシュを元データと照合して `verify` を実行しました。[全 36 回の測定結果をダウンロード](Acquisition-Priority.csv)

512 MiB のテストを再現するには、ビルド用の領域に加えて 1,088 MiB 以上の一時領域を確保してください。Windows のテスト環境で、リポジトリのルートから次のコマンドを実行します。Linux では拡張子 `.exe` を省略します。

```powershell
cargo build --locked --release --bin kumade
python scripts/benchmark_priority.py --binary target/release/kumade.exe
```

[検証の履歴](../testing.md)
