# Windows 11 でのバックグラウンド収集 { #background-collection }

**仮想マシン全体の平均 CPU 使用率は 54.7% から 36.8% に下がりました。** 一方、変更後の `collect -b` で約 4.2 GiB のデータを収集すると、所要時間は **37 秒** 延びました。計測した 51 回の収集結果はすべて `kumade verify` による検証に合格しました。

[グラフで測定結果を確認する（英語）](windows-11-priority.html){ .md-button .md-button--primary target="_blank" rel="noopener" }
[HTML をダウンロード](windows-11-priority.html){ .md-button download="Kumade-Windows-11-Priority.html" }
{: .km-cta }

[集計 CSV](Windows-11-Priority-Summary.csv){ download="Windows-11-Priority-Summary.csv" } · [実行ごとの CSV](Windows-11-Priority-Runs.csv){ download="Windows-11-Priority-Runs.csv" }

JavaScript を有効にすれば、オフラインでもレポートを閲覧できます。CPU 使用率、物理メモリ使用量、プライベートコミット量のグラフを切り替えると、収集のどの時点で Windows に負荷がかかったかを確認できます。

## 同じコマンドで変更前後を比較 { #same-command }

2026 年 12 月 28 日に、Windows 11 Pro ARM64 の仮想マシン（4 vCPU、メモリ 32 GiB）で `collect -b` を各ビルドで 3 回実行しました。変更前の [`44fb5a3`](https://github.com/Yamato-Security/kumade/commit/44fb5a34ba74c27024dc685ae7532bb7a4a2722e) では、`-b` を指定すると対話式の質問と通常の出力を省略します。変更後の [`1f15edf`](https://github.com/Yamato-Security/kumade/commit/1f15edf2399ac47f4ee99b17d8eb35238d6e66c1) では、さらにバックグラウンドモードを要求し、収集ワーカー数を最大 2 個に制限します。表の値は各項目の中央値です。

| 測定項目 | 変更前（ワーカー 4 個） | バックグラウンド（ワーカー 2 個） |
|---|---:|---:|
| 収集時間 | 55.51 秒 | 92.37 秒 |
| 仮想マシン全体の平均 CPU 使用率 | 54.7% | 36.8% |
| 仮想マシン全体のピーク CPU 使用率（約 1 秒間） | 100.0% | 83.5% |
| Kumade の平均 CPU 使用率 | 12.6% | 8.6% |
| Kumade の合計 CPU 時間 | 27.72 秒 | 31.64 秒 |
| Kumade の物理メモリ使用量のピーク | 431.7 MiB | 32.0 MiB |
| Kumade のプライベートコミット量のピーク | 421.1 MiB | 392.1 MiB |

Kumade の平均 CPU 使用率は下がりましたが、収集が長引いたため、合計 CPU 時間は **14% 増加**しました。Windows が Kumade のために物理メモリ上に保持するページは減りましたが、プロセスに対するメモリのコミット量の減少は **6.9%** にとどまりました。ワーキングセットの 32 MiB は、この仮想マシンで測定した値です。必要なメモリ容量は利用環境に合わせて見積もってください。

!!! note "測定したビルドでの優先度の挙動"
    `1f15edf` では、Windows が I/O とメモリページの優先度を下げました。CPU の優先度クラスは、バックグラウンドモードに入ると `Normal` に戻りましたが、`Run.json` には `BelowNormal` と記録されました。今回の数値はこの状態で測定したものです。レポートには API の呼び出し順を変えて調べた結果も掲載しています。これ以降のビルドでは、先にバックグラウンドモードに入ってから `BelowNormal` を設定します（起動時の優先度クラスが `Idle` の場合はそのまま維持します）。`Run.json` には実際に適用されたクラスを記録します。

## 収集モードの選び方 { #choosing-a-mode }

**同じビルド**（`1f15edf`）で設定を 3 通りに変えて測定しました。収集対象はいずれも既定のアーティファクトです。表の値は各設定でライブ収集を 3 回実行した結果の中央値です。

| `collect` のオプション | ワーカー数 | 仮想マシンの平均 CPU 使用率 | 収集時間 |
|---|---:|---:|---:|
| `-w -q` | 4 | 55.4%<span class="km-bar" aria-hidden="true" style="--width: 55.4%"></span> | 59 秒 |
| `-w -q -T 2` | 2 | 50.0%<span class="km-bar" aria-hidden="true" style="--width: 50.0%"></span> | 1 分 02 秒 |
| `-b` | 2 | 37.0%<span class="km-bar" aria-hidden="true" style="--width: 37.0%"></span> | 1 分 31 秒 |

変化しやすい証拠を急いで収集する場合、今回最も速かったのは `-w -q` です。`-T 2` でワーカー数を制限すると、所要時間は約 3 秒延び、仮想マシン全体のピーク CPU 使用率は 100% から 87% に下がりました。ほかのアプリケーションの応答性を優先する場合は、無人実行なら `-b`、進捗を表示するなら [`--low-priority`](../collection-wizard.md#low-priority) を使います。

### ほかの処理への影響 { #competing-work }

別のテストでは、通常の優先度の 3 スレッドで計算処理を続けながら、Kumade でテスト用のファイル 256 個（合計 512 MiB）を収集しました。計算処理を単独で実行したときの 1 秒あたりの処理量を 100% として、収集中にどれだけの処理量を維持できたかを測定しました。

| 収集モード | 並行する計算処理の処理量 | 収集時間 |
|---|---:|---:|
| 通常・ワーカー 4 個 | 12.5%<span class="km-bar" aria-hidden="true" style="--width: 12.5%"></span> | 1.01 秒 |
| 通常・ワーカー 2 個 | 60.8%<span class="km-bar" aria-hidden="true" style="--width: 60.8%"></span> | 1.79 秒 |
| バックグラウンド・ワーカー 2 個 | 92.9%<span class="km-bar" aria-hidden="true" style="--width: 92.9%"></span> | 6.64 秒 |

バックグラウンド収集では、並行する計算処理の速度をほぼ維持できた一方、Kumade と仮想マシンを共有する時間は長くなりました。実際の影響は処理の内容やストレージによって変わります。

## 測定条件とデータの見方 { #test-scope }

- **ライブ収集**　両ビルドともライブ情報の収集と永続化の調査を有効にし、ローカルの NTFS ディレクトリに保存しました。メモリダンプ、VSS、YARA、圧縮、ネットワーク転送は無効にしました。テストではディスクが 1 台のため `-X` を使いました。実際の調査では別のストレージに保存してください。
- **計測範囲**　起動から終了までを計測し、収集結果の検証は計測後に行いました。固定ファイルのテストでは、全ファイルの SHA-256 ハッシュも元データと照合しました。ライブ収集では実行ごとにファイルの内容が少しずつ変化しました。
- **CSV のテスト区分**　`compare` は変更前後の比較 6 回、`live` は同一ビルドでの比較 9 回です。`fixed` と `busy` は同一ファイルを対象に、並行する計算処理なし、ありでそれぞれ 18 回測定しました。実行ごとの CSV には、Kumade を起動しない対照測定（`BASE`）6 回も含まれます。
- **CSV の設定と単位**　`N4` と `N2` は通常の優先度でワーカー 4 個と 2 個、`B2` はバックグラウンドで 2 個です。`HostCPU` は 4 vCPU 全体を 100% とした Windows 仮想マシンの平均 CPU 使用率です。`WSpeak` と `PrivatePeak` の単位は MiB です。
- **測定環境**　両バイナリとも同じ ARM64 用 LLVM-MinGW ツールチェーンでビルドしました。[以前の Windows 11 での測定](windows-11.md)では、メモリ 4 GiB の仮想マシンと別のビルドを使用しました。ほかの環境での固定ファイルの測定結果は、[Windows Server と Linux のベンチマーク](index.md#background-acquisition)を参照してください。
