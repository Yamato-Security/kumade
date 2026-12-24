# 稼働中のプロセスメモリの YARA スキャン { #live-process-memory-yara-scanning }

ネイティブアーキテクチャの Windows 版ビルドを、管理者として実行したターミナルから実行します。

```powershell
# Bundled binaries use their embedded pack offline; the standard build downloads Core.
.\kumade.exe scan-processes -o .\Yara-Core
.\kumade.exe scan-processes --ruleset extended --rules-release 20261115 -o .\Yara-Extended
.\kumade.exe scan-processes --ruleset full --rules-release 20261115 -o .\Yara-Full
# Offline/local rules; repeat --pid to select several processes.
.\kumade.exe scan-processes --rules .\my-rules.yar --pid 1234 -t jsonl -o .\Yara-Selected
```

この機能は、明示的に有効にした場合にだけ動作します。単独のコマンドとして使えるほか、`collect --scan-processes` や収集ウィザードから実行し、結果を収集データ内にシールすることもできます。Boreal の Rust 製 YARA 評価エンジンと、読み取り状況を記録する Windows のメモリリーダー（`OpenProcess`、`VirtualQueryEx`、`ReadProcessMemory`）を使います。スキャン対象のプロセスを一時停止したり、コードを注入したり、終了したり、修復したり、書き込んだりすることはありません。通常のメモリ読み取りでも、ページが RAM に読み込まれることがあります。可能な場合は、収集ツールのトークンで SeDebugPrivilege を要求します。管理者として実行しても、保護されたプロセスにはアクセスできないことがあります。ARM64 の Windows ではネイティブの ARM64 ビルドを、x64 の Windows では x64 ビルドを使ってください。エミュレーションで動作するビルドは、アドレス空間の一部を黙って見落とすことがないよう、処理を拒否します。

## ルール { #rules }

`collect` では `-p extended` でプロセスをスキャンします。ファイルを別にスキャンするには `-f core` を追加します。`-A` を指定した場合でも、どちらも既定では無効です。[YARA Forge のルールセットの選択](collection/policy.md#choose-yara-forge-bundles)を参照してください。

メモリの少ない Windows 7 端末では、まずローカルの Core アーカイブと `-T 1` を使ってください。[Windows 7 での検証](testing.md#windows-7-live-validation)では、WinRM のメモリ上限により大規模なルールセットを使うとスキャン開始前に停止しました。コンパイルに失敗して結果のディレクトリが空であっても、プロセスに問題がないとは判断できません。

標準のバイナリの既定は Core です。ルール同梱版のバイナリの既定は、内蔵のルールパックです。Extended と Full には、より範囲の広いハンティング用のルールが含まれ、解析担当者による確認やリソースがより多く必要になります。`--rules` を指定しない場合、一致する内蔵パックがあれば、それをオフラインで使います。標準のバイナリは、選択したパックをダウンロードします。別のルールセットや日付付きのリリースを指定した場合も、そのパックを HTTPS でダウンロードします。`--rules-release YYYYMMDD` を使うと、毎回同じリリースを選択できます。`latest` は便利ですが、時間とともに内容が変わります。再現性を確保するために、元の ZIP またはルール同梱版の実行ファイルと、`RuleSource.json` に記録されたハッシュを保管してください。アーカイブにはサイズの上限があり、想定したルールのメンバーだけを読み取ります。アーカイブ内のパスを展開することはありません。ローカルの UTF-8 のルールでは include が無効になっているため、指定したルールファイルから任意のローカルファイルを読み込ませることはできません。すべてのルールがコンパイルできる必要があります。エラーが発生するとスキャンを中止し、エラーを `CompilationError.txt` に保存します。警告は `CompilationWarnings.txt` に保存します。ルールのコンソール出力は抑制しますが、戻り値や条件の意味は変わりません。

省略可能な Core/Extended/Full 版のバイナリには、Forge の圧縮 ZIP がそのまま埋め込まれています。各ルールには、個々の作者、ソースの URL、ライセンス表示が保持されています。Kumade の RPL で再ライセンスされることはありません。ルール同梱版のリリースでは、変更していないソース ZIP と、ルールのライセンス表示のメタデータも、別のアセットとして提供しています。

## 圧縮されたオフラインのルール入力と更新 { #compressedoffline-rule-inputs-and-updates }

オフラインで使う場合は、名前が `-yara-core.exe`、`-yara-extended.exe`、`-yara-full.exe` で終わる実行ファイルを選んでください。それぞれに、完全な圧縮 ZIP が 1 つ含まれています。選んだパックは、そのバイナリの収集ウィザードでも既定になります。内蔵されているリリースとアーカイブのハッシュは、`check-support` で確認できます。

ZIP のメンバーは **RAM 上で**展開され、Boreal でコンパイルされます。YARA は、圧縮されたバイトを直接評価できません。Kumade はスキャン中に、メンバーのパスを展開したり、ルールのディレクトリを作成したり、`Rules.yar` を書き出したりしません。通常のスキャン結果と取得元情報は、指定した結果ディレクトリに書き出します。

```powershell
# Offline collection with a bundled binary:
.\kumade-1.3.0-win-aarch64-yara-core.exe collect --no-wizard --scan-processes -o E:\Evidence

# Download the latest selected pack as one versioned ZIP:
.\kumade.exe update-rules --ruleset core -o E:\YaraRules
.\kumade.exe update-rules --ruleset extended -o E:\YaraRules
.\kumade.exe update-rules --ruleset full -o E:\YaraRules

# Use the ZIP reported by update-rules (replace the date if newer):
.\kumade.exe scan-processes --rules E:\YaraRules\yara-forge-rules-full-20261122.zip -o E:\YaraResults
.\kumade.exe collect --no-wizard --scan-processes --yara-rules E:\YaraRules\yara-forge-rules-full-20261122.zip -o E:\Evidence
```

`--rules` / `--yara-rules` には、公式の Forge ZIP、ローカルの UTF-8 の YARA ソース、またはルールディレクトリを指定できます。[ファイルスキャン](commands/scan-files.md)でも同じ入力を使えます。ZIP のルールセットは、想定されるメンバーのパスから識別します。複数のパックや一致しないパックを含むアーカイブ、ルールのメンバーが重複しているアーカイブは拒否します。include は無効のままです。明示的に指定したローカルの入力は、内蔵のルールより優先されます。実行ファイルと同じ場所や作業ディレクトリにあるルールのディレクトリを、黙って読み込むことはありません。

`update-rules` は、Windows だけでなく解析用端末でも動作します。`-o` を指定しない場合は、実行ファイルがあるディレクトリに ZIP を直接書き出します。その場所が読み取り専用の場合は、別の保存先を指定してください。`latest` は 1 回だけ解決し、ダウンロードサイズと GitHub のリリースアセットの SHA-256 を確認し、アーカイブを検証して、すべてのルールをコンパイルしてから保存します。ハッシュの確認で検出できるのは、破損と、リリースのメタデータとの不一致です。ルールの作者を独自に認証するものではありません。更新に失敗しても、既存のパックはそのまま残ります。内容が同じ既存の ZIP は再利用します。バージョン付きの既存の名前で内容が異なる場合も、上書きすることはありません。古いバージョンも残ります。

更新によって実行ファイルが書き換えられたり、ローカルのファイルが自動で選択されたりすることはありません。コマンドが表示した ZIP のパスをそのまま使ってください。内蔵パックは、新しいルール同梱版の実行ファイルをダウンロードするまで、記録されたリリースのままです。スキャンの既定のオプションに `latest` という語が含まれていても、一致する内蔵パックがネットワークに接続することはありません。

## ルール同梱版のバイナリのビルド { #building-bundled-binaries }

**Release packages** ワークフローでは、Windows の x86、x64、ARM64 向けに、標準の実行ファイルと 3 種類の Forge 版をすべてビルドできます。`bundle_rules` を有効にして、日付のタグまたは `latest` を選択します。解決した 1 つのタグを、すべてのプラットフォームで使います。各実行ファイルのダウンロードには、その実行ファイルだけを含む ZIP も用意されます。

ローカルでビルドするには、`scripts/prepare_yara_bundle.py --ruleset core --release 20261122 --output <DIR>` を実行し、その出力から `KUMADE_YARA_FORGE_ZIP`、`KUMADE_YARA_FORGE_RELEASE`、`KUMADE_YARA_FORGE_SHA256` を設定して、`cargo build --release --features bundled-yara-core` でビルドします。`core` を `extended` または `full` に置き換える場合は、すべての箇所で一貫して置き換えてください。これらのフィーチャーは同時に指定できません。ビルド時には、埋め込む前にアーカイブのハッシュを検証し、コンパイル中にダウンロードすることはありません。

## 結果 { #results }

YARA の検出結果には `Level`、`Score`、`Quality` と[イメージ情報](output/html-summary.md#inspect-a-matched-image)（`Signed`、`OriginalFileName`、`Publisher`、`SHA256`、`ImpHash`）が含まれます。[重大度の判定方法](output/html-summary.md#yara-levels)と [HTML レポートでのアラートの調べ方](output/html-summary.md#investigate-alerts)を参照してください。

- `YaraDetections.csv` / `.jsonl`: 一致したプロセスとルールの組み合わせごとに 1 行。ホスト名、PID、検証済みのイメージパス、プロセスの作成時刻、ルール・タグ・メタデータと、最大 16 件のパターン・アドレス・長さ・XOR キーの位置が含まれます（パターンごとに最初の 1 件だけを記録するため、早い段階で頻出するパターンが後のパターンを隠すことはありません）。XOR キー 0 は、その一致に XOR 変換がないことを示します。プロセスの生のバイトは保存しません。
- `YaraProcesses.csv` / `.jsonl`: 選択または列挙したすべてのプロセス。失敗、終了、タイムアウト、収集ツール自身の除外も含みます。読み取り回数とバイト数にはモジュールの再取得が含まれ、重複のないメモリのカバレッジを示すものではありません。ガード領域は明示的に数え、スキャン対象から除外します。
- `Summary.json`: 完了マーカー、ルールとソースのハッシュ、件数、コンパイル・スキャン・全体の経過時間、収集ツールの CPU 秒数、ピーク時のワーキングセット（ルールのコンパイルを含む）。`RunStarted.json` があって `Summary.json` がない場合は、実行が中断したか失敗したことを示します。テーブルは、CSV のヘッダーだけがあり中身が空の場合もあります。
- `RuleSource.json`: 入力の種類、パックとリリース、入手元、アーカイブの SHA-256、展開後のルールソースの SHA-256。展開後のルールソースはディスクに書き出しません。

`Scanned` は、記録された制限の範囲内で、対象となる読み取り可能なページをスキャンしたことを意味します。プロセスが安全であるという意味ではありません。`Partial` は、読み取りの失敗、制限時間の超過、対象プロセスの終了を記録しつつ、エンジンがすでに返したルールの一致を保持します。`Failed` は、プロセスを開けなかったか、識別できなかったか、スキャンできなかったことを意味します。終了コード 0 は、対象のすべてのプロセスの処理が完了したことを意味し、ルールに一致しなかったという意味ではありません。終了コード 3 はプロセスのカバレッジが不完全であることを、終了コード 2 は準備、コンパイル、出力のエラーを示します。一致があっただけでは、終了コードは変わりません。

収集ツール自身のメモリには YARA のソースやコピーした対象のバイトが含まれるため、既定では収集ツールを除外します。`--pid` を明示的に指定すると、診断のために自身をスキャンでき、その結果の一致も通常どおり記録します。

## メモリ用ルールの意味と制限 { #memory-rule-semantics-and-limits }

プロセスの仮想アドレス空間は、実行ファイルそのものではありません。Boreal は、YARA 互換の断片化メモリの意味論を使い、PE の仮想レイアウトを有効にし、`filesize` は未定義とします。オフセット 0 にあるディスク上のヘッダー、生のファイルオフセット、ファイルのハッシュ、`filesize` を必要とするルールは、コンパイルはできても、ファイルを対象とした検出がプロセスメモリでは機能しないことがあります。すべてのルールを読み込んでも、すべてのルールがメモリのスキャンに適しているわけではありません。このコマンドの結果に、ファイルスキャンの結果が代わりに含まれることはありません。

既定値は、プロセスのワーカー 2 つ（`-T 1..16`）、プロセスごとの制限時間 60 秒（`--timeout`）、16 MiB の読み取りチャンク（`--chunk-mib 1..256`）です。独立したチャンクをまたぐ文字列は、見落とすことがあります。チャンクを大きくすると、メモリ使用量が増える代わりに、人為的な境界が減ります。ただし、アドレス空間に実際にある隙間がなくなるわけではありません。モジュールやオフセットを使う従来の評価は維持しており、それらの条件を無効にする高速モードは使いません。制限時間はメモリアダプターと評価エンジンが確認しますが、処理中の Windows の呼び出しや個々のモジュールの処理を強制的に中断することはありません。そのため、実時間で確実に停止する制限ではありません。Boreal は記録する一致をパターンごとに 1,000 件までに制限しており、その上限を超える件数やオフセットの条件は影響を受けることがあります。対象は変化し続ける稼働中のメモリであり、一瞬で固定したスナップショットではありません。

ソフトウェアの文字列、デュアルユースのツール、セキュリティ製品のシグネチャ、ブラウザーの内容、RAM 上に保持されたスキャン済みファイルに一致するルールは、正規のプロセスでもアラートを出すことがあります。ルールのソース、一致したパターンの位置、イメージパス、プロセスの世代、周辺の証拠を確認してください。一致はハンティングの手がかりであり、稼働中のマルウェアの証明ではありません。テストセットでの結果から、一般的な誤検知率を断定することはできません。

## 互換性の確認 { #compatibility-qualification }

手動で実行する `yara_forge_compile` 統合テストでは、変更していない各パックをそのままコンパイルし、エンジンのルール数とパックのヘッダーを比較します。Windows のテストでは、固有の ASCII/UTF-16 のマーカーを含む無害な子プロセスを起動し、アクセスできない PID の結果と並んで、両方の検出が残ることを確認します。読み取り失敗の集計と、制限時間による終了も検証します。ベンチマークの結果は、Windows 11 の実機での検証後に PR に記録しています。

## 参考資料 { #references }

- [YARA Forge のパッケージと選び方](https://yarahq.github.io/)
- [Boreal](https://github.com/vthib/boreal)
- [Boreal の断片化スキャンの意味論](https://docs.rs/boreal/latest/boreal/scanner/struct.FragmentedScanMode.html)
