---
hide:
  - toc
---

# Kumade { #kumade }

**v1.3.0 — クリスマスリリース**

<div class="km-hero" markdown>

![Kumade — Windows 向けライブレスポンス・トリアージ・証拠収集ツール](assets/kumade-golden-waves.png){ .km-hero-art width="1254" height="1254" }

<p class="tagline"><strong>Yamato Security が開発する Windows 向けライブレスポンス・トリアージ・証拠収集ツール</strong><br>
稼働中の Windows 端末に侵害の兆候があるかを調べます。プロセスや通信先を確認し、メモリやファイルを YARA でスキャンして、詳細な調査に必要な証拠を保全できます。</p>

<div class="km-cta" markdown>
[はじめに](getting-started/index.md){ .md-button .md-button--primary }
[よくある使い方](getting-started/common-use-cases.md){ .md-button }
[サンプルレポート（英語）](output/sample-report.html){ .md-button target="_blank" rel="noopener" }
[コマンドリファレンス](commands/index.md){ .md-button }
[ベンチマーク](benchmarks/index.md){ .md-button }
[収集ツールの比較](tool-comparison.md){ .md-button }
</div>

</div>

## 必要な証拠から始める { #start-with-the-evidence-you-need }

<div class="grid cards" markdown>

-   :material-folder-search:{ .lg .middle } __アーティファクトの収集__

    ---

    選択したボリュームとプロファイルを対象に、同梱のアーティファクトのファミリーを収集します。対応しているロック中のファイルや NTFS メタデータも取得できます。

    [カタログを見る](collection/catalogue.md)

-   :material-access-point-network:{ .lg .middle } __ライブレスポンスとトリアージ__

    ---

    [`live-info`](commands/live-info.md) で不審な通信を行っているプロセスを特定し、コマンドラインや親プロセス、自動起動の設定を確認します。

    [不審な通信を調べる](overview/index.md#investigate-a-suspicious-connection) ・ [取得できる情報を見る](live-info.md)

-   :material-memory:{ .lg .middle } __RAM とページファイル__

    ---

    外部の DumpIt を使うように指定すると、最初に RAM を取得し、使用中のページファイルも並行して取得します。

    [メモリを取得する](memory-acquisition.md)

-   :material-package-variant-closed:{ .lg .middle } __ローカル出力とリモート出力__

    ---

    ディレクトリ、[暗号化も可能な ZIP](output/zip.md)、NTFS 形式の VHDX、圧縮 E01 に保存できます。[HTML サマリー](output/html-summary.md)は別ファイルとして保存できます。SFTP で証拠をリモートに送るほか、Amazon S3 で再開可能なハイブリッド転送も行えます。

    [出力形式を選ぶ](output/index.md)

-   :material-radar:{ .lg .middle } __永続化の調査と YARA スキャン__

    ---

    `collect` は既定で[永続化を調査](commands/hunt-persistence.md)し、不審な項目が参照するファイルを収集します。[ファイル](commands/scan-files.md)と[プロセスメモリ](commands/scan-processes.md)は YARA で個別にスキャンできます。`collect --scan-files` を使うと、ルールに一致したファイルも収集します。

    [スキャンを比較する](getting-started/choose-options.md)

-   :material-shield-check:{ .lg .middle } __検証と確認__

    ---

    ハッシュを検証し、収集できなかった証拠を確認してから、Hayabusa、Takajo、Juntei で解析します。

    [検証の仕組みを理解する](output/verification.md)

</div>

## 最初の収集の例 { #a-practical-first-collection }

管理者として実行した Windows PowerShell で、証拠の保存先を `E:` にする場合は次のとおりです。

```powershell
.\kumade.exe check-support
.\kumade.exe collect -o E:\Evidence
```

2 つ目のコマンドで収集ウィザードが開きます。各機能の既定値のまま無人で収集するには、`collect --no-wizard -o E:\Evidence` を使います。RAM、VSS、エントロピー、YARA のスキャンは、指定した場合にだけ実行します。詳しくは[最初の収集ガイド](getting-started/first-collection.md)を参照してください。
