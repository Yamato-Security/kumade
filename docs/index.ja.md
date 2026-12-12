---
hide:
  - toc
---

# Kumade { #kumade }

**v1.0.0 — 正式リリース**

<div class="km-hero" markdown>

![Kumade — Windows トリアージ収集ツール](assets/kumade-golden-waves.png){ .km-hero-art width="1254" height="1254" }

<p class="tagline"><strong>Yamato Security が開発する Windows 向け証拠収集ツール</strong><br>
Windows のフォレンジックアーティファクトを収集し、ライブレスポンスの情報を保全して、Hayabusa、Takajo、Juntei での調査に使える形で証拠を届けます。</p>

<div class="km-cta" markdown>
[はじめに](getting-started/index.md){ .md-button .md-button--primary }
[よくある使い方](getting-started/common-use-cases.md){ .md-button }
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

-   :material-access-point-network:{ .lg .middle } __ライブレスポンス__

    ---

    実行中のプロセス、ネットワーク接続、DNS キャッシュ、アカウント、サービス、セキュリティ設定、地域設定を保全します。

    [稼働中のシステム情報を見る](live-info.md)

-   :material-memory:{ .lg .middle } __RAM とページファイル__

    ---

    外部の DumpIt を使うように指定すると、最初に RAM を取得し、使用中のページファイルも並行して取得します。

    [メモリを取得する](memory-acquisition.md)

-   :material-package-variant-closed:{ .lg .middle } __ローカル出力とリモート出力__

    ---

    ディレクトリ、NTFS 形式の VHDX、圧縮 E01 に保存できます。SFTP で証拠をリモートに送るほか、Amazon S3 で再開可能なハイブリッド転送も行えます。

    [出力形式を選ぶ](output/index.md)

-   :material-radar:{ .lg .middle } __オプションのハンティング__

    ---

    [ファイル](commands/scan-files.md)とプロセスメモリを YARA で調べ、一致したファイルやエントロピーの高い PE バイナリを収集できます。収集時には[永続化も調査](commands/hunt-persistence.md)し、そのエントリが起動するファイルを収集します。

    [スキャンを比較する](getting-started/choose-options.md)

-   :material-shield-check:{ .lg .middle } __検証と確認__

    ---

    保存したハッシュとメタデータのシールを検証し、一部のみ取得した証拠、失敗した証拠、存在しなかった証拠、除外した証拠を明示的に確認します。

    [検証の仕組みを理解する](output/verification.md)

</div>

## 最初の収集の例 { #a-practical-first-collection }

管理者として実行した Windows PowerShell で、証拠の保存先を `E:` にする場合は次のとおりです。

```powershell
.\kumade.exe check-support
.\kumade.exe collect -o E:\Evidence
```

2 つ目のコマンドで収集ウィザードが開きます。各機能の既定値のまま無人で収集するには、`collect --no-wizard -o E:\Evidence` を使います。RAM、VSS、エントロピー、YARA のスキャンは、指定した場合にだけ実行します。詳しくは[最初の収集ガイド](getting-started/first-collection.md)を参照してください。
