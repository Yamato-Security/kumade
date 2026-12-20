# 謝辞 { #acknowledgements }

Kumade は、Rust で独自に実装したツールです。収集対象の一部の場所、検知ルール、永続化のチェックは、[取り入れたコンテンツ](#adapted-content)に挙げた提供元から、それぞれのライセンスに従って取り入れています。参考にしたプロジェクトの成果は、取得対象の範囲と検証に役立てています。参考として名前を挙げていても、そのコードをコピーしたことや、Kumade が同等の機能を備えていることを示すものではありません。

## 取り入れたコンテンツ { #adapted-content }

- Michael Abbassat 氏の [artefacts.sh](https://artefacts.sh/)（[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)）：任意で追加できる [AI アシスタント](../collection/ai-assistants.md)、[アプリケーション](../collection/apps.md)、[コミュニケーション](../collection/comms.md)のグループの収集場所。Kumade は製品ごとにまとめ、パスを絞り込み、データベースの関連ファイルを追加しています。
- Florian Roth 氏と Thomas Patzke 氏が考案し、SigmaHQ のコミュニティーが管理している [Sigma](https://github.com/SigmaHQ/sigma)：ルールの形式、汎用 Web サーバールール 13 件、IIS ログ向けに調整した Exchange と SharePoint のルール（Detection Rule License 1.1）。これらのルールは、Juntei も使っている [iis-sigma-rules](https://github.com/Yamato-Security/iis-sigma-rules) を通じて `sigma-scan` に組み込まれています。
- IIS の検知ルールの作者：BLuef0x27 氏の [IIS2Bleed and NemesIIS detection kit](https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit)（Apache 2.0）、OffSeq の [nemesiis-check](https://github.com/offseq/nemesiis-check)（MIT）、Lars Ostmann 氏の[検知ルール](https://github.com/uniqu3-us3r/Detections)（MIT）、Axon Consulting Services の [IIS2heal](https://github.com/axoncs/IIS2heal)（MIT）。IIS2Bleed の相関ルールは、[Equixly](https://equixly.com/blog/2026/12/08/iis2bleed-cve-2026-145705-how-an-http-sys-crash-became-rce-on-iis/) と [iis2bleed.com](https://iis2bleed.com/) で公開された調査に基づいています。各ルールの調整内容は、[Sigma ルールの出典](https://github.com/Yamato-Security/kumade/blob/main/THIRD_PARTY_NOTICES/sigma/README.md)に記載しています。
- Hexastrike の [PyrsistenceSniper](https://github.com/Hexastrike/PyrsistenceSniper)（MIT）：`hunt-persistence` のチェック項目と既定のプロファイル。[LOLBAS Project](https://lolbas-project.github.io/) のバイナリ名のスナップショットも含みます。Kumade のエンジンは、これらを取り入れた Juntei の persistence hunter から移植しています。

## 参考にしたプロジェクト { #reference-projects }

- [Washizukami Collector](https://github.com/tadmaddad/Washizukami-Collector)：Windows のトリアージ収集と展開方法の参考。
- [CDIR](https://github.com/CyberDefenseInstitute/CDIR)：Windows の初動対応と、NTFS の直接読み取りによる取得の参考。
- [triage-collector](https://github.com/herosi/triage-collector)：拡張された収集パスと、メモリ・ページングファイルの取得手順の参考。
- [Velociraptor](https://docs.velociraptor.app/)：ライブレスポンスのアーティファクトの参考。個々のシステム情報の定義には、参照元へのリンクを残しています。
- [Volatility 3](https://github.com/volatilityfoundation/volatility3) と Magnet Forensics の [Z2Dmp](https://github.com/MagnetForensics/Z2Dmp)：メモリ取得で使うクラッシュダンプと、圧縮された `.zdmp` の構造の参考。
- Ulf Frisk 氏の [MemProcFS](https://github.com/ufrisk/MemProcFS)：取得した RAM をページングファイルと合わせて解析する方法の参考。
- [libewf](https://github.com/libyal/libewf) と [Sleuth Kit](https://www.sleuthkit.org/)：E01 とファイルシステムを独立して検証するためのツール。
- [ntfs-3g](https://github.com/tuxera/ntfs-3g)：NTFS の独立した検証。

## ライブラリ、プロバイダー、エコシステム { #libraries-providers-and-ecosystem }

- [Boreal](https://github.com/vthib/boreal) は、YARA ルールを評価します。Florian Roth 氏が作成した [YARA Forge](https://yarahq.github.io/) は、任意で使えるルールパッケージを提供しています。各ルールには、元の作者とライセンスがそのまま適用されます。
- Yamato Security がフォークした [sigma-rust](https://github.com/Yamato-Security/sigma-rust)（元は Johannes Pohl 氏の [sigma-rust](https://github.com/jopohl/sigma-rust)）は、相関ルールを含む IIS ルールを評価します。
- 耐量子暗号による ZIP の暗号化には、Filippo Valsorda 氏と Ben Cartwright-Cox 氏が設計した [age](https://age-encryption.org/) 形式を、Jack Grigg 氏の [rage](https://github.com/str4d/rage) の Rust クレートを通じて使っています。
- Omer Ben-Amram 氏の [evtx](https://github.com/omerbenamram/evtx) は、永続化の変更日時の元になるイベントログを読み取ります。32 ビット x86 版では、フォークの [hayabusa-evtx](https://github.com/Yamato-Security/hayabusa-evtx) を使います。
- [ntfs](https://github.com/ColinFinck/ntfs) は、読み取り専用の NTFS の解析に使っています。
- [Juntei](https://yamato-security.github.io/juntei/)：永続化のエンジンと、`sigma-scan` の IIS ログ読み取り部分は、Juntei から移植しています。
- Yamato Security のパーサー：
    - [ys-e01-parser](https://github.com/Yamato-Security/ys-e01-parser) は、ネイティブの EWF 機能を提供します。
    - [ys-vhdx-parser](https://github.com/Yamato-Security/ys-vhdx-parser) は、E01 と RAW ディスクイメージ内の NTFS ボリュームを読み取ります。
    - [ys-registry-parser](https://github.com/Yamato-Security/ys-registry-parser) は、トランザクションログや削除されたキーも含めて、レジストリハイブを読み取ります。
    - Sootmark の [shell](https://github.com/Sootmark/shell) をフォークした [ys-lnk-parser](https://github.com/Yamato-Security/ys-lnk-parser) は、スタートアップとスタートメニューのショートカットを読み取ります。
    - [ys-ntfs-parser](https://github.com/Yamato-Security/ys-ntfs-parser) は、収集した `$MFT` から変更日時を読み取ります。
- [russh](https://github.com/Eugeny/russh) と [russh-sftp](https://github.com/AspectUnk/russh-sftp) は、SSH／SFTP プロトコルの部品を提供します。
- Windows／VSS の API は、Microsoft が文書化しています。外部から用意する DumpIt は、別途ライセンスされるプロバイダーであり、Kumade には同梱していません。
- このドキュメントは [Material for MkDocs](https://squidfunk.github.io/mkdocs-material/) で作成しており、Hayabusa／Juntei のサイトの構成に倣っています。

## テストデータ { #test-data }

- IIS ルールのオフラインテストでは、Splunk の [attack_data](https://github.com/splunk/attack_data) にある IIS2Bleed のキャプチャー（Apache 2.0）、OffSeq の [nemesiis-check](https://github.com/offseq/nemesiis-check) のテスト用データ、swiru95 氏の [nemesiis-scan](https://github.com/swiru95/nemesiis-scan) にあるログの例を再生します。Juntei 側のログ読み取り部分は、Pretera の [nemesiis-toolkit](https://github.com/Pretera/nemesiis-toolkit) にある合成 W3C ログでも確認しました。Soufiane Tahiri 氏の [IIS2Bleed の検証環境](https://github.com/soufianetahiri/iis2bleed-nemesiis-iocs)では、IIS が範囲読み取りを 206 ではなく 200 として記録する場合があることを確認できます。
- 永続化のテストでは、Omer Ben-Amram 氏の [mft](https://github.com/omerbenamram/mft) リポジトリにある `$MFT` のサンプル、Andrew Rathbun 氏の [DFIR Artifact Museum](https://github.com/AndrewRathbun/DFIRArtifactMuseum) にある `SYSTEM` ハイブ、Michel de Crevoisier 氏の [EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) にあるスケジュールタスクのイベントログを使っています。

リポジトリの[サードパーティーの通知](https://github.com/Yamato-Security/kumade/tree/main/THIRD_PARTY_NOTICES)と[テスト用データの出典](https://github.com/Yamato-Security/kumade/blob/main/tests/fixtures/SOURCES.md)に、依存関係とテストデータの利用条件を記録しています。[参考ツールとの比較](../tool-comparison.md)では、当初の設計調査と、調査した各ツールのリビジョンを説明しています。
