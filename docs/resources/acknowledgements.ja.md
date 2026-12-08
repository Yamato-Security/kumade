# 謝辞 { #acknowledgements }

Kumade は、Rust で独自に実装したツールです。参考にした成果は、取得対象の範囲と検証に役立てています。参考として名前を挙げていても、そのコードをコピーしたことや、Kumade が同等の機能を備えていることを示すものではありません。

## 参考にしたプロジェクト { #reference-projects }

- [Washizukami Collector](https://github.com/tadmaddad/Washizukami-Collector)：Windows のトリアージ収集と展開方法の参考。
- [CDIR](https://github.com/CyberDefenseInstitute/CDIR)：Windows の初動対応と、NTFS の直接読み取りによる取得の参考。
- [triage-collector](https://github.com/herosi/triage-collector)：拡張された収集パスと、メモリ・ページングファイルの取得手順の参考。
- [Velociraptor](https://docs.velociraptor.app/)：ライブレスポンスのアーティファクトの参考。個々のシステム情報の定義には、参照元へのリンクを残しています。
- [libewf](https://github.com/libyal/libewf) と [Sleuth Kit](https://www.sleuthkit.org/)：E01 とファイルシステムを独立して検証するためのツール。
- [ntfs-3g](https://github.com/tuxera/ntfs-3g)：NTFS の独立した検証。

## ライブラリ、プロバイダー、エコシステム { #libraries-providers-and-ecosystem }

- [Boreal](https://github.com/vthib/boreal) と [YARA Forge](https://yarahq.github.io/) は、評価エンジンと、任意で使えるルールの提供元です。各ルールには、元の作者とライセンスがそのまま適用されます。
- [ntfs](https://github.com/ColinFinck/ntfs) は、読み取り専用の NTFS の解析に使っています。
- [Yamato Security の ys-e01-parser](https://github.com/Yamato-Security/ys-e01-parser) は、ネイティブの EWF 機能を提供します。
- [russh](https://github.com/Eugeny/russh) と [russh-sftp](https://github.com/AspectUnk/russh-sftp) は、SSH／SFTP プロトコルの部品を提供します。
- Windows／VSS の API は、Microsoft が文書化しています。外部から用意する DumpIt は、別途ライセンスされるプロバイダーであり、Kumade には同梱していません。
- このドキュメントは [Material for MkDocs](https://squidfunk.github.io/mkdocs-material/) で作成しており、Hayabusa／Juntei のサイトの構成に倣っています。

リポジトリの[サードパーティーの通知](https://github.com/Yamato-Security/kumade/tree/main/THIRD_PARTY_NOTICES)と[テスト用データの出典](https://github.com/Yamato-Security/kumade/blob/main/tests/fixtures/SOURCES.md)に、依存関係とテストデータの利用条件を記録しています。[参考ツールとの比較](../tool-comparison.md)では、当初の設計調査と、調査した各ツールのリビジョンを説明しています。
