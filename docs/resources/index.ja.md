# 参考資料 { #further-reading }

## Yamato Security の解析ツール { #yamato-security-analysis-tools }

- [Hayabusa のドキュメント](https://yamato-security.github.io/hayabusa/)：Windows イベントログの検知と DFIR タイムラインの作成。
- [Juntei のドキュメント](https://yamato-security.github.io/juntei/)：Windows アーティファクトの解析と解釈。
- [Takajo](https://github.com/Yamato-Security/takajo)：Hayabusa の JSONL タイムラインの事後解析。

## 収集と検証 { #collection-and-verification }

- [Microsoft のボリュームシャドウコピーサービスの解説](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)：スナップショットとライター。
- [Microsoft の NTFS の概要](https://learn.microsoft.com/en-us/windows-server/storage/file-server/ntfs-overview)：ファイルシステムの機能と背景。
- [Microsoft の完全メモリダンプの解説](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/complete-memory-dump)：ダンプの形式と範囲。
- [MemProcFS](https://github.com/ufrisk/MemProcFS)：メモリ解析と、ページファイルの入力。
- [YARA Forge](https://yarahq.github.io/)：ルールパックと、その選び方の案内。
- [Boreal](https://github.com/vthib/boreal)：Kumade が使う Rust 製の YARA 評価エンジン。
- [OpenSSH の SFTP サーバーのマニュアル](https://man.openbsd.org/sftp-server)：サーバー側の操作とポリシー。

各収集ガイドには、機能ごとの参考資料を掲載しています。ソースコードの保守については、[開発](development.md)を参照してください。問題を報告する場合は、非公開のデータと認証情報を取り除いたうえで、[Kumade の Issue トラッカー](https://github.com/Yamato-Security/kumade/issues)を使ってください。
