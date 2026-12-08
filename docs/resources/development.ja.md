# 開発 { #development }

[コントリビューターガイドを読み、Yamato Security の CLA に署名してください](https://github.com/Yamato-Security/kumade/blob/main/CONTRIBUTING.md#how-to-sign)。

[ソースからビルド](../getting-started/build.md)するときは、コミット済みのロックファイルを使います。主な確認コマンドは次のとおりです。

```sh
cargo fmt --all -- --check
cargo test --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
cargo check --locked --target x86_64-pc-windows-gnu
```

最後のコマンドは、64 ビット Windows の GNU ターゲットを確認します。実行する前に、ビルド環境にその Rust ターゲットと MinGW-w64 ツールチェーンをインストールしてください。テストスイートでは、再配布可能な合成 NTFS イメージと、自動生成したテスト用データを使います。それらの出典とライセンスは、[テスト用データの出典](https://github.com/Yamato-Security/kumade/blob/main/tests/fixtures/SOURCES.md)に記載しています。

Windows ネイティブ、VSS、コンテナのテストには、追加の要件があります。リポジトリの [CI](https://github.com/Yamato-Security/kumade/blob/main/.github/workflows/ci.yml) と[検証の履歴](../testing.md)に従ってください。公開 PR では、再配布可能なテスト用データの代わりに非公開のデータを使わないでください。

## ドキュメントの保守 { #maintain-the-docs }

ガイドのソースは `docs/` にあります。ナビゲーション、テーマ、ビルド用のツールは `website/` にあります。サイトでは、カタログ、システム情報のフィールド、ロゴ、変更履歴の内容を、正規のソースファイルから生成します。コマンドのヘルプは、対応するバイナリから更新できます。

```sh
python website/scripts/generate_commands.py --binary target/release/kumade
python website/scripts/check_reference.py
python -m mkdocs build --strict --config-file website/mkdocs.yml
python website/scripts/check_site.py website/site
```

[ウェブサイトの保守手順](https://github.com/Yamato-Security/kumade/blob/main/website/README.md)を参照してください。プルリクエストのビルドには、デプロイ用の認証情報を使いません。`main` ブランチでは、検証済みの HTML を GitHub Pages で公開します。

## 実装状況 { #implementation-status }

[実装状況](../implementation-status.md)には、Kumade で使える機能を一覧にしています。新しいプロバイダー、クラウドの保存先、再開機能は、実装してテストが済んでからドキュメントに記載してください。
