# ソースからのビルド { #build-from-source }

ビルドには Rust **1.99 以降**が必要です。リリースと CI のツールチェーンは、リポジトリのワークフローで固定しています。コミット済みのロックファイルを使ってビルドしてください。

```sh
git clone https://github.com/Yamato-Security/kumade.git
cd kumade
cargo build --release --locked
```

Windows では `target\release\kumade.exe` が生成されます。ネイティブの MSVC でビルドするには、VSS 用の小さなネイティブコンポーネントのために Windows の C++ ビルドツールが必要です。Windows 版のリリースパッケージは C ランタイムを静的リンクしていますが、Windows のシステム DLL は引き続き必要です。

## 収集対象のアーキテクチャに合わせる { #match-the-collection-architecture }

x64 版 Windows にはネイティブの x64 版を、ARM64 版 Windows にはネイティブの ARM64 版を使ってください。クロスビルドに成功したバイナリが、そのプラットフォームで実行時のテストを受けているとは限りません。WOW64 経由で行う x86 の CI テストは、ネイティブの 32 ビット版 Windows でのライブ取得の動作確認にはなりません。[検証履歴](../testing.md)を参照してください。

リリースワークフローでは、オフライン収集と SFTP の受信に使う、Apple Silicon 版と Intel 版の macOS ネイティブの実行ファイルをビルドします。x64 と ARM64 向けに静的リンクした Linux 版バイナリもビルドします。静的リンクした Linux 版バイナリを自分でビルドするには、`musl-tools` をインストールして `CC_x86_64_unknown_linux_musl=musl-gcc cargo build --release --target x86_64-unknown-linux-musl` を実行します（ARM64 では、両方の名前の x86_64 を `aarch64` に置き換えます）。別の OS でビルドしても、Windows のネイティブ機能は使えるようになりません。

開発時のチェックについては、[開発](../resources/development.md)を参照してください。
