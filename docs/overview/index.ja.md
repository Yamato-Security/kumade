# Kumade について { #about-kumade }

Kumade（熊手）は、Yamato Security が開発する無償のオープンソースの **Windows 向けライブレスポンス・トリアージ・証拠収集ツール** です。侵害が疑われる端末を稼働中のまま調べ、保全すべき証拠を判断できます。

[神社などで授与される縁起物の熊手](https://www.kanpai-japan.com/japan-lifestyle/kumade)が福をかき集めるように、Kumade は調査に必要な証拠をかき集めます。

## 不審な通信を調べる { #investigate-a-suspicious-connection }

端末が見慣れない IP アドレスと通信しているとします。本格的に証拠を収集する前に、管理者権限で PowerShell を開き、[稼働中のシステム情報](../commands/live-info.md)のうち、通信とプロセスの情報だけを外付けドライブに保存します。

```powershell
.\kumade.exe live-info --dataset TcpConnections --dataset Processes -t csv -o E:\Evidence\HOST01-Live
```

1. 出力先の `LiveInfo\TcpConnections.csv` を開き、`RemoteAddress` 列で該当する IP アドレスを検索します。`RemotePort`、`OwningProcess`、`ExecutablePath` を確認します。
2. `OwningProcess` と同じ値を `LiveInfo\Processes.csv` の `ProcessId` 列から探します。Windows はプロセス ID を再利用するため、`ProcessCreationTimeUtc` と `CreationTimeUtc` が一致することも確認します。続いて `ParentProcessId` と `CommandLine` を確認します。
3. プロセスが稼働中なら、YARA で[プロセスメモリをスキャン](../commands/scan-processes.md)します。プロセスの終了後も、[ディスク上の実行ファイルをスキャン](../commands/scan-files.md)できます。

スキャンできた範囲と関連する動作を確認します。ルールに一致した場合は追加調査が必要です。一致しなかった場合も侵害の可能性は残ります。さらに詳しく調べるには、[証拠を収集](../commands/collect.md)し、[Juntei](https://yamato-security.github.io/juntei/) や [Hayabusa](https://yamato-security.github.io/hayabusa/) で解析します。

## 収集で行われること { #what-a-collection-does }

Kumade は選択したボリュームを検出し、作業を計画して、対応するファイルや NTFS のストリームを直接読み取って取得します。収集元で観測した情報、結果、ハッシュも記録します。出力には、取得したデータ本体に加えて、マニフェストとカバレッジのレポートが含まれます。稼働中の Windows からの収集では、既定で稼働中のシステム情報も取得します。オプション機能として、ページファイルとスワップファイルを含む RAM の取得、VSS、プロセスメモリとファイルの YARA スキャン、エントロピーに基づく PE ファイルの収集を追加できます。

既定のライブ収集では、検出したすべてのローカル固定ボリュームで、選択したカタログのファミリーを確認します。すべてのファイルを再帰的にバックアップするものではありません。カバレッジは、アプリケーションの保存場所、アクセス制限、ホストの役割、Windows のバージョンによって変わります。

## 設計方針 { #design-goals }

- **FOSS**：Kumade は無償のオープンソースソフトウェアです。
- **調査対象への影響を最小限に**：Windows の組み込みツールやコマンドを呼び出しません。システムに置くのは単一のバイナリだけです。
- **バランスの取れた既定値**：既定の設定のままで、マシンに大きな負荷をかけずに重要なデータの大部分を取得できます。
- **揮発性を考慮した順序**：指定された場合は RAM を最初に取得し、続いて変化の速いライブ情報と更新頻度の高いディスク上のアーティファクトを、時間のかかる処理より先に取得します。
- **単体で動作する収集ツール**：外部のライブラリやツールに頼らずに Kumade を実行できます。例外は RAM の取得で、外部の DumpIt ツールキットが必要です。
- **リモート収集**：外部ドライブへの収集だけでなく、SFTP でリモートに送信したり、S3 バケットにアップロードしたりできます。
- **高いカスタマイズ性**：豊富なオプションを使って、目的に合わせて収集内容を細かく調整できます。

[機能と制限](capabilities.md)を読んでから、[最初の収集](../getting-started/first-collection.md)に進んでください。
