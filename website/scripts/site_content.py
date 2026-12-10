"""Build reference pages from versioned definitions, without duplicating sources."""
from collections import defaultdict
import html
import json
from pathlib import Path
import re

from mkdocs.structure.files import File
import yaml

ROOT = Path(__file__).resolve().parents[2]


def code(value):
    return '<code>' + html.escape(str(value)).replace('|', '&#124;') + '</code>'


def catalogue(lang='en'):
    data = yaml.safe_load((ROOT / 'artifacts/default.yaml').read_text())
    groups = defaultdict(list)
    for item in data['Artifacts']:
        groups[item['Category']].append(item)
    if lang == 'ja':
        lines = ['# アーティファクト一覧', '',
                 f"Kumade には現在 **{len(data['Artifacts'])} 種類の取得ファミリー**があります。このページは、ドキュメントをビルドするたびに"
                 '[組み込みのカタログ](https://github.com/Yamato-Security/kumade/blob/main/artifacts/default.yaml)から生成されます。', '',
                 'ファミリーは収集するパスの集まりです。パーサーではなく、すべてのホストにそのファイルがあることを示すものでもありません。'
                 '該当するディスクのファミリーは既定ですべて選択されます。使用中のページファイルは `-m` を指定したときに稼働中の RAM と一緒に取得します。RAM の取得、稼働中のシステム情報、エントロピーによる検出、YARA は別の機能です。', '',
                 '## パスの読み方 { #how-to-read-the-paths }', '',
                 '- **Volume** のパスは、選択した各ボリュームのルートからの相対パスです（例: `Windows/Prefetch/**`）。',
                 '- **Profile** のパスは、検出した各プロファイルからの相対パスです。該当するサービスのプロファイルも含み、ログオン中のユーザーに限りません。',
                 '- **Raw NTFS** のパスは、ロック中のファイルや NTFS を直接読み取るときのメタファイルまたは名前付きストリームを示します。`:$J` は名前付きデータストリームを表します。',
                 '- 大文字と小文字は区別しません。`**` は配下のすべてのパスに一致します。標準のカタログの場所では、独自のアプリケーションのデータ、アクセスできないディレクトリ、リモートやクラウドにしかないデータを見逃すことがあります。',
                 '- データベースのファミリーは、ディレクトリのパターンが一致する場合はトランザクションログなども含みます。復旧に対応したパーサーのために、これらのファイルはまとめて保管してください。', '',
                 '```powershell', '.\\kumade.exe list-artifacts --builtin', '.\\kumade.exe collect --no-wizard --artifact windows.prefetch --artifact windows.srum -o E:\\Evidence', '```', '',
                 '`--artifact` を明示すると、ディスクの収集範囲を絞り込みます。稼働中のホストでは、`--no-live-info` を指定しない限り稼働中のシステム情報も収集します。'
                 '見つからなかったもの、スキップしたもの、一部だけのもの、失敗したものは `Coverage.csv`、`DiscoveryIssues.csv`、`Errors.csv` に記録されます。'
                 '[収集ガイド](index.md)と[検証](../output/verification.md)を参照してください。', '']
    else:
        lines = ['# Artifact catalogue', '',
                 f"Kumade currently ships **{len(data['Artifacts'])} acquisition families**. This reference is generated from "
                 '[the embedded catalogue](https://github.com/Yamato-Security/kumade/blob/main/artifacts/default.yaml) on every documentation build.', '',
                 'A family is a set of collection paths, not a parser or a promise that every host contains those files. '
                 'All applicable disk families are selected by default. Active pagefiles are captured alongside live RAM with `-m`. RAM capture, live inventory, entropy discovery and YARA are separate features.', '',
                 '## How to read the paths', '',
                 '- **Volume** paths are relative to each selected volume root, for example `Windows/Prefetch/**`.',
                 '- **Profile** paths are relative to each discovered profile, including applicable service profiles. They are not restricted to the logged-on user.',
                 '- **Raw NTFS** paths identify metafiles or named streams for the locked-file/raw reader. `:$J` identifies a named data stream.',
                 '- Matching is case-insensitive. `**` covers descendant paths. Standard catalogue locations can miss custom application stores, inaccessible directories or remote/cloud-only data.',
                 '- Database families include companion logs where the directory patterns match them. Retain those files together for recovery-aware parsers.', '',
                 '```powershell', '.\\kumade.exe list-artifacts --builtin', '.\\kumade.exe collect --no-wizard --artifact windows.prefetch --artifact windows.srum -o E:\\Evidence', '```', '',
                 'An explicit `--artifact` narrows disk scope. Live inventory still runs on a live host unless `--no-live-info` is supplied. '
                 '`Coverage.csv`, `DiscoveryIssues.csv` and `Errors.csv` explain missing, skipped, partial and failed collection. '
                 'See [collection guidance](index.md) and [verification](../output/verification.md).', '']
    for group, items in sorted(groups.items()):
        title = re.sub(r'(?<=[a-z])(?=[A-Z])', ' ', group)
        lines += ['## ' + title, '']
        for item in sorted(items, key=lambda i: i['Id']):
            header = '| 対象 | 一致するパス |' if lang == 'ja' else '| Source | Matching paths |'
            lines += ['### ' + item['Id'], '', item['Name'] + '.', '', header, '|---|---|']
            for key, label in [('Patterns','Volume'), ('ProfilePatterns','Profile'), ('RawPaths','Raw NTFS')]:
                if item.get(key):
                    lines.append('| '+label+' | '+'<br>'.join(code(p)for p in item[key])+' |')
            if item['Id'] == 'windows.staging':
                lines += ['', 'これらのパターンは指定フォルダーの直下だけを対象とし、正規のインストーラーやログも収集することがあります。一致したファイルを評価するときは、パス、タイムスタンプ、ファイルの内容を確認してください。'
                          if lang == 'ja' else 'These nonrecursive patterns can also collect legitimate installers and logs. Review the path, timestamps and file contents when assessing a match.']
            if item['Id'] == 'windows.ransomware':
                lines += ['', 'Documents 直下のファイルを名前と拡張子で選びます。別の拡張子や保存場所が判明した場合はカスタムカタログに追加してください。'
                          if lang == 'ja' else 'Selection uses the filename and extension directly under Documents. Add incident-specific extensions or directories to a custom catalog when known.']
            if item['Id'] == 'windows.iis':
                if lang == 'ja':
                    lines += ['', '`applicationHost.config` でサイト、FTP、集中ログ、失敗した要求のトレースに指定されたログフォルダー（例: `D:\\Logs\\IIS`）も、選択した各ボリュームから収集します。'
                              'ネットワーク共有上のフォルダー、ボリュームのルート、解決できない環境変数を含むパスは収集せず、`DiscoveryIssues.csv` に記録します。']
                else:
                    lines += ['', 'Also collects the log folders that `applicationHost.config` sets for sites, FTP, central logging and Failed Request Tracing, such as `D:\\Logs\\IIS`, from every selected volume. '
                              'A folder on a network share, a volume root or a path with an unresolved environment variable is not collected and is listed in `DiscoveryIssues.csv`.']
            if item['Id'] == 'windows.hibernation':
                if lang == 'ja':
                    lines += ['', '既定のディスク収集に含まれます。収集範囲を絞り込んでいる場合は `--hibernation` を追加するか、`--artifact windows.hibernation` を選択してください。'
                              '除外するには `--no-hibernation` を指定します。'
                              'VSS と保存されたメモリの制限については[休止状態ファイルの取得](../hibernation-acquisition.md)を参照してください。']
                else:
                    lines += ['', 'Included in default disk collection. Add `--hibernation` within a restricted scope or select `--artifact windows.hibernation`. '
                              'Use `--no-hibernation` to exclude it. '
                              'See [hibernation acquisition](../hibernation-acquisition.md) for VSS and saved-memory limitations.']
            lines += ['']
    return '\n'.join(lines)


def live_datasets(lang='en'):
    items = json.loads((ROOT / 'src/live_info/datasets.json').read_text())
    if lang == 'ja':
        lines = ['# システム情報のフィールド', '',
                 f'以下の **{len(items)} 種類のデータセット**とフィールドは、'
                 '[同梱の定義](https://github.com/Yamato-Security/kumade/blob/main/src/live_info/datasets.json)から生成されます。'
                 '収集の仕組み、形式、失敗の記録については[稼働中のシステム情報](../live-info.md)を参照してください。', '',
                 '各データセットは、`Processes.csv` や `DnsCache.jsonl` のように同じ名前のファイルに保存されます。'
                 'これらは収集時点の観測結果であり、過去のイベントの記録ではありません。行がないことは、そのプロセス、接続、設定が一度も存在しなかったことの証明にはなりません。', '',
                 '```powershell', '.\\kumade.exe live-info --list', '.\\kumade.exe live-info --dataset Processes --dataset TcpConnections -t jsonl -o E:\\Live-Inventory', '```', '']
    else:
        lines = ['# Live-inventory fields', '',
                 f'The **{len(items)} datasets** and fields below are generated from '
                 '[the shipped definitions](https://github.com/Yamato-Security/kumade/blob/main/src/live_info/datasets.json). '
                 'See [live-system inventory](../live-info.md) for collection semantics, formats and failure reporting.', '',
                 'Each dataset uses a matching filename, for example `Processes.csv` or `DnsCache.jsonl`. '
                 'These are observations at collection time, not historical event records. A missing row is not proof that a process, connection or setting never existed.', '',
                 '```powershell', '.\\kumade.exe live-info --list', '.\\kumade.exe live-info --dataset Processes --dataset TcpConnections -t jsonl -o E:\\Live-Inventory', '```', '']
    for item in sorted(items, key=lambda i: i['Name']):
        if lang == 'ja':
            lines += ['## '+item['Name'], '', '**フィールド:** '+'、'.join('`'+v+'`'for v in item['Fields'])+'', '',
                      '[プロバイダーのリファレンス]('+item['Reference']+')', '']
        else:
            lines += ['## '+item['Name'], '', '**Fields:** '+', '.join('`'+v+'`'for v in item['Fields'])+'.', '',
                      '[Provider reference]('+item['Reference']+').', '']
    return '\n'.join(lines)


def changelog(lang='en'):
    text = (ROOT/'CHANGELOG.md').read_text().replace('](docs/', '](../')
    if lang == 'ja':
        title, _, rest = text.partition('\n')
        note = '!!! note "英語のみ"\n    変更履歴は英語のみで提供しています。\n'
        return '# 変更履歴\n\n' + note + rest.replace('# Changelog', '', 1)
    return text


# Generated pages are committed as one-line stubs (English and Japanese) so the i18n
# plugin sees real files; their content is filled in here from the versioned sources.
GENERATED = {
    '<!-- generated: catalogue -->': catalogue,
    '<!-- generated: live-datasets -->': live_datasets,
    '<!-- generated: changelog -->': changelog,
}


def on_page_markdown(markdown, page, config, files):
    build = GENERATED.get(markdown.strip())
    if build is None:
        return markdown
    return build('ja' if page.file.src_path.endswith('.ja.md') else 'en')


def on_files(files, config):
    files.append(File.generated(config, 'assets/kumade-golden-waves.png', abs_src_path=str(ROOT/'art/KumadeGoldenWaves.png')))
    return files
