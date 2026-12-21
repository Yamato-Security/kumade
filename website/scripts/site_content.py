"""Build reference pages from versioned definitions, without duplicating sources."""
from collections import defaultdict
import csv
import html
import json
from pathlib import Path
import re

from mkdocs.structure.files import File
import yaml

ROOT = Path(__file__).resolve().parents[2]


# Inline HTML still passes through Markdown emphasis and table parsing.
PATH_ESCAPES = str.maketrans({'*': '&#42;', '_': '&#95;', '|': '&#124;'})


def code(value):
    return '<code>' + html.escape(str(value)).translate(PATH_ESCAPES) + '</code>'


def checklist_coverage(lang):
    by_id = defaultdict(list)
    with (ROOT / 'docs/collector-artifact-coverage.csv').open(encoding='utf-8-sig', newline='') as stream:
        examples = list(csv.DictReader(stream))
    for example in examples:
        if example['Kumade'] == '1':
            label = example['アーティファクトの種類' if lang == 'ja' else 'Artifact family']
            by_id[example['Kumade catalog ID']].append(html.escape(label).replace('|', '&#124;'))
    if lang == 'ja':
        lines = [
            '## 比較表の数え方 { #checklist-coverage }', '',
            '[収集ツールの比較](../tool-comparison.md#how-we-counted-artifacts)では、各ツールの収集定義数ではなく、'
            '共通の[チェックリスト（CSV）](../collector-artifact-coverage.csv)でディスク上の証拠が何種類対象になるかを調べます。'
            '次の定義はそれぞれ複数の種類に対応します。', '',
            '| 収集定義 ID | 対応するチェック項目 |', '|---|---|',
        ]
    else:
        lines = [
            '## How the comparison counts artifacts { #checklist-coverage }', '',
            'The [collector comparison](../tool-comparison.md#how-we-counted-artifacts) uses the same '
            '[checklist](../collector-artifact-coverage.csv) for every tool and counts the disk artifact types '
            'each one targets by default. Each definition below covers more than one checklist type.', '',
            '| Catalog ID | Separate checklist items |', '|---|---|',
        ]
    separator = "、" if lang == "ja" else ", "
    for family, names in sorted(by_id.items()):
        if len(names) > 1:
            lines.append(f'| `{family}` | {separator.join(names)} |')
    lines += ['', (
        '端末ごとの収集状況は `Coverage.csv` で確認できます。[Windows 11 での測定例](../benchmarks/windows-11.md#default-collection)では、'
        '該当ファイルがなかった定義や、永続化の調査で追加された行について説明しています。'
        if lang == 'ja' else
        'Check `Coverage.csv` to see what was collected on a particular computer. '
        'The [Windows 11 example](../benchmarks/windows-11.md#default-collection) explains definitions with no matches '
        'and the extra row from persistence hunting.'
    ), '']
    return lines


def catalogue(lang='en'):
    data = yaml.safe_load((ROOT / 'artifacts/default.yaml').read_text())
    groups = defaultdict(list)
    for item in data['Artifacts']:
        groups[item['Category']].append(item)
    if lang == 'ja':
        lines = ['# アーティファクト一覧', '',
                 f"Kumade の内蔵カタログには **{len(data['Artifacts'])} 個の収集定義**があります。このページは、ドキュメントをビルドするたびに"
                 '[組み込みのカタログ](https://github.com/Yamato-Security/kumade/blob/main/artifacts/default.yaml)から生成されます。', '',
                 '収集定義は、1 つの ID にまとめたパスの検索条件です。`windows.dpapi`、`windows.thunderbird`、`windows.ai.*`、`windows.apps.*`、`windows.app-content.*`、`windows.comms.*`、`windows.comms-content.*`、`windows.browser-activity.*`、`windows.browser-content.*`、`windows.browser-profiles.*`、`windows.server-logs.*`、`windows.server-content.*`、`windows.software.*`、`windows.software-content.*`、`windows.appx-packages.*`、`windows.ntfs.mirror`、`windows.storage.*`、`windows.storage-content.*`、`windows.wsl.*`、`windows.vss-store-files.*`、`windows.security-logs.*`、`windows.security-content.*`、`windows.network-logs.*`、`windows.network-profiles.*`、`windows.print-jobs.*`、`windows.mobile-backups.*`、`windows.remote-logs.*`、`windows.remote-profiles.*`、`windows.remote-content.*`、`windows.remote-binaries.*`、`windows.system-logs.*`、`windows.system-traces.*`、`windows.wer-content.*`、`windows.account-logs.*`、`windows.account-profiles.*`、`windows.account-history.*`、`windows.startup-files.*`、`windows.startup-binaries.*`、`windows.driver-files.*`、`windows.wmi-backups.*`、`windows.file-activity.*`、`windows.transfer-history.*`、`windows.file-content.*`、`windows.sync-content.*`、`windows.execution-traces.*`、`windows.command-history.*`、`windows.command-output.*`、`windows.clipboard.*` は既定で無効です。`--ai` で [AI アシスタントの追加データ](ai-assistants.md)を収集します。'
                 'DPAPI のマスターキーと保存済みの資格情報は `-k`（`--dpapi`）を指定した場合だけ収集します。'
                 '実際に取得できるファイルは端末によって異なります。'
                 '稼働中のシステム情報や永続化の調査、オプションのスキャンは別に集計します。使用中のページファイルは `-m` で RAM と一緒に取得します。', '',
                 *checklist_coverage(lang),
                 '## パスの読み方 { #how-to-read-the-paths }', '',
                 '- **Volume** のパスは、選択した各ボリュームのルートからの相対パスです（例: `Windows/Prefetch/**`）。',
                 '- **Volume exclusions** は該当の定義に限り、指定パスを除外します。名前付きストリームの場合は、それを含むファイルのパスを照合します。',
                 '- **Profile** のパスは、検出した各プロファイルからの相対パスです。該当するサービスのプロファイルも含み、ログオン中のユーザーに限りません。',
                 '- **Profile roots** はユーザープロファイル内の起点です。それぞれの起点から **Under each root** の相対パスを照合します。',
                 '- **Raw NTFS** のパスは、ロック中のファイルや NTFS を直接読み取るときのメタファイルまたは名前付きストリームを示します。`:$J` は名前付きデータストリームを表します。',
                 '- 大文字と小文字は区別しません。`**` は配下のすべてのパスに一致します。標準のカタログの場所では、独自のアプリケーションのデータ、アクセスできないディレクトリ、リモートやクラウドにしかないデータを見逃すことがあります。',
                 '- データベースの収集定義では、ディレクトリのパターンが一致する場合はトランザクションログなども含みます。復旧に対応したパーサーのために、これらのファイルはまとめて保管してください。', '',
                 '```powershell', '.\\kumade.exe list-artifacts --builtin', '.\\kumade.exe collect --no-wizard --artifact windows.prefetch --artifact windows.srum -o E:\\Evidence', '```', '',
                 '`--artifact` を明示すると、ディスクの収集範囲を絞り込みます。稼働中のホストでは、`--no-live-info` を指定しない限り稼働中のシステム情報も収集します。'
                 '見つからなかったもの、スキップしたもの、一部だけのもの、失敗したものは `Coverage.csv`、`DiscoveryIssues.csv`、`Errors.csv` に記録されます。'
                 '[収集ガイド](index.md)と[検証](../output/verification.md)を参照してください。', '']
    else:
        lines = ['# Artifact catalogue', '',
                 f"Kumade ships **{len(data['Artifacts'])} collection definitions** in its built-in catalog. This reference is generated from "
                 '[the embedded catalogue](https://github.com/Yamato-Security/kumade/blob/main/artifacts/default.yaml) on every documentation build.', '',
                 'Each definition groups path patterns under one artifact ID. `windows.dpapi`, `windows.thunderbird`, `windows.ai.*`, `windows.apps.*`, `windows.app-content.*`, `windows.comms.*`, `windows.comms-content.*`, `windows.browser-activity.*`, `windows.browser-content.*`, `windows.browser-profiles.*`, `windows.server-logs.*`, `windows.server-content.*`, `windows.software.*`, `windows.software-content.*`, `windows.appx-packages.*`, `windows.ntfs.mirror`, `windows.storage.*`, `windows.storage-content.*`, `windows.wsl.*`, `windows.vss-store-files.*`, `windows.security-logs.*`, `windows.security-content.*`, `windows.network-logs.*`, `windows.network-profiles.*`, `windows.print-jobs.*`, `windows.mobile-backups.*`, `windows.remote-logs.*`, `windows.remote-profiles.*`, `windows.remote-content.*`, `windows.remote-binaries.*`, `windows.system-logs.*`, `windows.system-traces.*`, `windows.wer-content.*`, `windows.account-logs.*`, `windows.account-profiles.*`, `windows.account-history.*`, `windows.startup-files.*`, `windows.startup-binaries.*`, `windows.driver-files.*`, `windows.wmi-backups.*`, `windows.file-activity.*`, `windows.transfer-history.*`, `windows.file-content.*`, `windows.sync-content.*`, `windows.execution-traces.*`, `windows.command-history.*`, `windows.command-output.*` and `windows.clipboard.*` are off by default. '
                 'Use `--ai` for [additional AI assistant data](ai-assistants.md). Add `-k` (`--dpapi`) to collect DPAPI master keys and saved credentials. '
                 'Which files it can recover depends on the host. Live inventory, persistence hunting and optional scans '
                 'are counted separately. Use `-m` to acquire active pagefiles alongside RAM.', '',
                 *checklist_coverage(lang),
                 '## How to read the paths', '',
                 '- **Volume** paths are relative to each selected volume root, for example `Windows/Prefetch/**`.',
                 '- **Volume exclusions** remove matching paths from this definition only. For named streams, the path applies to the containing file.',
                 '- **Profile** paths are relative to each discovered profile, including applicable service profiles. They are not restricted to the logged-on user.',
                 '- **Profile roots** lists starting directories in each user profile. Match each **Under each root** path relative to each of those directories.',
                 '- **Raw NTFS** paths identify metafiles or named streams for the locked-file/raw reader. `:$J` identifies a named data stream.',
                 '- Matching is case-insensitive. `**` covers descendant paths. Standard catalogue locations can miss custom application stores, inaccessible directories or remote/cloud-only data.',
                 '- Database definitions include companion logs where the directory patterns match them. Retain those files together for recovery-aware parsers.', '',
                 '```powershell', '.\\kumade.exe list-artifacts --builtin', '.\\kumade.exe collect --no-wizard --artifact windows.prefetch --artifact windows.srum -o E:\\Evidence', '```', '',
                 'An explicit `--artifact` narrows disk scope. Live inventory still runs on a live host unless `--no-live-info` is supplied. '
                 '`Coverage.csv`, `DiscoveryIssues.csv` and `Errors.csv` explain missing, skipped, partial and failed collection. '
                 'See [collection guidance](index.md) and [verification](../output/verification.md).', '']
    for group, items in sorted(groups.items()):
        title = re.sub(r'(?<=[a-z])(?=[A-Z])', ' ', group)
        if group in ('AppX packages', 'WSL', 'VSS store files'):
            title = group
        if group == 'BrowserActivity':
            title = 'Browser history and download records'
        lines += ['## ' + title, '']
        if group in ('Applications', 'Application content'):
            name = 'apps' if group == 'Applications' else 'app-content'
            lines += [(f'通常の収集に追加するには `--{name}`、このグループに絞るには `-a windows.{name}` を指定します。[収集範囲と制限](apps.md)も参照してください。'
                       if lang == 'ja' else
                       f'Use `--{name}` to add these definitions or `-a windows.{name}` to select this group. See [application scope and limits](apps.md).'), '']
        if group in ('Communication activity', 'Communication content'):
            name = 'comms' if group == 'Communication activity' else 'comms-content'
            lines += [(f'通常の収集に追加するには `--{name}`、このグループに絞るには `-a windows.{name}` を指定します。[クライアント別の収集範囲](comms.md)も参照してください。'
                       if lang == 'ja' else
                       f'Use `--{name}` to add these definitions or `-a windows.{name}` to select this group. See [coverage by client](comms.md).'), '']
        if group == 'BrowserActivity':
            lines += [('主要なブラウザーの履歴は既定で収集します。詳しくは[ブラウザーの収集範囲](browsers.md)を参照してください。'
                       if lang == 'ja' else
                       'Core history is on by default. See [browser scope and migration](browsers.md).'), '']
        if group in ('Browser activity', 'Browser content', 'Browser profiles'):
            name = group.lower().replace(' ', '-')
            lines += [(f'通常の収集に追加するには `--{name}`、このグループに絞るには `-a windows.{name}` を指定します。[ブラウザーの収集範囲](browsers.md)も参照してください。'
                       if lang == 'ja' else
                       f'Use `--{name}` to add these definitions or `-a windows.{name}` to select this group. See [browser scope and migration](browsers.md).'), '']
        if group in ('Server logs', 'Server content'):
            name = group.lower().replace(' ', '-')
            lines += [(f'既定では無効です。通常の収集に追加するには `--{name}`、このグループに絞るには `-a windows.{name}` を指定します。[サーバーの収集範囲](servers.md)も参照してください。'
                       if lang == 'ja' else
                       f'Off by default. Use `--{name}` to add these definitions or `-a windows.{name}` to select this group. See [Windows server scope and limits](servers.md).'), '']
        if group in ('Software', 'Software content', 'AppX packages'):
            name = group.lower().replace(' ', '-')
            lines += [(f'既定では無効です。通常の収集に追加するには `--{name}`、このグループに絞るには `-a windows.{name}` を指定します。[ソフトウェアの収集範囲](software.md)も参照してください。'
                       if lang == 'ja' else
                       f'Off by default. Use `--{name}` to add these definitions or `-a windows.{name}` to select this group. See [software scope and limits](software.md).'), '']
        if group in ('Storage', 'Storage content', 'WSL', 'VSS store files'):
            name = group.lower().replace(' ', '-')
            lines += [(f'既定では無効です。通常の収集に追加するには `--{name}`、このグループに絞るには `-a windows.{name}` を指定します。[ストレージの収集範囲](storage.md)も参照してください。'
                       if lang == 'ja' else
                       f'Off by default. Use `--{name}` to add these definitions or `-a windows.{name}` to select this group. See [storage scope and limits](storage.md).'), '']
        if group in ('Security logs', 'Security content'):
            name = group.lower().replace(' ', '-')
            lines += [(f'既定では無効です。通常の収集に追加するには `--{name}`、このグループに絞るには `-a windows.{name}` を指定します。[セキュリティ製品の収集範囲と隔離ファイルの取り扱い](security.md)も参照してください。'
                       if lang == 'ja' else
                       f'Off by default. Use `--{name}` to add these definitions or `-a windows.{name}` to select this group. See [security products and handling quarantined files](security.md).'), '']
        if group in ('Network logs', 'Network profiles', 'Print jobs', 'Mobile backups'):
            name = group.lower().replace(' ', '-')
            lines += [(f'既定では無効です。通常の収集に追加するには `--{name}`、このグループに絞るには `-a windows.{name}` を指定します。[ネットワーク関連データの収集範囲と注意点](network.md)も参照してください。'
                       if lang == 'ja' else
                       f'Off by default. Use `--{name}` to add these definitions or `-a windows.{name}` to select this group. See [network evidence and privacy](network.md).'), '']
        if group in ('Remote logs', 'Remote profiles', 'Remote content', 'Remote binaries'):
            name = group.lower().replace(' ', '-')
            lines += [(f'既定では無効です。通常の収集に追加するには `--{name}`、このグループに絞るには `-a windows.{name}` を指定します。[リモートアクセスの収集範囲と注意点](remote.md)も参照してください。'
                       if lang == 'ja' else
                       f'Off by default. Use `--{name}` to add these definitions or `-a windows.{name}` to select this group. See [remote access evidence and privacy](remote.md).'), '']
        if group in ('System logs', 'System traces', 'WER content'):
            name = group.lower().replace(' ', '-')
            lines += [(f'既定では無効です。通常の収集に追加するには `--{name}`、このグループに絞るには `-a windows.{name}` を指定します。[Windows の診断ログ](logs.md)も参照してください。'
                       if lang == 'ja' else
                       f'Off by default. Use `--{name}` to add these definitions or `-a windows.{name}` to select this group. See [Windows diagnostic logs](logs.md).'), '']
        if group in ('Account logs', 'Account profiles', 'Account history'):
            name = group.lower().replace(' ', '-')
            lines += [(f'既定では無効です。通常の収集に追加するには `--{name}`、このグループに絞るには `-a windows.{name}` を指定します。[Windows のアカウント活動](accounts.md)も参照してください。'
                       if lang == 'ja' else
                       f'Off by default. Use `--{name}` to add these definitions or `-a windows.{name}` to select this group. See [account activity](accounts.md).'), '']
        if group in ('Startup files', 'Startup binaries', 'Driver files', 'WMI backups'):
            name = group.lower().replace(' ', '-')
            lines += [(f'既定では無効です。通常の収集に追加するには `--{name}`、このグループに絞るには `-a windows.{name}` を指定します。[Windows の永続化の証拠](persistence.md)も参照してください。'
                       if lang == 'ja' else
                       f'Off by default. Use `--{name}` to add these definitions or `-a windows.{name}` to select this group. See [persistence evidence](persistence.md).'), '']
        if group in ('File activity', 'Transfer history', 'File content', 'Sync content'):
            name = group.lower().replace(' ', '-')
            lines += [(f'既定では無効です。通常の収集に追加するには `--{name}`、このグループに絞るには `-a windows.{name}` を指定します。[Windows のファイル操作と転送](files.md)も参照してください。'
                       if lang == 'ja' else
                       f'Off by default. Use `--{name}` to add these definitions or `-a windows.{name}` to select this group. See [file activity and transfers](files.md).'), '']
        if group in ('Execution traces', 'Command history', 'Command output', 'Clipboard'):
            name = group.lower().replace(' ', '-')
            lines += [(f'既定では無効です。通常の収集に追加するには `--{name}`、このグループに絞るには `-a windows.{name}` を指定します。[Windows の実行履歴とコマンド履歴](execution.md)も参照してください。'
                       if lang == 'ja' else
                       f'Off by default. Use `--{name}` to add these definitions or `-a windows.{name}` to select this group. See [execution and command history](execution.md).'), '']
        if group == 'AI assistants':
            lines += [('通常の収集に追加するには `--ai`、このグループに絞るには `-a windows.ai` を指定します。[製品別の選択と注意点](ai-assistants.md)も参照してください。'
                       if lang == 'ja' else
                       'Use `--ai` to add these definitions or `-a windows.ai` to select this group. See [product selection and privacy](ai-assistants.md).'), '']
        for item in sorted(items, key=lambda i: i['Id']):
            header = '| 対象 | 一致するパス |' if lang == 'ja' else '| Source | Matching paths |'
            lines += ['### ' + item['Id'], '', item['Name'] + '.', '', header, '|---|---|']
            for key, label in [
                ('Patterns', 'Volume'),
                ('ExcludePatterns', 'Volume exclusions'),
                ('ProfileRoots', 'Profile roots'),
                ('ProfilePatterns', 'Under each root' if item.get('ProfileRoots') else 'Profile'),
                ('RawPaths', 'Raw NTFS'),
            ]:
                if item.get(key):
                    lines.append('| '+label+' | '+'<br>'.join(code(p)for p in item[key])+' |')
            if item['Id'] == 'windows.staging':
                if lang == 'ja':
                    lines += ['', '`System32` と `SysWOW64` 配下の SYSTEM プロファイルでは、`AppData/Local/Temp` とそのサブフォルダーにあるすべてのファイルを収集します。'
                              'その他のプロファイルでは、この定義の対象は同じフォルダーの直下にある `.txt` と `.log` ファイルだけです。'
                              '`Windows`、`Windows/Temp`、`Users/Public` では、各フォルダーの直下にあるファイルのうち、表に示した拡張子のものだけを収集します。', '',
                              '正規のインストーラーやログも対象になるため、不審なファイルかどうかを判断する際は、パス、タイムスタンプ、ファイルの内容を確認してください。']
                else:
                    lines += ['', 'For the SYSTEM profiles under `System32` and `SysWOW64`, Kumade collects all files in `AppData/Local/Temp` and its subfolders. '
                              'For other profiles, this definition matches only `.txt` and `.log` files directly in that folder. '
                              'In `Windows`, `Windows/Temp` and `Users/Public`, it matches only files directly in each folder with the extensions listed above.', '',
                              'Legitimate installers and logs can also match. Check the path, timestamps and contents before treating a file as suspicious.']
            if item['Id'] == 'windows.thunderbird':
                lines += ['', 'プロファイル全体には保存済みログイン情報も含まれるため、既定では収集しません。履歴やメールだけが必要な場合は、[通信関連の収集範囲](comms.md)を参照してください。'
                          if lang == 'ja' else 'Off by default. Full profiles include saved logins. For history or mail alone, see [communication scope](comms.md).']
            if item['Id'] == 'windows.dpapi':
                lines += ['', '既定では収集しません。`-k`（`--dpapi`）、ウィザードの質問への Yes、または `--artifact windows.dpapi` で収集します。'
                          if lang == 'ja' else 'Off by default. Collect it with `-k` (`--dpapi`), a Yes in the wizard or `--artifact windows.dpapi`.']
            if item['Id'] == 'windows.ransomware':
                lines += ['', 'Documents 直下のファイルを名前と拡張子で選びます。別の拡張子や保存場所が判明した場合はカスタムカタログに追加してください。'
                          if lang == 'ja' else 'Selection uses the filename and extension directly under Documents. Add incident-specific extensions or directories to a custom catalog when known.']
            if item['Id'] == 'windows.iis':
                if lang == 'ja':
                    lines += ['', '有効な IIS 構成で指定されたボリュームから、サイト別の HTTP・FTP ログ、集中ログ、失敗した要求のトレースを収集します。'
                              '元のドライブを特定できない場合や、ネットワーク共有、読み取れない構成ファイルがある場合は、`DiscoveryIssues.csv` を確認してください。']
                else:
                    lines += ['', 'Collects per-site HTTP and FTP logs, central logs and Failed Request Tracing files on the volume identified by the active IIS configuration. '
                              'Check `DiscoveryIssues.csv` for unknown drive mappings, network shares and unreadable configuration files.']
            if item['Id'] == 'windows.dc':
                if lang == 'ja':
                    lines += ['', 'レジストリの `NTDS\\Parameters` で `ntds.dit`、トランザクションログ、チェックポイントファイルの保存先が変更されている場合は、そのフォルダーにあるデータベースのファイル（`ntds.dit`、`edb*.log`、`edb*.jrs`、`edb.chk`、`temp.edb`、`*.jfm`）も収集します。'
                              '保存先が見つからない場合や、元のドライブを特定できない場合、ネットワーク共有が指定されている場合、`SYSTEM` ハイブを読み取れない、または復旧できない場合は、`DiscoveryIssues.csv` を確認してください。オフラインでの解析には `windows.dc` と一緒に `windows.registry.system` も収集してください。']
                else:
                    lines += ['', 'Also collects the database files (`ntds.dit`, `edb*.log`, `edb*.jrs`, `edb.chk`, `temp.edb` and `*.jfm`) in the folders that the registry\'s `NTDS\\Parameters` names for `ntds.dit`, its transaction logs and its checkpoint file. '
                              'Check `DiscoveryIssues.csv` for missing or unmappable paths, network shares, or a `SYSTEM` hive that cannot be read or recovered. For offline analysis, include `windows.registry.system` alongside `windows.dc`.']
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
