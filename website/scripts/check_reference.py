"""Check command/catalogue coverage and readable documentation source."""
import csv
import json
from pathlib import Path
import re
import tomllib

import yaml

ROOT = Path(__file__).resolve().parents[2]


def check_coverage(catalogue):
    with (ROOT / 'docs/collector-artifact-coverage.csv').open(encoding='utf-8-sig', newline='') as f:
        reader = csv.DictReader(f)
        columns = reader.fieldnames
        tools = columns[columns.index('Kumade'):columns.index('Kumade catalog ID')]
        rows = list(reader)
    ids = {item['Id'] for item in catalogue}
    assert len({r['Example Windows path'].casefold() for r in rows}) == len(rows), 'Duplicate example path'
    for row in rows:
        assert all(row[t] in ('0', '1') for t in tools), row
        entry = row['Kumade catalog ID']
        assert (entry in ids if row['Kumade'] == '1' else entry == ''), row
    # One catalog ID can account for several different forensic uses.
    totals = [sum(int(row[t]) for row in rows) for t in tools]
    scores = [str(hits) for hits in totals]
    # The row label names the checklist size, so the cells hold only each tool's count.
    checklist_label = rf'(?:\b{len(rows)} artifact types|ディスク上の {len(rows)} 種類)'
    definition_count = rf'\b{len(ids)} (?:catalog definitions|collection definitions|個の収集定義)'
    for source in ('README.md', 'README-Japanese.md', 'docs/tool-comparison.md', 'docs/tool-comparison.ja.md'):
        text = (ROOT / source).read_text(encoding='utf-8')
        tables = [line for line in text.splitlines() if line.startswith('|')]
        coverage_rows = [
            [cell.strip() for cell in line.strip('|').split('|')]
            for line in tables
        ]
        assert any(
            re.search(checklist_label, cells[0]) and [cell.rstrip('†') for cell in cells[1:]] == scores
            for cells in coverage_rows
        ), f'{source}: expected coverage {scores}'
        assert re.search(definition_count, text), f'{source}: expected {len(ids)} collection definitions'
        japanese = 'Japanese' in source or source.endswith('.ja.md')
        if totals[0] == len(rows):
            coverage = f'全 {len(rows)} 種類' if japanese else f'all {len(rows)}'
        else:
            coverage = (f'{len(rows)} 種類中 {totals[0]} 種類' if japanese
                        else f'{totals[0]} of {len(rows)}')
        assert coverage in text, f'{source}: expected {coverage} in the explanation'
        if source.startswith('docs/'):
            category = '分類' if japanese else 'Category'
            groups = {}
            for row in rows:
                groups.setdefault(row[category], []).append(row)
            groups['合計' if japanese else 'Total'] = rows
            cells = [[cell.strip(' *') for cell in line.strip('|').split('|')] for line in tables]
            for label, group in groups.items():
                expected = [label, str(len(group)), *(str(sum(int(r[t]) for r in group)) for t in tools)]
                assert expected in cells, f'{source}: expected {expected}'
    print(f'Checked {totals[0]}/{len(rows)} default types against the catalog and comparison tables.')


def main():
    source = (ROOT/'src/main.rs').read_text()
    block = source.split('enum Command {',1)[1].split('\n}\n',1)[0]
    variants = re.findall(r'^    ([A-Z][A-Za-z0-9]*)\s*(?:[({,])', block, re.M)
    names = sorted(re.sub(r'(?<=[a-z])(?=[A-Z])','-',v).lower()for v in variants)
    reference = json.loads((ROOT/'website/command-reference.json').read_text())
    assert names == sorted(reference['Commands']), 'Refresh command pages after changing the command enum'
    version = tomllib.loads((ROOT/'Cargo.toml').read_text())['package']['version']
    assert reference['Version'] == 'kumade '+version, 'Refresh command help after changing the version'
    for name in names:
        assert (ROOT/f'docs/commands/{name}.md').is_file(),name
        help_path = ROOT/f'docs/commands/help/{name}.txt'
        assert re.search(r'^Usage: kumade(?:\.exe)? '+re.escape(name)+r'\b', help_path.read_text(encoding='utf-8'), re.M), name
    catalogue = yaml.safe_load((ROOT/'artifacts/default.yaml').read_text())['Artifacts']
    assert len({a['Id']for a in catalogue}) == len(catalogue)
    check_coverage(catalogue)
    datasets = json.loads((ROOT/'src/live_info/datasets.json').read_text())
    assert len({d['Name']for d in datasets}) == len(datasets)
    for path in (ROOT/'docs').rglob('*.md'):
        value = path.read_text()
        assert not any(ord(c)<32 and c not in '\n\r\t'for c in value),path
    print(f'Checked {len(names)} commands, {len(catalogue)} collection definitions and {len(datasets)} live datasets.')


if __name__ == '__main__':
    main()
