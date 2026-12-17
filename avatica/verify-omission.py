#!/usr/bin/env python3
"""Check vulnerable-factory omission in the factory-profile build reports."""
import argparse
import hashlib
import json
from pathlib import Path


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='Completed factory-omission comparison directory')
    args = parser.parse_args()
    root = args.output.resolve()
    results = json.loads((root / 'results.json').read_text())
    factory = 'org.apache.calcite.avatica.remote.AvaticaHttpClientFactoryImpl'
    xml = 'org.apache.commons.configuration.XMLConfiguration'
    audit = []
    for build in results['builds']:
        directory = root / build['name']
        assert sha(directory / 'probe') == build['sha256'], 'Executable differs from recorded build'
        reports = []
        for prefix in ['universe_analysis_', 'universe_compilation_', 'used_classes_']:
            matches = [p for p in directory.rglob('*.txt') if p.name.startswith(prefix)]
            assert len(matches) == 1, (build['name'], prefix, len(matches))
            path = matches[0]
            text = path.read_text()
            present = factory in text
            assert present == (build['policy'] == 'diagnostic'), (build['name'], path.name)
            assert xml in text, 'Required XML class missing'
            reports.append({'name': path.name, 'sha256': sha(path), 'factory_present': present, 'xml_present': True})
        audit.append({'build': build['name'], 'binary_sha256': build['sha256'], 'reports': reports})
        print(build['name'] + ': factory ' + ('omitted' if build['policy'] == 'restricted' else 'retained') + '; XML retained')
    assert len(audit) == 3
    (root / 'omission-audit.json').write_text(json.dumps(audit, indent=2) + '\n')


if __name__ == '__main__':
    main()
