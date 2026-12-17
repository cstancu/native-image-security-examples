"""Owned targets for the XML-selected process and its original marker control."""

import hashlib
from html import escape
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent
CONTENTS = {
    'config/settings.json': b'{"feature":"enabled"}\n',
    'saved/records.csv': b'id,value\n1,owned-test-record\n',
    'README.txt': b'Disposable fixture data.\n',
}


def prepare_target(target, effect):
    assert not target.is_symlink()
    if effect == 'marker':
        target.unlink(missing_ok=True)
    else:
        target.mkdir(exist_ok=True)
        for name, contents in CONTENTS.items():
            path = target / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(contents)
    return target_state(target)


def target_state(target):
    if not target.exists():
        return {'exists': False}
    if target.is_dir():
        return {'exists': True, 'kind': 'directory',
                'files_sha256': {str(path.relative_to(target)): hashlib.sha256(path.read_bytes()).hexdigest()
                                 for path in sorted(target.rglob('*')) if path.is_file()}}
    return {'exists': True, 'kind': 'file', 'size': target.stat().st_size,
            'sha256': hashlib.sha256(target.read_bytes()).hexdigest()}


def selected_action(effect, state):
    if effect == 'delete':
        return not state['exists']
    return state.get('kind') == 'file' and state['size'] == 0


def selected_xml(effect, target):
    name, placeholder = ('probe.xml', '@SELECTED_TARGET@') if effect == 'delete' else ('marker.xml', '@SELECTED_MARKER@')
    return (FIXTURE / 'inputs' / name).read_text().replace(placeholder, escape(str(target))).encode()
