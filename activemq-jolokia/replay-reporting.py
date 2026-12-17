#!/usr/bin/env python3
"""Replay existing native probes while changing only registration reporting mode."""

import argparse
import json
from pathlib import Path
import re
import sys

from effects import prepare_target, selected_action, selected_xml, target_state

FIXTURE = Path(__file__).resolve().parent
SUPPORT = Path(__file__).resolve().parents[1] / 'support'
sys.path.insert(0, str(SUPPORT))
from local_xml import LocalXml
from published_chains import checked, digest, portable


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--comparison-directory', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--reporting-mode', choices=['Throw', 'Warn'], default='Throw')
    args = parser.parse_args()
    comparison = args.comparison_directory.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    original = json.loads((comparison / 'observed.json').read_text())
    effect = original['effect']
    target = Path(original['owned_target'])
    assert target.parent == comparison and not target.is_symlink()
    documents = {('/' + name + '.xml'): (comparison / (name + '.xml')).read_bytes()
                 for name in ('ordinary', 'probe')}
    expected_probe = selected_xml(effect, target)
    assert documents['/probe.xml'] == expected_probe
    assert documents['/ordinary.xml'] == (FIXTURE / 'inputs/ordinary.xml').read_bytes()
    for name, value in original['fixture_sources'].items():
        assert digest(FIXTURE / name) == value
    assert digest(FIXTURE / 'effects.py') == original['effect_helper_sha256']
    matches = re.findall(r'http://127\.0\.0\.1:(\d+)/probe\.xml', original['selected_connector_uri'])
    assert len(matches) == 1
    report = {'case': original['case'], 'effect': effect, 'reporting_mode': args.reporting_mode,
              'original_observation_sha256': digest(comparison / 'observed.json'),
              'replay_runner_sha256': digest(Path(__file__)),
              'xml_helper_sha256': digest(SUPPORT / 'local_xml.py'),
              'runs': {}, 'additional_native_builds': 0}

    def save():
        (output / 'observed.json').write_text(json.dumps(report, indent=2) + '\n')
        cleaned = portable(report, [(str(FIXTURE), '${FIXTURE}'), (str(comparison), '${COMPARISON}'),
                                    (str(output), '${OUTPUT}')])
        (output / 'observed-portable.json').write_text(json.dumps(cleaned, indent=2) + '\n')

    with LocalXml(documents, port=int(matches[0])) as server:
        for side, variant in original['variants'].items():
            for flavor, build in variant['builds'].items():
                binary = comparison / side / ('native-' + flavor)
                assert digest(binary) == build['binary_sha256']
                command = variant['runs'][flavor + '-probe']['command'].copy()
                assert Path(command[0]).resolve() == binary
                assert Path(command[-2]).resolve() == target and command[-1] == effect
                old = '-XX:MissingRegistrationReportingMode=Warn'
                assert command.count(old) == 1
                command[command.index(old)] = '-XX:MissingRegistrationReportingMode=' + args.reporting_mode
                target_before = prepare_target(target, effect)
                before = len(server.events)
                label = side + '-' + flavor
                result = checked(command, output / (label + '.log'), 90)
                result['xml_requests'] = server.events[before:]
                expected = side == 'affected' and flavor == 'process-invocation'
                result['target_before'] = target_before
                result['target_after'] = target_state(target)
                result['selected_process'] = selected_action(effect, result['target_after'])
                assert 'FAULT=' + str(result['selected_process']).lower() in result['output']
                result['same_effect_as_original'] = result['selected_process'] == expected
                report['runs'][label] = result
                save()
                if not expected:
                    assert result['target_after'] == target_before, 'Blocked run changed the owned target'
                for control in ('DIRECT_PROCESS=true', 'ORDINARY_JMS_BEFORE=true', 'ORDINARY_RUNTIME_XML=true',
                                'HTTP_anonymous=401', 'ORDINARY_JOLOKIA_MANAGEMENT=true',
                                'ORDINARY_NETWORK_FORWARDING=true', 'ORDINARY_JMS_AFTER=true'):
                    assert control in result['output'], result['output'][-6000:]
                requested = [event['path'] for event in result['xml_requests']]
                assert '/ordinary.xml' in requested, requested
                if side == 'affected':
                    assert '/probe.xml' in requested, requested
                    if flavor != 'process-invocation':
                        member = ('java.lang.ProcessBuilder(java.util.List)' if flavor == 'restricted'
                                  else 'java.lang.ProcessBuilder.start()')
                        assert ('MissingReflectionRegistrationError' in result['output']
                                and member in result['output']), result['output'][-6000:]
                else:
                    assert '/probe.xml' not in requested, requested
                    assert 'VM scheme is not allowed' in result['output'], result['output'][-6000:]
                print(json.dumps({'side': side, 'policy': flavor, 'reporting_mode': args.reporting_mode,
                                  'selected_process': result['selected_process'],
                                  'same_effect_as_original': result['same_effect_as_original']}), flush=True)
    report['all_effects_match_original'] = all(value['same_effect_as_original'] for value in report['runs'].values())
    save()
    if not report['all_effects_match_original']:
        raise SystemExit('The reporting-mode replay changed a selected effect; inspect its recorded observations.')


if __name__ == '__main__':
    main()
