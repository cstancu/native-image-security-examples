#!/usr/bin/env python3
"""Compare a connected JSON-binding/JDBC-construction chain on synthetic files."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import time
import xml.etree.ElementTree as ET

FIXTURE = Path(__file__).resolve().parent


def run(command, output, timeout=180):
    start = time.monotonic()
    with output.open('w') as log:
        result = subprocess.run(list(map(str, command)), cwd=output.parent,
                                stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
    return {'command': list(map(str, command)), 'exit': result.returncode,
            'seconds': round(time.monotonic() - start, 2), 'output': output.read_text()}

VERSIONS = {
    'affected': ('2.18.3', '42.3.1'),
    'jackson-fixed': ('2.18.9', '42.3.1'),
    'jdbc-fixed': ('2.18.3', '42.3.2'),
    'both-fixed': ('2.18.9', '42.3.2'),
}
POLICIES = ['restricted', 'registered-constructor']


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compare(variant, args):
    directory = args.output / variant
    library = directory / 'lib'
    library.mkdir(parents=True, exist_ok=True)
    jackson, jdbc = VERSIONS[variant]
    project = ET.Element('project')
    for key, value in [('modelVersion', '4.0.0'), ('groupId', 'investigation'),
                       ('artifactId', 'connected-chain'), ('version', '1')]:
        ET.SubElement(project, key).text = value
    dependencies = ET.SubElement(project, 'dependencies')
    for group, name, version in [('com.fasterxml.jackson.core', 'jackson-databind', jackson),
                                 ('com.fasterxml.jackson.core', 'jackson-core', '2.18.3'),
                                 ('com.fasterxml.jackson.core', 'jackson-annotations', '2.18.3'),
                                 ('org.postgresql', 'postgresql', jdbc)]:
        dependency = ET.SubElement(dependencies, 'dependency')
        for key, value in [('groupId', group), ('artifactId', name), ('version', version)]:
            ET.SubElement(dependency, key).text = value
    ET.ElementTree(project).write(directory / 'pom.xml', encoding='unicode')
    resolution = run(['mvn', '-q', '-f', directory / 'pom.xml', 'dependency:copy-dependencies',
                      '-DincludeScope=runtime', '-DoutputDirectory=' + str(library)], directory / 'resolve.log', 240)
    assert resolution['exit'] == 0, resolution['output'][-1500:]
    locked = json.loads((FIXTURE / 'dependency-sha256.json').read_text())[variant]
    assert {p.name: sha(p) for p in library.glob('*.jar')} == locked, 'Dependency identity mismatch'
    classes = directory / 'classes'
    classes.mkdir(exist_ok=True)
    sources = [FIXTURE / 'src/investigation/ConnectionChain.java',
               FIXTURE / 'src/investigation/ApprovedSocketFactory.java']
    cp = ':'.join(map(str, sorted(library.glob('*.jar'))))
    compilation = run([args.java_home / 'bin/javac', '-cp', cp, '-d', classes, *sources], directory / 'javac.log')
    assert compilation['exit'] == 0, compilation['output'][-1500:]
    cp = str(classes) + ':' + cp
    report = {'variant': variant, 'jackson_databind': jackson, 'postgresql': jdbc,
              'sources': {str(p.relative_to(FIXTURE)): sha(p) for p in sources},
              'runner_sha256': sha(Path(__file__)),
              'ordinary_metadata_sha256': sha(FIXTURE / 'metadata/ordinary/reachability-metadata.json'),
              'inputs': {p.name: sha(p) for p in (FIXTURE / 'inputs').glob('*.json')},
              'dependencies': {p.name: sha(p) for p in sorted(library.glob('*.jar'))},
              'builds': {}, 'runs': {}}

    def save():
        (directory / 'observed.json').write_text(json.dumps(report, indent=2) + '\n')

    def execute(label, command):
        for mode in ['normal', 'baseline', 'bind-only', 'attack']:
            data = FIXTURE / 'inputs' / ('normal.json' if mode == 'normal' else 'probe.json')
            work = directory / (label + '-' + mode)
            assert not work.exists(), 'Use a fresh output directory: ' + str(work)
            result = run([*command, mode, data, work, 'java.io.FileOutputStream'], directory / (label + '-' + mode + '.log'))
            report['runs'][label + '-' + mode] = result
            save()
            output = result['output']
            assert result['exit'] == 0, output[-2000:]
            expected_override = jackson == '2.18.3' and mode in ['bind-only', 'attack']
            expected_fault = variant == 'affected' and mode == 'attack' and label != 'restricted'
            assert f'PROTECTED_SETTINGS_OVERRIDDEN={str(expected_override).lower()}' in output, output
            assert f'FAULT={str(expected_fault).lower()}' in output, output
            if variant == 'affected' and mode == 'attack' and label == 'restricted':
                failures = [line for line in output.splitlines()
                            if line.startswith('FAILURE=org.graalvm.nativeimage.MissingReflectionRegistrationError:')]
                assert any('java.io.FileOutputStream' in line and 'java.lang.String' in line
                           for line in failures), output
            assert 'DIRECT_CONSTRUCTION=true' in output and 'CONSTRUCTOR_QUERY=public java.io.FileOutputStream(java.lang.String)' in output, output
            if not expected_override and mode != 'bind-only':
                assert 'APPROVED_FACTORY=true' in output, output
            canary = work / 'private-canary.txt'
            actual = canary.read_bytes()
            assert actual == (b'' if expected_fault else b'synthetic application-owned canary\n')
            result['canary_sha256'] = sha(canary)
            result['approved_output_sha256'] = sha(work / 'approved-output.txt')
            save()

    execute('hotspot', [args.java_home / 'bin/java', '-Xmx128m', '-cp', cp, 'investigation.ConnectionChain'])
    if not args.hotspot_only:
        for policy in args.policy or POLICIES:
            metadata = FIXTURE / 'metadata' / (policy + '.json')
            binary = directory / ('native-' + policy)
            build = run([args.java_home / 'bin/native-image', '-O0', '-march=compatibility', '--parallelism=2',
                         '-J-Xmx3g', '--no-fallback', '--exact-reachability-metadata',
                         '-H:+PrintAnalysisCallTree', '-H:PrintAnalysisCallTreeType=CSV',
                         '-H:IncludeResourceBundles=org.postgresql.translation.messages',
                         '-H:ConfigurationFileDirectories=' + str(FIXTURE / 'metadata/ordinary'),
                         '-H:ReflectionConfigurationFiles=' + str(metadata), '-cp', cp,
                         'investigation.ConnectionChain', binary], directory / ('build-' + policy + '.log'), 900)
            report['builds'][policy] = build
            build['metadata_sha256'] = sha(metadata)
            save()
            assert build['exit'] == 0, build['output'][-3000:]
            build['binary_sha256'] = sha(binary)
            execute(policy, [binary, '-Xmx128m', '-XX:MissingRegistrationReportingMode=Throw'])
    save()
    print(json.dumps({'variant': variant, 'runs': len(report['runs']), 'binaries': len(report['builds']), 'passed': True}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--java-home', type=Path, default=Path(os.environ['JAVA_HOME']) if os.environ.get('JAVA_HOME') else None)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--variant', choices=VERSIONS, action='append')
    parser.add_argument('--policy', choices=POLICIES, action='append')
    parser.add_argument('--java-only', '--hotspot-only', dest='hotspot_only', action='store_true', help='Run with the selected Java runtime; skip Native Image')
    args = parser.parse_args()
    if args.java_home is None:
        parser.error('Set JAVA_HOME or --java-home')
    args.java_home = args.java_home.resolve()
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    environment = {'system': platform.system(), 'machine': platform.machine(),
                   'java': run([args.java_home / 'bin/java', '-version'], args.output / 'java-version.log')['output'],
                   'python': platform.python_version()}
    if not args.hotspot_only:
        environment['native_image'] = run([args.java_home / 'bin/native-image', '--version'], args.output / 'native-version.log')['output']
    (args.output / 'environment.json').write_text(json.dumps(environment, indent=2) + '\n')
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda variant: compare(variant, args), args.variant or VERSIONS))


if __name__ == '__main__':
    main()
