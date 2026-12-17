"""Small shared build and evidence helpers for published-chain comparisons."""

import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET

import subprocess
import time


def run(command, output, timeout=180):
    start = time.monotonic()
    with output.open('w') as log:
        result = subprocess.run(list(map(str, command)), cwd=output.parent, stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
    return {'command': list(map(str, command)), 'exit': result.returncode, 'seconds': round(time.monotonic() - start, 2), 'output': output.read_text()}


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def checked(command, log, timeout=180):
    result = run(command, log, timeout)
    if result['exit'] != 0:
        raise RuntimeError(f'{Path(log).name}: exit {result["exit"]}\n{result["output"][-3500:]}')
    return result


def resolve(dependencies, output, expected=None):
    output.mkdir(parents=True, exist_ok=True)
    project = ET.Element('project')
    for key, value in [('modelVersion', '4.0.0'), ('groupId', 'investigation'),
                       ('artifactId', 'published-chain'), ('version', '1')]:
        ET.SubElement(project, key).text = value
    node = ET.SubElement(project, 'dependencies')
    for item in dependencies:
        dependency = ET.SubElement(node, 'dependency')
        for key in ('groupId', 'artifactId', 'version'):
            ET.SubElement(dependency, key).text = item[key]
    pom = output / 'pom.xml'
    ET.ElementTree(project).write(pom, encoding='unicode')
    library = output / 'lib'
    checked(['mvn', '-q', '-f', pom, 'dependency:copy-dependencies',
             '-DincludeScope=runtime', '-DoutputDirectory=' + str(library)],
            output / 'resolve.log', 300)
    identities = {p.name: digest(p) for p in sorted(library.glob('*.jar'))}
    if expected is not None and identities != expected:
        raise AssertionError('Resolved dependencies differ from the fixture lock')
    return identities


def compile_sources(fixture, output, java_home):
    classes = output / 'classes'
    classes.mkdir()
    libraries = sorted((output / 'lib').glob('*.jar'))
    sources = sorted((fixture / 'src').rglob('*.java'))
    classpath = ':'.join(str(p) for p in libraries)
    checked([java_home / 'bin/javac', '-cp', classpath, '-d', classes, *sources],
            output / 'javac.log')
    return str(classes) + ':' + classpath


def build(java_home, classpath, main, output, agent, policy, extra=(), builder_heap='3g', metadata_directories=()):
    binary = output / ('native-' + policy.stem)
    configuration = ','.join(str(path) for path in (agent, *metadata_directories))
    result = checked([java_home / 'bin/native-image', '-O0', '-march=compatibility',
                      '--parallelism=2', '-J-Xmx' + builder_heap, '--no-fallback',
                      '--exact-reachability-metadata',
                      '-H:+PrintAnalysisCallTree', '-H:PrintAnalysisCallTreeType=CSV',
                      '-H:ConfigurationFileDirectories=' + configuration,
                      '-H:ReflectionConfigurationFiles=' + str(policy),
                      *extra, '-cp', classpath, main, binary],
                     output / ('build-' + policy.stem + '.log'), 1200)
    result['binary_sha256'] = digest(binary)
    result['policy_sha256'] = digest(policy)
    return binary, result


def portable(value, substitutions):
    if isinstance(value, str):
        for original, replacement in sorted(substitutions, key=lambda pair: -len(pair[0])):
            value = value.replace(original, replacement)
        return value
    if isinstance(value, list):
        return [portable(item, substitutions) for item in value]
    if isinstance(value, dict):
        return {key: portable(item, substitutions) for key, item in value.items()}
    return value


def snapshot(fixture, output, java_home, report):
    report['fixture_sources'] = {str(p.relative_to(fixture)): digest(p)
                                 for p in sorted((fixture / 'src').rglob('*.java'))}
    report['fixture_inputs'] = {str(p.relative_to(fixture)): digest(p)
                                for p in sorted((fixture / 'inputs').glob('*')) if p.is_file()}
    classes = output / 'classes'
    if classes.is_dir():
        report['class_sha256'] = {str(p.relative_to(classes)): digest(p)
                                  for p in sorted(classes.rglob('*.class'))}
    report['runner_sha256'] = digest(fixture / 'run.py')
    report['shared_helper_sha256'] = digest(Path(__file__))
    (output / 'observed.json').write_text(json.dumps(report, indent=2) + '\n')
    cleaned = portable(report, [(str(fixture), '${FIXTURE}'), (str(output), '${OUTPUT}'),
                                (str(java_home), '${JAVA_HOME}')])
    (output / 'observed-portable.json').write_text(json.dumps(cleaned, indent=2) + '\n')
