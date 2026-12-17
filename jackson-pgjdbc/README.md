# Jackson → pgJDBC

This experiment connects Jackson CVE-2026-54515 to pgJDBC CVE-2022-21724. See the shared [requirements](../README.md#requirements).

Run these commands from the examples directory, choosing fresh output directories:

```sh
# Check affected and fixed components with the selected Java runtime.
python3 jackson-pgjdbc/run.py --java-only --output target/jackson-java

# Also build and run both Native Image configurations.
python3 jackson-pgjdbc/run.py --output target/jackson-comparison
```

The full comparison runs 48 application processes and builds eight native executables. Each runner asserts its expected outcomes; failure exits nonzero. Output, downloaded dependencies and binaries stay under the chosen directory, outside version control.

| Component configuration | Jackson Databind | pgJDBC | Reference runtime | Native Image, restricted | Native Image, constructor registered |
| --- | --- | --- | --- | --- | --- |
| `affected` | `2.18.3` | `42.3.1` | File emptied | File intact | File emptied |
| `jackson-fixed` | `2.18.9` | `42.3.1` | Intact | Intact | Intact |
| `jdbc-fixed` | `2.18.3` | `42.3.2` | Intact | Intact | Intact |
| `both-fixed` | `2.18.9` | `42.3.2` | Intact | Intact | Intact |

Ordinary JSON binding, the approved factory, direct file construction, class lookup and constructor query work. The native policies differ only in invocation access to `FileOutputStream(String)`. Fixing either library independently prevents this chain.

The shared [ordinary metadata](metadata/ordinary/reachability-metadata.json) supports Jackson's data-class inspection and pgJDBC's constructor lookups on GraalVM 25 LTS. Only the diagnostic policy enables reflective invocation of `FileOutputStream(String)`.

- [Application code](src/investigation/ConnectionChain.java) and [approved socket factory](src/investigation/ApprovedSocketFactory.java).
- [Normal JSON](inputs/normal.json) and [probe JSON](inputs/probe.json). The runner replaces `@CANARY@` with a newly created scratch-file path.
- [Application metadata](metadata/restricted.json), [diagnostic constructor registration](metadata/registered-constructor.json) and [ordinary library metadata](metadata/ordinary/reachability-metadata.json).
- [Dependency lock](dependency-sha256.json) and [recorded comparison](results.json).

Use `--variant affected` for one dependency combination or `--policy restricted` for one native policy. `python3 jackson-pgjdbc/run.py --help` lists all options. The `--hotspot-only` alias and result keys named `hotspot` identify the Java-launcher path; they do not require that VM implementation.

## Isolating reflective invocation

The restricted executable retains `FileOutputStream` for direct file output and permits class lookup and constructor query, but not reflective invocation of its String constructor.
To verify that this restriction stops the attack, a second Native Image build changes only the constructor-invocation registration.
The application source, malicious input and library versions remain unchanged.
The added `methods` declaration grants invocation access to the String constructor, named `<init>` in the [diagnostic metadata](metadata/registered-constructor.json):

```json
{
  "name": "java.io.FileOutputStream",
  "methods": [
    {"name": "<init>", "parameterTypes": ["java.lang.String"]}
  ]
}
```

With both libraries affected, this diagnostic build truncates the file, just as the reference runtime does.
The Jackson binding fault remains in the restricted build; unavailable reflective invocation prevents the constructor's destructive side effect.
The result depends on the executable's effective dynamic-access configuration; other native applications may register this constructor.

The table above also compares each library patched independently.
Jackson Databind `2.18.9` [preserves the field exclusions](https://github.com/FasterXML/jackson-databind/commit/0e1b0b211f7a53baa62ba2f4c9bd006c7bf4d5fa), while pgJDBC `42.3.2` [checks the selected class against the expected type](https://github.com/pgjdbc/pgjdbc/blob/REL42.3.2/pgjdbc/src/main/java/org/postgresql/util/ObjectFactory.java) before invoking its constructor.
Fixing either library breaks this chain even when reflective invocation is available.

The [recorded results](results.json) were collected on Linux x86_64 with released Oracle GraalVM `25.0.5.1+4.1` (JDK `25.0.5.1`, LTS).

## References

- [Jackson CVE-2026-54515](https://github.com/FasterXML/jackson-databind/security/advisories/GHSA-5jmj-h7xm-6q6v).
- [pgJDBC CVE-2022-21724](https://github.com/pgjdbc/pgjdbc/security/advisories/GHSA-v7wg-cpwc-24m4).
- [Native Image reachability metadata](https://www.graalvm.org/jdk25/reference-manual/native-image/metadata/).
