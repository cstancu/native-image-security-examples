# A Smaller Attack Surface With GraalVM Native Image

*How closed-world builds and restricted dynamic access can break vulnerability chains.*

Runnable companions to the article, using disclosed vulnerabilities with upstream fixes. Keep production dependencies patched; these examples deliberately select affected versions to demonstrate additional defenses.

| Example | Selected effect | Native Image boundary |
| --- | --- | --- |
| [Jackson → pgJDBC](jackson-pgjdbc/README.md) | Malicious JSON changes protected settings; an unintended constructor empties a generated file. | Reflective constructor invocation is unavailable. |
| [ActiveMQ / Jolokia → Spring XML](activemq-jolokia/README.md) | Authenticated connector management reaches an XML-selected process that deletes generated application data. | Successive constructor and method invocation restrictions. |
| [Avatica → XML parsing](avatica/README.md) | An unused client factory selects an XML constructor that discloses a generated file to a loopback receiver. | The unused vulnerable factory is omitted entirely. |

## Requirements

Run the commands from the directory containing this README.

Use Linux x86_64, Python 3.10+, Maven, and a GraalVM JDK with `native-image`, its tracing agent and a supported C toolchain. The ActiveMQ example also uses `/usr/bin/printf` and `/usr/bin/rm`; its optional marker variant uses `/usr/bin/touch`.

```sh
export JAVA_HOME=/path/to/graalvm
```

The recorded native comparisons use released Oracle GraalVM `25.0.5.1+4.1` (JDK `25.0.5.1`, LTS), GCC `15.2.0` and Linux x86_64. Get the [25.0 LTS distribution](https://www.graalvm.org/downloads/). Metadata and build options can vary between GraalVM releases.

## Scope

The first example reads a local JSON file and constructs the application flow explicitly; it does not demonstrate a deployed endpoint. The Avatica example supplies activation of an otherwise unused factory. These prerequisites are part of the examples, not consequences of merely having the dependencies installed.

All effects use generated files, owned loopback services and short-lived test processes. No real security configuration or external receiver is targeted. The selected application functionality must keep working: registering a needed dynamic operation can also restore an unwanted action. Native Image does not repair faulty library validation or provide a filesystem sandbox.

Dependency versions are pinned by coordinates and SHA-256 locks. Fixed versions are comparison controls; they are not current deployment recommendations.

## License

The original example code is licensed under the [MIT License](LICENSE). Third-party material retains its own licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## References

- [Native Image reachability metadata](https://www.graalvm.org/jdk25/reference-manual/native-image/metadata/).
