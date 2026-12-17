# Avatica: removing the unused vulnerable factory

CVE-2022-36364 affects Avatica's runtime HTTP-client selection. Version `1.21.0` invokes the selected URL constructor before checking whether the object is an `AvaticaHttpClient`. Version `1.22.0` checks the type first.

This example's normal workload directly constructs a fixed HTTP-client implementation. It does not need `AvaticaHttpClientFactoryImpl`. The test explicitly supplies reflective activation of that otherwise unused factory, a selected class name and a payload URL. That activation is a test prerequisite, not a demonstrated remote entry point in the fixed-client application.

## Run

From the examples directory, with `JAVA_HOME` set to the [tested GraalVM 25 LTS toolchain](../README.md#requirements):

```sh
python3 avatica/run.py --factory-omission --java-only --output target/avatica-java
python3 avatica/run.py --factory-omission --output target/avatica
python3 avatica/verify-omission.py --output target/avatica
```

Use Linux, Python 3, Maven and the Native Image C toolchain. The runner fetches both affected and fixed JARs, verifies [their hashes](dependency-sha256.json) and keeps non-Avatica dependencies identical. It builds three images, uses 128 MiB application heaps and 40-second timeouts, and bounds builders to three threads and 4 GiB.

## Expected results

| Configuration | Generated file disclosed? |
| --- | --- |
| Affected reference runtime | Yes |
| Affected restricted Native Image build | No: unused factory omitted |
| Affected diagnostic Native Image build | Yes: registrations retain the factory |
| Fixed reference runtime or diagnostic Native Image build | No: type check precedes construction |
| Affected reference runtime with external-DTD access disabled | No |

The selected target is the real Commons Configuration `1.10` class `XMLConfiguration`. Its URL constructor parses the supplied XML; under the tested defaults, external-entity resolution reads a generated canary and sends its contents to an owned loopback receiver. Matching received bytes establish disclosure. The later `ClassCastException` does not undo it. The original file stays unchanged.

Real HTTP request/response, properties loading and trusted XML configuration work before/after activation. `XMLConfiguration(URL)` remains available and registered in both native policies. The verification command checks the factory's absence in restricted analysis/compilation reports and its presence in diagnostic builds, while the XML class remains present. This supports a code-absence assessment for this artifact and its fixed-client workload, not every application using Avatica.

See [application source](src/investigation/FactoryOmissionCheck.java) and [recorded results](results.json). Omitting `--factory-omission` runs the additional target-omission profile: the factory remains, while the unused XML target is removed. That profile does not establish absence of the faulty Avatica factory.

## Sources

- [Apache disclosure](https://www.openwall.com/lists/oss-security/2022/07/28/1).
- [Avatica fix](https://github.com/apache/calcite-avatica/commit/0c097b6a685fc1f97f151505a219976f15ed0c4c).
- [Commons Configuration URL constructor](https://commons.apache.org/proper/commons-configuration/javadocs/v1.10/apidocs/org/apache/commons/configuration/XMLConfiguration.html).
