# pubsign-java

[![Java Conformance CI](https://github.com/pubsign/pubsign-java/actions/workflows/ci.yml/badge.svg)](https://github.com/pubsign/pubsign-java/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

The official zero-dependency Java 17+ SDK for [Public Sign (`_pubsign`)](https://pubsign.org) v1 (RFC 9421 Ed25519 HTTP Message Signatures + RFC 9530 Content-Digest + DNS TXT key anchoring).

## Requirements

- Java **17+** (JDK built-in `Ed25519` JCA provider; zero third-party runtime dependencies)

## Installation

Add `org.pubsign:pubsign` from Maven Central (`pom.xml` or `build.gradle`), or build locally:

```sh
mvn test
```

## Documentation & Support

- Specification & guides: https://pubsign.org
- Conformance suite: [`conformance/`](conformance/)
- Security disclosures: [Security Policy](https://github.com/pubsign/.github/blob/main/SECURITY.md)

## License

Apache License 2.0. See [LICENSE](LICENSE).
