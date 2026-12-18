# `pubsign-java` (Official Java SDK)

Zero-dependency Java 17+ reference checker for **Public Sign (`_pubsign`) v1** using built-in `java.security.Signature` (Ed25519), `MessageDigest` (SHA-256), and `java.net.http.HttpClient` (IETF `draft-heggie-pubsign-01`).

- **Documentation:** [docs.pubsign.org](https://docs.pubsign.org/)
- **Live Checker & Conformance:** [pubsign.org](https://pubsign.org/)
- **Core Spec & Conformance Suite:** [pubsign/pubsign](https://github.com/pubsign/pubsign)
- **Conformance:** Passes all 10/10 Golden Conformance Vectors (`POS-01` to `POS-02`, `NEG-01` to `NEG-08`, including IDNA2008 Punycode homograph protection)
- **License:** [Apache-2.0](https://github.com/pubsign/pubsign-java/blob/main/LICENSE)

## Quick Start

### Check a Live Domain

```java
import org.pubsign.PubSign;

String json = PubSign.checkLiveDomainJson("pubsign.org");
System.out.println(json);
```

### Offline Cryptographic Check (Zero Network Calls)

```java
import org.pubsign.PubSign;

PubSign.CheckResult res = PubSign.checkResponse(
    "example.com", dnsTxt, null, jwksKeys,
    "example.com", "/.well-known/pubsign",
    headers, bodyBytes, null, "response", null
);
System.out.println(res.ok());
```

## Run Conformance Tests

```bash
mvn -B test
```
