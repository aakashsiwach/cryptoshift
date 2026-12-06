# CryptoShift

**Crypto-agility and post-quantum migration for Spring Boot.**
Add one dependency, set a policy in `application.yml`, and your app can issue post-quantum
(ML-DSA) JWTs, keep accepting your old RS256 tokens until a cutoff date, and tell you which of
its crypto settings need to change first.

> Status: **v0.1 preview**, not audited. Use it for experiments and staging, not as your only protection
> in production yet. See [SECURITY.md](SECURITY.md) and the [threat model](docs/security/threat-model.md);
> security reviewers are very welcome.

## Why

In December 2026 the NSA, with Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and
Oracle, called for faster migration to NIST post-quantum cryptography after AI labs reported new
cryptographic findings. Days earlier, research showed theoretical weaknesses in the structured-lattice
maths that the new standards use. Nothing practical is broken, but the lesson is clear:

1. move off quantum-vulnerable RSA/ECDSA/ECDH, **and**
2. be able to switch algorithms again quickly (**crypto-agility**).

Scanners such as [CBOMkit](https://github.com/PQCA/cbomkit) tell you what crypto you have.
CryptoShift is the part that lives *inside* a Spring Boot app and actually performs the migration.

## What v0.1 does

| Feature | What you get |
|---|---|
| **ML-DSA JWTs** | Drop-in Spring Security `JwtEncoder` / `JwtDecoder` signing with ML-DSA-44/65/87 ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)), via BouncyCastle |
| **Migration mode** | New tokens are ML-DSA; tokens using algorithms in `also-accept` (e.g. RS256) still verify through your existing decoder until `legacy-until`. Nobody is logged out. |
| **Key rotation** | Automatic rotation with a retention window; optional on-disk key store; changing the algorithm (65 → 87) rotates while old tokens keep verifying |
| **JWKS** | Public keys published as RFC 9964 `AKP` JWKs at `/.well-known/cryptoshift/jwks.json` |
| **Startup guard** | Checks TLS protocols and key exchange, key store certificates, Spring Security JWT algorithms and cryptoshift's own settings; ranked log report; `fail` mode can block startup |
| **Advisory database** | Machine-readable algorithm status (NIST, NSA CNSA 2.0, RFC 9964). Point to a newer file without changing code |
| **`/actuator/crypto`** | Findings, inventory of crypto actually used, signing keys, and a **CycloneDX 1.6 CBOM** at `/actuator/crypto/cbom` |

## Quick start

Requires Java 17+ and Spring Boot 3.x. Available on [Maven Central](https://central.sonatype.com/artifact/io.github.aakashsiwach/cryptoshift-spring-boot-starter).

```xml
<dependency>
  <groupId>io.github.aakashsiwach</groupId>
  <artifactId>cryptoshift-spring-boot-starter</artifactId>
  <version>0.1.0</version>
</dependency>
```

Gradle: `implementation("io.github.aakashsiwach:cryptoshift-spring-boot-starter:0.1.0")`

```yaml
cryptoshift:
  policy: hybrid                 # classical | hybrid | pq-only | cnsa2
  startup-check:
    mode: warn                   # off | warn | fail
    fail-on: high
  jwt:
    enabled: true
    algorithm: ML-DSA-65
    issuer: https://auth.example.com
    also-accept: [RS256]         # old tokens keep working...
    legacy-until: "2027-03-31"   # ...until this date
    key-rotation: 30d
    key-retention: 1d            # >= your longest token lifetime
    key-store-path: /var/lib/myapp/cryptoshift-keys

management.endpoints.web.exposure.include: health,crypto
```

Issue a token exactly as you would with Spring Security:

```java
Jwt jwt = jwtEncoder.encode(JwtEncoderParameters.from(JwtClaimsSet.builder()
        .subject("aakash")
        .issuedAt(now)
        .expiresAt(now.plus(Duration.ofMinutes(15)))
        .build()));
// jwt.getHeaders().get("alg") -> "ML-DSA-65"
```

### Keep your old tokens working

Either set `spring.security.oauth2.resourceserver.jwt.jwk-set-uri` (CryptoShift builds a Nimbus decoder
for the `also-accept` algorithms), or plug in your own:

```java
@Bean
LegacyJwtDecoder legacyJwtDecoder() {
    return NimbusJwtDecoder.withJwkSetUri("https://idp.example.com/jwks").build()::decode;
}
```

### Startup report (example)

```
cryptoshift: policy=HYBRID, advisories=2026.12.06, 5 finding(s), 3 need action
cryptoshift: [HIGH] X25519 at TLS key exchange (JVM default named groups) - Quantum-vulnerable ... -> Use TLS 1.3 with hybrid X25519MLKEM768 ...
cryptoshift: [MEDIUM] RS256 at cryptoshift.jwt.also-accept - Quantum-vulnerable ... -> Sign with ML-DSA-65 ...
cryptoshift: [OK] ML-DSA-65 at cryptoshift.jwt.algorithm - Recommended. ...
```

Severity follows the NSA's priorities: key exchange (exposed to "harvest now, decrypt later") ranks above
signatures; broken algorithms (SHA-1, TLS 1.1, 3DES) are always critical.

## Try the sample

```bash
mvn -q install -DskipTests
mvn -pl cryptoshift-sample spring-boot:run

curl -s -X POST localhost:8080/token?user=aakash          # ML-DSA-65 token
curl -s -X POST localhost:8080/token/legacy?user=aakash   # RS256 token ("old IdP")
curl -s localhost:8080/hello -H "Authorization: Bearer <token>"   # both work
curl -s localhost:8080/actuator/crypto                    # findings + inventory
curl -s localhost:8080/actuator/crypto/cbom               # CycloneDX CBOM
```

## Modules

| Module | Contents |
|---|---|
| `cryptoshift-core` | No Spring dependency: ML-DSA JWS, key ring, advisory database, policy evaluator, inventory, CBOM |
| `cryptoshift-spring-boot-autoconfigure` | Spring Security encoder/decoder, startup guard, JWKS controller, actuator endpoint |
| `cryptoshift-spring-boot-starter` | The one dependency to add |
| `cryptoshift-sample` | RS256 → ML-DSA migration demo |

## Things to know

- **ML-DSA tokens are large** (~4.5 KB for ML-DSA-65 vs ~0.5 KB for RS256). Check header size limits on
  gateways, load balancers and proxies.
- **Interoperability:** other services must support RFC 9964 to verify these tokens. Hybrid "composite"
  signatures (ML-DSA + ECDSA) are still an IETF draft and are not used here.
- **In-memory keys by default:** set `key-store-path` (or provide an `MlDsaKeyRing` bean backed by your KMS)
  for anything beyond local development.
- Servlet stack only for now; WebFlux support is planned.

## Roadmap

- [ ] Versioned, re-encryptable data encryption (`CryptoAgileEncryptor`, ML-KEM + AES-256-GCM)
- [ ] Hybrid TLS helper and live endpoint probe
- [ ] Signed, auto-updating advisory feed (including CERT-In guidance)
- [ ] Verify ML-DSA tokens from external JWKS (multi-service setups)
- [ ] KMS / HSM key ring (AWS KMS ML-DSA, Vault)
- [ ] WebFlux, SSL bundles, Maven Central release

Contributions and issues are welcome.

## License

[Apache License 2.0](LICENSE). Created by [Aakash Siwach](https://github.com/aakashsiwach).
