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

## Features

| Feature | What you get |
|---|---|
| **ML-DSA JWTs** | Drop-in Spring Security `JwtEncoder` / `JwtDecoder` signing with ML-DSA-44/65/87 ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)), via BouncyCastle |
| **Migration mode** | New tokens are ML-DSA; tokens using algorithms in `also-accept` (e.g. RS256) still verify through your existing decoder until `legacy-until`. Nobody is logged out. |
| **Key rotation** | Automatic rotation with a retention window; optional on-disk key store; changing the algorithm (65 → 87) rotates while old tokens keep verifying |
| **Post-quantum data encryption** *(0.2, unreleased)* | `CryptoAgileEncryptor`: ML-KEM + HKDF + AES-256-GCM with a versioned envelope, context binding, key rotation and one-call `reEncrypt` when algorithms or keys change |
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
    key-retention: 1d            # must exceed your longest token lifetime
    key-store-path: /var/lib/myapp/cryptoshift-keys # local/single-instance only; private keys are unencrypted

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

### Encrypt data so you can change algorithms later *(coming in 0.2)*

```yaml
cryptoshift:
  encryption:
    enabled: true
    algorithm: ML-KEM-768                 # or ML-KEM-1024 (CNSA 2.0)
    key-rotation: 90d                     # new data uses a new key; old keys are kept for decryption
    key-store-path: /var/lib/myapp/cryptoshift-enc-keys   # local/single-instance only; private keys are unencrypted
```

```java
@Autowired CryptoAgileEncryptor encryptor;

String stored = encryptor.encryptToString(pan, "customers.pan:" + id);   // context binds it to this row
String pan    = encryptor.decryptToString(stored, "customers.pan:" + id);

if (encryptor.needsReEncryption(stored)) {                                 // older key or suite?
    stored = encryptor.reEncrypt(stored, "customers.pan:" + id);           // move it forward, e.g. in a batch job
}
```

Every envelope records which suite and key produced it (in an authenticated header), so data written
today still decrypts after you rotate keys or switch from ML-KEM-768 to ML-KEM-1024, and you can find
and upgrade old records gradually. The context string stops a ciphertext from being copied into another
row or column. Envelopes are about 1.2 KB larger than the plaintext (ML-KEM-768); store them in a text
or binary column sized accordingly.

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
- **Key storage is experimental:** the built-in file store persists unencrypted PKCS#8 private keys. POSIX
  permissions reduce accidental exposure but do not encrypt the keys. It is single-instance only and does
  not coordinate rotation across replicas. Do not use it for production secrets or clustered deployments.
  KMS/HSM-backed key-provider integration is not implemented yet.
- Servlet stack only for now; WebFlux support is planned.

## Roadmap

- [x] Publish to Maven Central (0.1.0)
- [x] Versioned, re-encryptable data encryption (`CryptoAgileEncryptor`, ML-KEM + AES-256-GCM), in `main`, ships in 0.2.0
- [ ] Verify ML-DSA tokens from external JWKS (multi-service setups): [#1](https://github.com/aakashsiwach/cryptoshift/issues/1)
- [ ] Reactive (WebFlux) support and SSL bundle inspection: [#2](https://github.com/aakashsiwach/cryptoshift/issues/2)
- [ ] Hybrid post-quantum TLS helper and live endpoint probe: [#3](https://github.com/aakashsiwach/cryptoshift/issues/3)
- [ ] Signed, auto-updating advisory feed (including CERT-In guidance): [#4](https://github.com/aakashsiwach/cryptoshift/issues/4)
- [ ] KMS / HSM-backed key rings (AWS KMS, HashiCorp Vault): [#5](https://github.com/aakashsiwach/cryptoshift/issues/5)

Contributions are welcome: comment on an issue before starting so work isn't duplicated.

## License

[Apache License 2.0](LICENSE). Created by [Aakash Siwach](https://github.com/aakashsiwach).
