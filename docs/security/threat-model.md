# CryptoShift threat model (v0.2)

This document is for security reviewers. It states what CryptoShift protects, what it trusts,
the decisions already made, and the questions we most want an expert to check.

## What CryptoShift is

A Spring Boot library that signs and verifies JWTs with ML-DSA (FIPS 204, JOSE encoding per RFC 9964),
routes classical tokens to an existing decoder during a migration window, rotates signing keys, and
reports on the application's crypto configuration. It does **not** implement any primitive:
ML-DSA comes from BouncyCastle (`bcprov-jdk18on`), claim validation from Spring Security.

## Assets

| Asset | Where it lives | Impact if compromised |
|---|---|---|
| ML-DSA private signing keys | Memory; optionally `<key-store-path>/<kid>.json` (PKCS#8, unencrypted) | Attacker can mint valid tokens for every service that trusts the JWKS |
| Token integrity | JWT signature | Forged identity or privileges |
| Legacy acceptance window | `also-accept`, `legacy-until` | Quantum-vulnerable tokens accepted longer than intended |
| ML-KEM private decryption keys | Memory; optionally `<encryption.key-store-path>/<kid>.json` (PKCS#8, unencrypted) | Attacker can decrypt all stored data encrypted to those keys |
| Encrypted data | Application database / storage | Confidentiality of the protected fields |
| Crypto findings and inventory | `/actuator/crypto` | Reconnaissance: tells an attacker which weak algorithms are in use |

## Trust boundaries

1. **Bearer token from the network → `CryptoShiftJwtDecoder`.** Fully untrusted input.
2. **Application configuration** (`application.yml`, environment, advisory file location). Trusted.
3. **Key store directory.** Trusted; anyone who can write there can add signing keys.
4. **Legacy decoder** (user-supplied or built from `jwk-set-uri`). Trusted to do its own verification.

## Controls in place

- **No algorithm confusion.** The verifying key decides the algorithm. A token's `alg` must equal the
  key's parameter set; header values cannot select HMAC, `none`, or a different ML-DSA level.
- **Allow-list routing.** Only ML-DSA algorithms and the explicit `also-accept` list are accepted;
  everything else (including `alg: none` and empty signatures) is rejected before verification.
- **No key material from tokens.** `jku`, `jwk`, `x5u`, `x5c` and `kid` from callers are ignored when
  encoding; `kid` is only used to look up keys already in the ring when decoding.
- **`crit` rejected.** No critical header extensions are supported, so any `crit` causes rejection.
- **Strict JSON.** Duplicate members in header or payload are rejected (no "two `alg` values" tricks).
- **Size cap.** Tokens over 32 KiB are rejected before parsing.
- **Standard claim validation.** `exp`, `nbf` (60 s skew) and optional `iss` via Spring Security's
  `JwtValidators`, applied after signature verification on both ML-DSA and legacy decoder paths.
- **Key rotation with bounded retention.** Retired keys stop verifying after `key-retention`.
- **Key files.** On POSIX systems the directory is created with `0700` and files with `0600` *before* key bytes are written. Existing POSIX directories with broader permissions are rejected.
- **No global provider changes.** BouncyCastle is used as a private provider instance, not registered.
- **Secrets not logged.** `MlDsaKey.toString()` excludes key material.

## Data encryption (`CryptoAgileEncryptor`)

- **Construction:** fresh ML-KEM encapsulation per message (BouncyCastle, FIPS 203) → HKDF (SHA-256 for
  ML-KEM-768, SHA-384 for ML-KEM-1024) with info = `"cryptoshift/envelope/v1"` ‖ header → AES-256-GCM
  (JDK provider) with a random 96-bit nonce.
- **Authenticated header:** magic, format version, suite ID, key ID and encapsulation are fed to GCM as
  associated data, followed by the caller's context string. Changing the suite byte, key ID or context
  makes decryption fail.
- **Strict parsing:** the encapsulation length must equal the suite's fixed size; unknown versions and
  suites are rejected; inputs are size-bounded; every decryption failure returns the same generic error.
- **Temporary key material:** derived AES keys, shared-secret buffers and temporary UTF-8 plaintext buffers
  are cleared in `finally` blocks on a best-effort JVM basis.
- **Keys:** encryption keys are never deleted automatically (data at rest must stay readable);
  `reEncrypt` moves data to the current key and suite. An unreadable key file stops startup rather than
  being skipped.
- **Not hybrid yet:** confidentiality rests on ML-KEM alone. A hybrid suite (e.g. X25519 + ML-KEM, as in
  X-Wing) can be added as a new suite ID without breaking existing data.

## Known gaps (accepted for v0.2)

- Key files are **unencrypted at rest**; protection relies on filesystem permissions only. Do not use the
  built-in file store for production secrets. A KMS/HSM-backed key-provider abstraction is not implemented yet.
- The built-in file key rings are **single-instance only**. They load a local in-memory snapshot at startup;
  they do not coordinate rotation or refresh keys created by other replicas. Do not mount one directory
  across multiple application instances and assume it provides distributed key management.
- Pure ML-DSA only; no composite (ML-DSA + ECDSA) signatures, as that is still an IETF draft.
- Verification of ML-DSA tokens from **external** JWKS is not implemented; only the local ring.
- `/actuator/crypto` must be protected by the application (the sample opens it for demo purposes).
- Error messages in `BadJwtException` may reach the `WWW-Authenticate` header and reveal which check
  failed (e.g. "No matching verification key").
- The built-in key rings do not provide cross-process locking, atomic distributed rotation, or live key
  refresh. A cluster deployment requires a centralized KMS/HSM or a separately implemented coordinated provider.

## Questions for reviewers

1. Is pure ML-DSA with an empty context string the right reading of RFC 9964 for JWS, and is the
   `AKP` JWK and its thumbprint (`alg`, `kty`, `pub`) computed correctly?
2. Is using BouncyCastle's `Signature.getInstance("ML-DSA")` with a typed key safe across 44/65/87,
   or should each level be pinned by name?
3. Any token-parsing path where untrusted input reaches BouncyCastle or Jackson before the
   length and structure checks?
4. Are there downgrade paths during migration, e.g. a way to make an ML-DSA-era service accept a
   classical token after `legacy-until`?
5. Is the advisory database's severity model (key exchange > signatures under the hybrid policy)
   sound guidance, and are any statuses wrong?
6. Anything in key-file loading that an attacker with *read-only* access to the directory could abuse?
7. Is HKDF with the full header (including the encapsulation) as `info` and no salt a sound way to derive
   the AES key from the ML-KEM shared secret? Should a hybrid suite be the default instead of pure ML-KEM?
8. Is using the caller context only as GCM associated data (not in the KDF) sufficient for row binding?

Please report vulnerabilities privately as described in [SECURITY.md](../../SECURITY.md).
Review notes that are not vulnerabilities are welcome as GitHub issues.
