# Security policy

CryptoShift is **pre-1.0 and has not been independently audited**. Do not rely on it as the only
protection for production systems yet.

## Reporting a vulnerability

Please do **not** open a public issue. Use GitHub's private reporting instead:
**Security → Report a vulnerability** on this repository.

Include what you found, how to reproduce it, and which version you tested. You will get an
acknowledgement within 7 days.

## Design principles

- CryptoShift never implements cryptographic primitives. ML-DSA comes from BouncyCastle (FIPS 204),
  JWT handling from Spring Security and Nimbus.
- The signing algorithm and key are always chosen by the key ring, never by a token header.
- Tokens using algorithms outside the configured policy (including `alg: none`) are rejected.
