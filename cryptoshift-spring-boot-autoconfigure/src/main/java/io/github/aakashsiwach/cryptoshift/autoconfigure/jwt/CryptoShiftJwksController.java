package io.github.aakashsiwach.cryptoshift.autoconfigure.jwt;

import io.github.aakashsiwach.cryptoshift.core.jws.MlDsaKey;
import io.github.aakashsiwach.cryptoshift.core.jws.MlDsaKeyRing;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Publishes the public ML-DSA verification keys as a JWK Set (RFC 9964 "AKP" keys),
 * so other services can verify tokens this application issues.
 */
@RestController
public class CryptoShiftJwksController {

    private final MlDsaKeyRing keyRing;

    public CryptoShiftJwksController(MlDsaKeyRing keyRing) {
        this.keyRing = keyRing;
    }

    @GetMapping(path = "${cryptoshift.jwt.jwks-path:/.well-known/cryptoshift/jwks.json}", produces = "application/json")
    public Map<String, Object> jwks() {
        keyRing.current(); // make sure a key exists (and rotation has run) before publishing
        return Map.of("keys", keyRing.verificationKeys().stream().map(MlDsaKey::toPublicJwk).toList());
    }
}
