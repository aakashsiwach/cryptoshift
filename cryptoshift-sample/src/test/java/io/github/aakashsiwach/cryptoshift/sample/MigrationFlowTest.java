package io.github.aakashsiwach.cryptoshift.sample;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class MigrationFlowTest {

    @Autowired
    TestRestTemplate rest;

    @Test
    void mlDsaTokenIsAccepted() {
        assertThat(callHello(token("/token"))).containsEntry("signedWith", "ML-DSA-65");
    }

    @Test
    void legacyRs256TokenIsStillAcceptedDuringMigration() {
        assertThat(callHello(token("/token/legacy"))).containsEntry("signedWith", "RS256");
    }

    @Test
    void tamperedTokenIsRejected() {
        String token = token("/token");
        String tampered = token.substring(0, token.length() - 4) + (token.endsWith("AAAA") ? "BBBB" : "AAAA");
        ResponseEntity<String> response = rest.exchange("/hello", HttpMethod.GET, bearer(tampered), String.class);
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void publishesJwksAndCbom() {
        Map<?, ?> jwks = rest.getForObject("/.well-known/cryptoshift/jwks.json", Map.class);
        assertThat(jwks.get("keys").toString()).contains("AKP").contains("ML-DSA-65");

        Map<?, ?> cbom = rest.getForObject("/actuator/crypto/cbom", Map.class);
        assertThat(cbom).containsEntry("bomFormat", "CycloneDX");
    }

    private String token(String path) {
        Map<?, ?> body = rest.postForObject(path + "?user=aakash", null, Map.class);
        return (String) body.get("access_token");
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> callHello(String token) {
        ResponseEntity<Map> response = rest.exchange("/hello", HttpMethod.GET, bearer(token), Map.class);
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        return response.getBody();
    }

    private static HttpEntity<Void> bearer(String token) {
        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(token);
        return new HttpEntity<>(headers);
    }
}
