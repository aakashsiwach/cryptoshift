package io.github.aakashsiwach.cryptoshift.sample;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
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
        assertThat(cbom.get("bomFormat")).isEqualTo("CycloneDX");
    }

    @Test
    @SuppressWarnings("unchecked")
    void encryptsAndDecryptsWithContextBinding() {
        String token = token("/token");
        Map<String, Object> encrypted = post("/encrypt", token, "text=ABCDE1234F&context=customers.pan:42");
        assertThat(encrypted).containsEntry("suite", "ML-KEM-768+HKDF-SHA256+AES-256-GCM");

        String envelope = (String) encrypted.get("envelope");
        Map<String, Object> decrypted = post("/decrypt", token, "envelope=" + envelope + "&context=customers.pan:42");
        assertThat(decrypted).containsEntry("text", "ABCDE1234F").containsEntry("needsReEncryption", false);

        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(token);
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
        ResponseEntity<String> wrongContext = rest.exchange("/decrypt", HttpMethod.POST,
                new HttpEntity<>("envelope=" + envelope + "&context=customers.pan:43", headers), String.class);
        assertThat(wrongContext.getStatusCode().is2xxSuccessful()).isFalse();
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> post(String path, String token, String form) {
        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(token);
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
        ResponseEntity<Map> response = rest.exchange(path, HttpMethod.POST, new HttpEntity<>(form, headers), Map.class);
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        return response.getBody();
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
