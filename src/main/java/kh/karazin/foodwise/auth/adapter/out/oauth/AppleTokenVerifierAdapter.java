package kh.karazin.foodwise.auth.adapter.out.oauth;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import kh.karazin.foodwise.auth.application.port.out.AppleTokenVerifier;
import kh.karazin.foodwise.auth.application.port.out.AppleUserInfo;
import kh.karazin.foodwise.common.exception.FoodWiseErrorCode;
import kh.karazin.foodwise.common.exception.FoodWiseException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Driven adapter verifying Sign in with Apple identity tokens against Apple's
 * published JWKS. Keeps Apple-specific JWT/key handling on the adapter side of
 * the port boundary (anti-corruption layer).
 */
@Slf4j
@Component
class AppleTokenVerifierAdapter implements AppleTokenVerifier {

    private static final String APPLE_KEYS_URL = "https://appleid.apple.com/auth/keys";
    private static final String APPLE_ISSUER = "https://appleid.apple.com";
    private static final Duration CACHE_TTL = Duration.ofHours(24);

    private final String clientId;
    private final JsonMapper objectMapper;
    private final HttpClient httpClient;

    private volatile Map<String, PublicKey> cachedKeys = new ConcurrentHashMap<>();
    private volatile Instant cacheExpiry = Instant.MIN;

    AppleTokenVerifierAdapter(
            @Value("${oauth.apple.client-id:}") String clientId,
            JsonMapper objectMapper) {
        this.clientId = clientId;
        this.objectMapper = objectMapper;
        this.httpClient = HttpClient.newHttpClient();
    }

    @Override
    public AppleUserInfo verify(String idToken) {
        try {
            String header = idToken.split("\\.")[0];
            JsonNode headerNode = objectMapper.readTree(Base64.getUrlDecoder().decode(header));
            String kid = headerNode.get("kid").asText();

            PublicKey publicKey = getApplePublicKey(kid);

            Claims claims = Jwts.parser()
                    .verifyWith(publicKey)
                    .requireIssuer(APPLE_ISSUER)
                    .build()
                    .parseSignedClaims(idToken)
                    .getPayload();

            if (!clientId.isEmpty() && !clientId.equals(claims.getAudience().iterator().next())) {
                throw FoodWiseException.errorWithDescription(
                        FoodWiseErrorCode.UNAUTHORIZED_ERROR, "Apple token audience mismatch");
            }

            return new AppleUserInfo(
                    claims.getSubject(),
                    claims.get("email", String.class),
                    null
            );
        } catch (FoodWiseException e) {
            throw e;
        } catch (Exception e) {
            log.error("Apple token verification failed: {}", e.getMessage(), e);
            throw FoodWiseException.errorWithDescription(
                    FoodWiseErrorCode.UNAUTHORIZED_ERROR, "Apple token verification failed");
        }
    }

    private PublicKey getApplePublicKey(String kid) throws Exception {
        if (Instant.now().isAfter(cacheExpiry) || !cachedKeys.containsKey(kid)) {
            refreshKeyCache();
        }
        PublicKey key = cachedKeys.get(kid);
        if (key == null) {
            // Key not in cache even after refresh — try one more forced refresh
            refreshKeyCache();
            key = cachedKeys.get(kid);
        }
        if (key == null) {
            throw FoodWiseException.errorWithDescription(
                    FoodWiseErrorCode.UNAUTHORIZED_ERROR, "Apple public key not found for kid: " + kid);
        }
        return key;
    }

    private synchronized void refreshKeyCache() throws Exception {
        // Double-check after acquiring lock
        if (Instant.now().isBefore(cacheExpiry) && !cachedKeys.isEmpty()) {
            return;
        }
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(APPLE_KEYS_URL))
                .GET()
                .build();
        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        JsonNode keys = objectMapper.readTree(response.body()).get("keys");

        Map<String, PublicKey> newKeys = new ConcurrentHashMap<>();
        for (JsonNode keyNode : keys) {
            String kid = keyNode.get("kid").asText();
            byte[] nBytes = Base64.getUrlDecoder().decode(keyNode.get("n").asText());
            byte[] eBytes = Base64.getUrlDecoder().decode(keyNode.get("e").asText());
            RSAPublicKeySpec spec = new RSAPublicKeySpec(
                    new BigInteger(1, nBytes),
                    new BigInteger(1, eBytes));
            newKeys.put(kid, KeyFactory.getInstance("RSA").generatePublic(spec));
        }
        cachedKeys = newKeys;
        cacheExpiry = Instant.now().plus(CACHE_TTL);
        log.info("Refreshed Apple public keys cache, {} keys loaded", newKeys.size());
    }
}
