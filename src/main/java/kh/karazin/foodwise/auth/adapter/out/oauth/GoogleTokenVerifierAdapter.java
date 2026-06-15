package kh.karazin.foodwise.auth.adapter.out.oauth;

import com.google.api.client.googleapis.auth.oauth2.GoogleIdToken;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdTokenVerifier;
import com.google.api.client.http.javanet.NetHttpTransport;
import com.google.api.client.json.gson.GsonFactory;
import jakarta.annotation.PostConstruct;
import kh.karazin.foodwise.auth.application.port.out.GoogleTokenVerifier;
import kh.karazin.foodwise.auth.application.port.out.GoogleUserInfo;
import kh.karazin.foodwise.common.exception.FoodWiseErrorCode;
import kh.karazin.foodwise.common.exception.FoodWiseException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * Driven adapter verifying Google ID tokens. Keeps the Google Sign-In SDK on the
 * adapter side of the port boundary (anti-corruption layer).
 */
@Slf4j
@Component
class GoogleTokenVerifierAdapter implements GoogleTokenVerifier {

    private final String clientId;
    private final GoogleIdTokenVerifier verifier;

    GoogleTokenVerifierAdapter(@Value("${oauth.google.client-id:}") String clientId) {
        this.clientId = clientId;
        this.verifier = new GoogleIdTokenVerifier.Builder(
                new NetHttpTransport(), GsonFactory.getDefaultInstance())
                .setAudience(clientId.isEmpty() ? List.of() : List.of(clientId))
                .build();
    }

    @PostConstruct
    void validateConfig() {
        if (clientId == null || clientId.isBlank()) {
            log.warn("OAUTH_GOOGLE_CLIENT_ID is not configured — Google OAuth will reject all tokens");
        }
    }

    @Override
    public GoogleUserInfo verify(String idTokenString) {
        try {
            GoogleIdToken idToken = verifier.verify(idTokenString);
            if (idToken == null) {
                throw FoodWiseException.errorWithDescription(
                        FoodWiseErrorCode.UNAUTHORIZED_ERROR, "Invalid Google ID token");
            }

            GoogleIdToken.Payload payload = idToken.getPayload();
            return new GoogleUserInfo(
                    payload.getSubject(),
                    payload.getEmail(),
                    (String) payload.get("name"),
                    (String) payload.get("picture")
            );
        } catch (FoodWiseException e) {
            throw e;
        } catch (Exception e) {
            log.error("Google token verification failed: {}", e.getMessage(), e);
            throw FoodWiseException.errorWithDescription(
                    FoodWiseErrorCode.UNAUTHORIZED_ERROR, "Google token verification failed: " + e.getMessage());
        }
    }
}
