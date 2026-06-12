package kh.karazin.foodwise.auth.service;

import com.google.api.client.googleapis.auth.oauth2.GoogleIdToken;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdTokenVerifier;
import com.google.api.client.http.javanet.NetHttpTransport;
import com.google.api.client.json.gson.GsonFactory;
import kh.karazin.foodwise.common.exception.FoodWiseErrorCode;
import kh.karazin.foodwise.common.exception.FoodWiseException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import jakarta.annotation.PostConstruct;

import java.util.List;

@Slf4j
@Service
public class GoogleOAuthService {

    private final String clientId;
    private final GoogleIdTokenVerifier verifier;

    public GoogleOAuthService(@Value("${oauth.google.client-id:}") String clientId) {
        this.clientId = clientId;
        this.verifier = new GoogleIdTokenVerifier.Builder(
                new NetHttpTransport(), GsonFactory.getDefaultInstance())
                .setAudience(clientId.isEmpty() ? List.of() : List.of(clientId))
                .build();
    }

    @PostConstruct
    public void validateConfig() {
        if (clientId == null || clientId.isBlank()) {
            log.warn("OAUTH_GOOGLE_CLIENT_ID is not configured — Google OAuth will reject all tokens");
        }
    }

    /**
     * Verify Google ID token and extract user info.
     *
     * @param idTokenString the ID token from Google Sign-In SDK
     * @return extracted user info
     */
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

    public record GoogleUserInfo(String googleId, String email, String name, String pictureUrl) {}
}
