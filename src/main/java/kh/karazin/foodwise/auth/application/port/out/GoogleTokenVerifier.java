package kh.karazin.foodwise.auth.application.port.out;

/**
 * Driven port verifying a Google ID token (anti-corruption boundary over the
 * Google Sign-In SDK).
 */
public interface GoogleTokenVerifier {

    /**
     * @throws kh.karazin.foodwise.common.exception.FoodWiseException
     *         {@code UNAUTHORIZED_ERROR} when the token is invalid
     */
    GoogleUserInfo verify(String idToken);
}
