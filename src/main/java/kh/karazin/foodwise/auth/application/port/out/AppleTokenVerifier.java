package kh.karazin.foodwise.auth.application.port.out;

/**
 * Driven port verifying an Apple identity token (anti-corruption boundary over
 * the Sign in with Apple key set).
 */
public interface AppleTokenVerifier {

    /**
     * @throws kh.karazin.foodwise.common.exception.FoodWiseException
     *         {@code UNAUTHORIZED_ERROR} when the token is invalid
     */
    AppleUserInfo verify(String idToken);
}
