package kh.karazin.foodwise.auth.application.port.out;

/**
 * Verified Google identity returned by {@link GoogleTokenVerifier}.
 */
public record GoogleUserInfo(String googleId, String email, String name, String pictureUrl) {}
