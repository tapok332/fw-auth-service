package kh.karazin.foodwise.auth.application.port.out;

/**
 * Verified Apple identity returned by {@link AppleTokenVerifier}. {@code email}
 * may be {@code null} when the user hid it behind Apple's private relay.
 */
public record AppleUserInfo(String appleId, String email, String name) {}
