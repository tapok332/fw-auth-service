package kh.karazin.foodwise.auth.domain;

import kh.karazin.foodwise.auth.domain.exception.RefreshTokenExpiredException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.util.HexFormat;
import java.util.UUID;

/**
 * Refresh-token aggregate enforcing the rotation invariant.
 *
 * <p>The raw token value is never stored — only its SHA-256 hash, so a database
 * leak cannot be replayed. On every refresh the presented token is looked up by
 * hash, checked for expiry and {@linkplain #revoke() revoked} before a new pair
 * is issued: a refresh token is therefore strictly single-use.
 *
 * <p>{@code id} is {@code null} for a freshly {@linkplain #issue issued} token
 * (assigned by the database on persist) and non-null once loaded back.
 */
public class RefreshToken {

    private final UUID id;
    private final UserId userId;
    private final String tokenHash;
    private final LocalDateTime expiresAt;
    private boolean revoked;

    public RefreshToken(UUID id, UserId userId, String tokenHash, LocalDateTime expiresAt, boolean revoked) {
        this.id = id;
        this.userId = userId;
        this.tokenHash = tokenHash;
        this.expiresAt = expiresAt;
        this.revoked = revoked;
    }

    /** Issues a new, unrevoked refresh token storing only the hash of {@code rawToken}. */
    public static RefreshToken issue(UserId userId, String rawToken, LocalDateTime expiresAt) {
        return new RefreshToken(null, userId, hashOf(rawToken), expiresAt, false);
    }

    /** SHA-256 hex digest used to store and look up refresh tokens. */
    public static String hashOf(String rawToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }

    /** @throws RefreshTokenExpiredException if the token is past its expiry at {@code now}. */
    public void ensureNotExpired(LocalDateTime now) {
        if (expiresAt.isBefore(now)) {
            throw new RefreshTokenExpiredException();
        }
    }

    /** Marks the token revoked — the rotation step that makes it single-use. */
    public void revoke() {
        this.revoked = true;
    }

    public UUID id() {
        return id;
    }

    public UserId userId() {
        return userId;
    }

    public String tokenHash() {
        return tokenHash;
    }

    public LocalDateTime expiresAt() {
        return expiresAt;
    }

    public boolean revoked() {
        return revoked;
    }
}
