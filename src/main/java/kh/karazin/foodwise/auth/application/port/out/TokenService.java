package kh.karazin.foodwise.auth.application.port.out;

import kh.karazin.foodwise.common.jwt.Authorities;

import java.time.Instant;

/**
 * Driven port over the JWT machinery. Keeps the concrete signing library a
 * driven-adapter detail so the use case depends only on token semantics.
 */
public interface TokenService {

    boolean validateRefreshToken(String refreshToken);

    String generateAccessToken(String subject, Authorities authorities);

    String generateRefreshToken(String subject);

    Instant getAccessTokenExpDate();

    Instant getRefreshTokenExpDate();
}
