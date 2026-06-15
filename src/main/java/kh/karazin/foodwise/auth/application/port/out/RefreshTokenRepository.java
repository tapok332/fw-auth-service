package kh.karazin.foodwise.auth.application.port.out;

import kh.karazin.foodwise.auth.domain.RefreshToken;

import java.time.LocalDateTime;
import java.util.Optional;

/**
 * Driven port for refresh-token persistence.
 */
public interface RefreshTokenRepository {

    RefreshToken save(RefreshToken refreshToken);

    /** Looks up a non-revoked token by its SHA-256 hash. */
    Optional<RefreshToken> findActiveByHash(String tokenHash);

    /** @return number of expired-or-revoked rows deleted */
    int deleteExpiredOrRevoked(LocalDateTime now);
}
