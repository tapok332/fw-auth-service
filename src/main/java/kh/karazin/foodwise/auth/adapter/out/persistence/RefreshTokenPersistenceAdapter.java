package kh.karazin.foodwise.auth.adapter.out.persistence;

import kh.karazin.foodwise.auth.application.port.out.RefreshTokenRepository;
import kh.karazin.foodwise.auth.domain.RefreshToken;
import kh.karazin.foodwise.auth.domain.UserId;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.Optional;

@Component
@RequiredArgsConstructor
class RefreshTokenPersistenceAdapter implements RefreshTokenRepository {

    private final RefreshTokenJpaRepository tokens;
    private final UserJpaRepository users;

    @Override
    public RefreshToken save(RefreshToken refreshToken) {
        RefreshTokenEntity entity = refreshToken.id() == null
                ? newEntity(refreshToken)
                : reconcile(refreshToken);
        return toDomain(tokens.save(entity));
    }

    @Override
    public Optional<RefreshToken> findActiveByHash(String tokenHash) {
        return tokens.findByTokenAndRevokedFalse(tokenHash).map(this::toDomain);
    }

    @Override
    public int deleteExpiredOrRevoked(LocalDateTime now) {
        return tokens.deleteExpiredOrRevoked(now);
    }

    private RefreshTokenEntity newEntity(RefreshToken rt) {
        // getReferenceById yields a lazy proxy: sets the FK without a SELECT.
        return RefreshTokenEntity.builder()
                .user(users.getReferenceById(rt.userId().value()))
                .token(rt.tokenHash())
                .expiresAt(rt.expiresAt())
                .revoked(rt.revoked())
                .build();
    }

    private RefreshTokenEntity reconcile(RefreshToken rt) {
        // The token was just loaded in this transaction, so findById is an
        // L1-cache hit; we only flip the revoked flag (rotation / logout).
        RefreshTokenEntity managed = tokens.findById(rt.id()).orElseThrow();
        managed.setRevoked(rt.revoked());
        return managed;
    }

    private RefreshToken toDomain(RefreshTokenEntity e) {
        return new RefreshToken(
                e.getId(),
                new UserId(e.getUser().getId()),
                e.getToken(),
                e.getExpiresAt(),
                Boolean.TRUE.equals(e.getRevoked()));
    }
}
