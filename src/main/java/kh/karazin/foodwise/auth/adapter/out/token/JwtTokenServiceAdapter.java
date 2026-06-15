package kh.karazin.foodwise.auth.adapter.out.token;

import kh.karazin.foodwise.auth.application.port.out.TokenService;
import kh.karazin.foodwise.common.jwt.Authorities;
import kh.karazin.foodwise.common.jwt.JwtProvider;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.time.Instant;

/**
 * Driven adapter delegating token generation/validation to the shared
 * {@link JwtProvider} (configured in {@code config.JwtConfig}).
 */
@Component
@RequiredArgsConstructor
class JwtTokenServiceAdapter implements TokenService {

    private final JwtProvider jwtProvider;

    @Override
    public boolean validateRefreshToken(String refreshToken) {
        return jwtProvider.validateRefreshToken(refreshToken);
    }

    @Override
    public String generateAccessToken(String subject, Authorities authorities) {
        return jwtProvider.generateAccessToken(subject, authorities);
    }

    @Override
    public String generateRefreshToken(String subject) {
        return jwtProvider.generateRefreshToken(subject);
    }

    @Override
    public Instant getAccessTokenExpDate() {
        return jwtProvider.getAccessTokenExpDate();
    }

    @Override
    public Instant getRefreshTokenExpDate() {
        return jwtProvider.getRefreshTokenExpDate();
    }
}
