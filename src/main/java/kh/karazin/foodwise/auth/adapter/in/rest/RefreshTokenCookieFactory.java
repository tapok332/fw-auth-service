package kh.karazin.foodwise.auth.adapter.in.rest;

import kh.karazin.foodwise.auth.config.RefreshCookieProperties;
import kh.karazin.foodwise.common.jwt.TokenModel;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;

/**
 * Builds the httpOnly refresh-token cookie (ADR 0013).
 *
 * <p>{@code Path=/auth} keeps the cookie off every non-auth request, and
 * {@code SameSite=Strict} stops cross-site requests from carrying it — together
 * they are the CSRF defence for the cookie-based refresh/logout endpoints
 * (state-changing business endpoints authenticate via the Authorization header
 * and are not affected).
 */
@Component
@RequiredArgsConstructor
public class RefreshTokenCookieFactory {

    public static final String REFRESH_COOKIE = "refreshToken";

    private final RefreshCookieProperties properties;
    private final Clock clock;

    /** Cookie carrying a freshly issued refresh token, valid until the token expires. */
    public ResponseCookie issue(TokenModel refreshToken) {
        return cookie(refreshToken.tokenValue(),
                Duration.between(clock.instant(), refreshToken.expDate()));
    }

    /** Empty Max-Age=0 cookie that makes the browser drop the stored refresh token. */
    public ResponseCookie expire() {
        return cookie("", Duration.ZERO);
    }

    private ResponseCookie cookie(String value, Duration maxAge) {
        return ResponseCookie.from(REFRESH_COOKIE, value)
                .httpOnly(true)
                .secure(properties.secure())
                .sameSite("Strict")
                .path("/auth")
                .maxAge(maxAge)
                .build();
    }
}
