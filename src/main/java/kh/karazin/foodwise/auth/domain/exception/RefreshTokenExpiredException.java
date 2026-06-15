package kh.karazin.foodwise.auth.domain.exception;

/**
 * Raised by {@link kh.karazin.foodwise.auth.domain.RefreshToken#ensureNotExpired}
 * when a stored refresh token is presented past its expiry. The application layer
 * translates it into the wire-facing {@code UNAUTHORIZED_ERROR}.
 */
public class RefreshTokenExpiredException extends RuntimeException {

    public RefreshTokenExpiredException() {
        super("Refresh token expired");
    }
}
