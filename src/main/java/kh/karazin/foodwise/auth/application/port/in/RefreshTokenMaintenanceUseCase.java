package kh.karazin.foodwise.auth.application.port.in;

/**
 * Driving port for scheduled refresh-token housekeeping.
 */
public interface RefreshTokenMaintenanceUseCase {

    /** Deletes expired or revoked refresh tokens. */
    void purgeExpiredTokens();
}
