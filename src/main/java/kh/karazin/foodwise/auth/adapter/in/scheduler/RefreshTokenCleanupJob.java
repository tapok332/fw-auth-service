package kh.karazin.foodwise.auth.adapter.in.scheduler;

import kh.karazin.foodwise.auth.application.port.in.RefreshTokenMaintenanceUseCase;
import lombok.RequiredArgsConstructor;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Driving adapter that periodically triggers refresh-token housekeeping.
 */
@Component
@RequiredArgsConstructor
public class RefreshTokenCleanupJob {

    private final RefreshTokenMaintenanceUseCase maintenance;

    @Scheduled(cron = "0 0 */6 * * *") // every 6 hours
    public void cleanupExpiredTokens() {
        maintenance.purgeExpiredTokens();
    }
}
