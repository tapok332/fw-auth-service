package kh.karazin.foodwise.auth.application.port.in;

import kh.karazin.foodwise.auth.domain.User;

import java.util.UUID;

/**
 * Driving port for inter-service identity lookups (the {@code /internal} lane).
 */
public interface UserQueryUseCase {

    /**
     * @throws kh.karazin.foodwise.common.exception.FoodWiseException
     *         {@code USER_NOT_FOUND} when no user has the given id
     */
    User getUser(UUID userId);
}
