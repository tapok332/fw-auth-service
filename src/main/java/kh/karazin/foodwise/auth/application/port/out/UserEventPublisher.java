package kh.karazin.foodwise.auth.application.port.out;

import kh.karazin.foodwise.auth.domain.UserId;

/**
 * Driven port for emitting user-lifecycle domain events.
 */
public interface UserEventPublisher {

    /** Emits {@code user.created} so downstream services (e.g. profile) can react. */
    void userCreated(UserId userId, String email, String name);
}
