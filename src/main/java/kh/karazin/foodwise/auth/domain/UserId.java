package kh.karazin.foodwise.auth.domain;

import java.util.UUID;

/**
 * Identity of a {@link User} aggregate.
 */
public record UserId(UUID value) {

    public UserId {
        if (value == null) {
            throw new IllegalArgumentException("UserId value must not be null");
        }
    }

    /** Allocates a fresh identity for a brand-new user. */
    public static UserId newId() {
        return new UserId(UUID.randomUUID());
    }
}
