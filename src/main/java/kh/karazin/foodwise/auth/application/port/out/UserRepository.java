package kh.karazin.foodwise.auth.application.port.out;

import kh.karazin.foodwise.auth.domain.User;
import kh.karazin.foodwise.auth.domain.UserId;

import java.util.Optional;

/**
 * Driven port for user persistence.
 */
public interface UserRepository {

    boolean existsByEmail(String email);

    Optional<User> findByEmail(String email);

    Optional<User> findByGoogleId(String googleId);

    Optional<User> findByAppleId(String appleId);

    Optional<User> findById(UserId id);

    User save(User user);
}
