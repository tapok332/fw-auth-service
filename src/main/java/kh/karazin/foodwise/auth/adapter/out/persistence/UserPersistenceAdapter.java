package kh.karazin.foodwise.auth.adapter.out.persistence;

import kh.karazin.foodwise.auth.application.port.out.UserRepository;
import kh.karazin.foodwise.auth.domain.User;
import kh.karazin.foodwise.auth.domain.UserId;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.Optional;

@Component
@RequiredArgsConstructor
class UserPersistenceAdapter implements UserRepository {

    private final UserJpaRepository users;
    private final UserPersistenceMapper mapper;

    @Override
    public boolean existsByEmail(String email) {
        return users.existsByEmail(email);
    }

    @Override
    public Optional<User> findByEmail(String email) {
        return users.findByEmail(email).map(mapper::toDomain);
    }

    @Override
    public Optional<User> findByGoogleId(String googleId) {
        return users.findByGoogleId(googleId).map(mapper::toDomain);
    }

    @Override
    public Optional<User> findByAppleId(String appleId) {
        return users.findByAppleId(appleId).map(mapper::toDomain);
    }

    @Override
    public Optional<User> findById(UserId id) {
        return users.findById(id.value()).map(mapper::toDomain);
    }

    @Override
    public User save(User user) {
        UserEntity saved = users.findById(user.id().value())
                .map(managed -> reconcile(managed, user))
                .orElseGet(() -> mapper.toNewEntity(user));
        return mapper.toDomain(users.save(saved));
    }

    /**
     * The only post-create mutation in this codebase is OAuth account linking,
     * so reconcile touches just the provider ids; email, password, authorities
     * and active flag are immutable once a user is created.
     */
    private UserEntity reconcile(UserEntity managed, User user) {
        managed.setGoogleId(user.googleId());
        managed.setAppleId(user.appleId());
        return managed;
    }
}
