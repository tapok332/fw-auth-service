package kh.karazin.foodwise.auth.adapter.out.persistence;

import kh.karazin.foodwise.auth.domain.User;
import kh.karazin.foodwise.auth.domain.UserId;
import org.springframework.stereotype.Component;

/**
 * Explicit mapping between the {@link User} aggregate and its JPA row.
 */
@Component
class UserPersistenceMapper {

    User toDomain(UserEntity e) {
        UserEntity.AuthoritiesJson auth = e.getAuthorities();
        return new User(
                new UserId(e.getId()),
                e.getEmail(),
                e.getPassword(),
                e.getGoogleId(),
                e.getAppleId(),
                auth != null ? auth.getGrants() : null,
                auth != null ? auth.getRoles() : null,
                Boolean.TRUE.equals(e.getIsActive()));
    }

    UserEntity toNewEntity(User u) {
        return UserEntity.builder()
                .id(u.id().value())
                .email(u.email())
                .password(u.passwordHash())
                .googleId(u.googleId())
                .appleId(u.appleId())
                .authorities(new UserEntity.AuthoritiesJson(u.grants(), u.roleNames()))
                .isActive(u.active())
                .build();
    }
}
