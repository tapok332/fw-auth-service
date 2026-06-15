package kh.karazin.foodwise.auth.domain;

import kh.karazin.foodwise.common.jwt.Authorities;
import kh.karazin.foodwise.common.jwt.Role;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class UserTest {

    @Test
    void register_startsAsActiveClientWithPassword() {
        User user = User.register("a@b.com", "hash");

        assertThat(user.id()).isNotNull();
        assertThat(user.email()).isEqualTo("a@b.com");
        assertThat(user.passwordHash()).isEqualTo("hash");
        assertThat(user.googleId()).isNull();
        assertThat(user.appleId()).isNull();
        assertThat(user.active()).isTrue();
        assertThat(user.roleNames()).containsExactly("CLIENT");
    }

    @Test
    void fromGoogle_hasNoPasswordAndStoresProviderId() {
        User user = User.fromGoogle("g@b.com", "google-1");

        assertThat(user.passwordHash()).isNull();
        assertThat(user.googleId()).isEqualTo("google-1");
        assertThat(user.roleNames()).containsExactly("CLIENT");
    }

    @Test
    void fromApple_hasNoPasswordAndStoresProviderId() {
        User user = User.fromApple("a@b.com", "apple-1");

        assertThat(user.passwordHash()).isNull();
        assertThat(user.appleId()).isEqualTo("apple-1");
    }

    @Test
    void linkGoogle_setsProviderId() {
        User user = User.register("a@b.com", "hash");
        user.linkGoogle("google-99");
        assertThat(user.googleId()).isEqualTo("google-99");
    }

    @Test
    void linkApple_setsProviderId() {
        User user = User.register("a@b.com", "hash");
        user.linkApple("apple-99");
        assertThat(user.appleId()).isEqualTo("apple-99");
    }

    @Test
    void resolveAuthorities_parsesKnownRoles() {
        User user = new User(UserId.newId(), "a@b.com", "h", null, null,
                Set.of("orders:read"), Set.of("ADMIN", "CLIENT"), true);

        Authorities authorities = user.resolveAuthorities();

        assertThat(authorities.getRoles()).containsExactlyInAnyOrder(Role.ADMIN, Role.CLIENT);
        assertThat(authorities.getGrants()).containsExactly("orders:read");
    }

    @Test
    void resolveAuthorities_skipsUnknownRolesTolerantly() {
        User user = new User(UserId.newId(), "a@b.com", "h", null, null,
                Set.of(), Set.of("CLIENT", "SOME_FUTURE_ROLE"), true);

        Authorities authorities = user.resolveAuthorities();

        assertThat(authorities.getRoles()).containsExactly(Role.CLIENT);
    }

    @Test
    void resolveAuthorities_defaultsToClientWhenNoStoredRoles() {
        User user = new User(UserId.newId(), "a@b.com", "h", null, null, null, null, true);

        Authorities authorities = user.resolveAuthorities();

        assertThat(authorities.getRoles()).containsExactly(Role.CLIENT);
        assertThat(authorities.getGrants()).isEmpty();
    }
}
