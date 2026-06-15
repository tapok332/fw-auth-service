package kh.karazin.foodwise.auth.adapter.out.persistence;

import kh.karazin.foodwise.auth.domain.User;
import kh.karazin.foodwise.auth.domain.UserId;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Unit test for the User persistence mapping: a brand-new user keeps its
 * domain-allocated id (INSERT path), while an existing user reconciles only the
 * OAuth provider ids on the managed row (UPDATE path).
 */
class UserPersistenceAdapterTest {

    private UserJpaRepository jpa;
    private UserPersistenceAdapter adapter;

    @BeforeEach
    void setUp() {
        jpa = mock(UserJpaRepository.class);
        adapter = new UserPersistenceAdapter(jpa, new UserPersistenceMapper());
    }

    @Test
    void save_newUser_insertsEntityWithDomainAllocatedId() {
        User user = User.register("a@b.com", "hash");
        when(jpa.findById(user.id().value())).thenReturn(Optional.empty());
        when(jpa.save(any(UserEntity.class))).thenAnswer(inv -> inv.getArgument(0));

        User saved = adapter.save(user);

        ArgumentCaptor<UserEntity> captor = ArgumentCaptor.forClass(UserEntity.class);
        org.mockito.Mockito.verify(jpa).save(captor.capture());
        UserEntity persisted = captor.getValue();

        assertThat(persisted.getId()).isEqualTo(user.id().value());
        assertThat(persisted.getEmail()).isEqualTo("a@b.com");
        assertThat(persisted.getPassword()).isEqualTo("hash");
        assertThat(persisted.getAuthorities().getRoles()).containsExactly("CLIENT");
        assertThat(saved.id()).isEqualTo(user.id());
    }

    @Test
    void save_existingUser_reconcilesOnlyProviderIds() {
        UUID id = UUID.randomUUID();
        UserEntity managed = UserEntity.builder()
                .id(id)
                .email("a@b.com")
                .password("hash")
                .authorities(new UserEntity.AuthoritiesJson(Set.of(), Set.of("CLIENT")))
                .isActive(true)
                .build();
        when(jpa.findById(id)).thenReturn(Optional.of(managed));
        when(jpa.save(any(UserEntity.class))).thenAnswer(inv -> inv.getArgument(0));

        User domain = new User(new UserId(id), "a@b.com", "hash", "google-link", null,
                Set.of(), Set.of("CLIENT"), true);
        adapter.save(domain);

        assertThat(managed.getGoogleId()).isEqualTo("google-link");
        assertThat(managed.getEmail()).isEqualTo("a@b.com");
        assertThat(managed.getPassword()).isEqualTo("hash");
    }

    @Test
    void findByEmail_mapsEntityToDomain() {
        UUID id = UUID.randomUUID();
        UserEntity entity = UserEntity.builder()
                .id(id)
                .email("a@b.com")
                .password("hash")
                .googleId("g-1")
                .authorities(new UserEntity.AuthoritiesJson(Set.of(), Set.of("CLIENT")))
                .isActive(true)
                .build();
        when(jpa.findByEmail("a@b.com")).thenReturn(Optional.of(entity));

        Optional<User> result = adapter.findByEmail("a@b.com");

        assertThat(result).isPresent();
        assertThat(result.get().id().value()).isEqualTo(id);
        assertThat(result.get().googleId()).isEqualTo("g-1");
        assertThat(result.get().active()).isTrue();
    }
}
