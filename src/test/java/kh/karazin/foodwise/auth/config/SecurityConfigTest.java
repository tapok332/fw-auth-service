package kh.karazin.foodwise.auth.config;

import org.junit.jupiter.api.Test;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Smoke test for security wiring in fw-auth-service.
 *
 * <p>Verifies the static metadata that guards the SecurityConfig — annotation-driven
 * contracts that get silently dropped if someone removes them during a refactor.
 *
 * <p>Why metadata-only:
 * <ul>
 *   <li>{@code @WebMvcTest} would drag in Spring Boot 4 servlet auto-configuration
 *       that fails to resolve in the slice (transitive {@code @PersistenceContext}
 *       in scanned components requires an EntityManagerFactory bean).</li>
 *   <li>The risk we're protecting against is regressions where someone accidentally
 *       drops {@code @EnableMethodSecurity}. Reflection catches that without
 *       spinning up a Spring context.</li>
 * </ul>
 *
 * <p>End-to-end role-based 401/403 verification is covered by manual smoke /
 * integration tests outside this module.
 */
class SecurityConfigTest {

    @Test
    void securityConfig_hasEnableMethodSecurity() {
        assertThat(SecurityConfig.class.isAnnotationPresent(EnableMethodSecurity.class))
                .as("SecurityConfig must enable @PreAuthorize via @EnableMethodSecurity")
                .isTrue();
    }
}
