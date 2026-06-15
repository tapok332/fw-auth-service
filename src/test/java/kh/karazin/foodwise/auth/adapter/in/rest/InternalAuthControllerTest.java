package kh.karazin.foodwise.auth.adapter.in.rest;

import kh.karazin.foodwise.auth.application.port.in.UserQueryUseCase;
import kh.karazin.foodwise.auth.domain.User;
import kh.karazin.foodwise.auth.domain.UserId;
import kh.karazin.foodwise.common.exception.FoodWiseErrorCode;
import kh.karazin.foodwise.common.exception.FoodWiseException;
import kh.karazin.foodwise.common.exception.GlobalExceptionHandler;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.Set;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Slice test for {@link InternalAuthController}.
 *
 * <p>Uses standalone {@code MockMvc} rather than {@code @WebMvcTest} because the
 * project is on Spring Boot 4 where {@code @WebMvcTest} drags servlet
 * auto-configuration that fails to resolve transitive {@code @PersistenceContext}
 * usage. Standalone setup gives controller binding + Jackson + advice registration
 * without any Spring context start-up cost.
 *
 * <p>Locks the contract from ADR 0010:
 * <ul>
 *     <li>Response is a plain {@code InternalUserInfoDto} (no {@code ApiResponse} envelope)</li>
 *     <li>Forbidden auth-internal fields (password, authorities, googleId, …) MUST NOT leak</li>
 *     <li>{@code USER_NOT_FOUND} maps to HTTP 404</li>
 * </ul>
 */
class InternalAuthControllerTest {

    private UserQueryUseCase userQueryUseCase;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        userQueryUseCase = mock(UserQueryUseCase.class);
        mockMvc = MockMvcBuilders.standaloneSetup(new InternalAuthController(userQueryUseCase))
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
    }

    @Test
    void getUserById_returns_typed_InternalUserInfoDto_with_three_fields_no_envelope() throws Exception {
        UUID userId = UUID.fromString("11111111-1111-1111-1111-111111111111");
        when(userQueryUseCase.getUser(eq(userId)))
                .thenReturn(new User(new UserId(userId), "alice@example.com", "secret-hash",
                        "google-x", "apple-y", Set.of(), Set.of("CLIENT"), true));

        mockMvc.perform(get("/internal/users/{userId}", userId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(userId.toString()))
                .andExpect(jsonPath("$.email").value("alice@example.com"))
                .andExpect(jsonPath("$.isActive").value(true))
                // no envelope per ADR 0010
                .andExpect(jsonPath("$.data").doesNotExist())
                .andExpect(jsonPath("$.success").doesNotExist())
                .andExpect(jsonPath("$.error").doesNotExist())
                // forbidden auth-internal fields MUST NOT leak
                .andExpect(jsonPath("$.password").doesNotExist())
                .andExpect(jsonPath("$.authorities").doesNotExist())
                .andExpect(jsonPath("$.googleId").doesNotExist())
                .andExpect(jsonPath("$.appleId").doesNotExist());
    }

    @Test
    void getUserById_returns_404_when_user_missing() throws Exception {
        UUID userId = UUID.fromString("22222222-2222-2222-2222-222222222222");
        when(userQueryUseCase.getUser(eq(userId)))
                .thenThrow(FoodWiseException.errorWithDescription(FoodWiseErrorCode.USER_NOT_FOUND, userId));

        mockMvc.perform(get("/internal/users/{userId}", userId))
                .andExpect(status().isNotFound());
    }

    /**
     * Smoke test for the secondary {@code /internal/validate-token} endpoint.
     * That endpoint is intentionally outside ADR 0010 scope — it returns a
     * {@code Map<String, Boolean>} rather than a typed DTO. The test only
     * verifies the endpoint stays mounted and returns 200 OK.
     */
    @Test
    void validateToken_returns_valid_true() throws Exception {
        mockMvc.perform(get("/internal/validate-token"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true));
    }
}
