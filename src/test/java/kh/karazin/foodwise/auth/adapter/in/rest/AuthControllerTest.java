package kh.karazin.foodwise.auth.adapter.in.rest;

import jakarta.servlet.http.Cookie;
import kh.karazin.foodwise.auth.application.port.in.AuthUseCase;
import kh.karazin.foodwise.auth.config.RefreshCookieProperties;
import kh.karazin.foodwise.common.exception.GlobalExceptionHandler;
import kh.karazin.foodwise.common.jwt.JwtResponse;
import kh.karazin.foodwise.common.jwt.TokenModel;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Slice test for {@link AuthController} (standalone MockMvc — see
 * {@link InternalAuthControllerTest} for why {@code @WebMvcTest} is avoided
 * on Spring Boot 4).
 *
 * <p>Locks the ADR 0013 transport contract:
 * <ul>
 *     <li>refresh token travels ONLY in an httpOnly cookie — never in the JSON body</li>
 *     <li>cookie attributes: HttpOnly, SameSite=Strict, Path=/auth, bounded Max-Age</li>
 *     <li>{@code /auth/refresh-token} and {@code /auth/logout} read the cookie, not the body</li>
 *     <li>logout always clears the cookie (Max-Age=0) and is idempotent without one</li>
 * </ul>
 */
class AuthControllerTest {

    private static final Instant NOW = Instant.parse("2026-06-12T12:00:00Z");
    private static final Instant ACCESS_EXP = NOW.plusSeconds(15 * 60);
    private static final Instant REFRESH_EXP = NOW.plusSeconds(30L * 24 * 3600);

    private AuthUseCase authUseCase;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        authUseCase = mock(AuthUseCase.class);
        var cookieFactory = new RefreshTokenCookieFactory(
                new RefreshCookieProperties(false),
                Clock.fixed(NOW, ZoneOffset.UTC));
        mockMvc = MockMvcBuilders.standaloneSetup(new AuthController(authUseCase, cookieFactory))
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
    }

    private static JwtResponse jwtPair() {
        return new JwtResponse(
                new TokenModel("access-jwt", ACCESS_EXP),
                new TokenModel("refresh-jwt", REFRESH_EXP));
    }

    @Nested
    class Login {

        @Test
        void should_return_access_token_only_and_set_httponly_refresh_cookie_when_login_succeeds() throws Exception {
            when(authUseCase.login(any())).thenReturn(jwtPair());

            MvcResult result = mockMvc.perform(post("/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"email\":\"a@b.com\",\"password\":\"secret123\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.accessToken.tokenValue").value("access-jwt"))
                    .andExpect(jsonPath("$.accessToken.expDate").exists())
                    // the refresh token MUST NOT leak into the JSON body (ADR 0013)
                    .andExpect(jsonPath("$.refreshToken").doesNotExist())
                    .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("refreshToken=refresh-jwt")))
                    .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("HttpOnly")))
                    .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("SameSite=Strict")))
                    .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Path=/auth")))
                    .andReturn();

            String setCookie = result.getResponse().getHeader(HttpHeaders.SET_COOKIE);
            assertNotNull(setCookie);
            // Max-Age equals the full remaining refresh-token lifetime (30 days here)
            assertTrue(setCookie.contains("Max-Age=" + (30L * 24 * 3600)),
                    "expected 30-day Max-Age, got: " + setCookie);
        }

        @Test
        void should_not_set_secure_attribute_when_configured_for_plain_http_dev() throws Exception {
            when(authUseCase.login(any())).thenReturn(jwtPair());

            MvcResult result = mockMvc.perform(post("/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"email\":\"a@b.com\",\"password\":\"secret123\"}"))
                    .andExpect(status().isOk())
                    .andReturn();

            String setCookie = result.getResponse().getHeader(HttpHeaders.SET_COOKIE);
            assertNotNull(setCookie);
            assertTrue(!setCookie.contains("Secure"), "dev profile must not emit Secure: " + setCookie);
        }
    }

    @Nested
    class Register {

        @Test
        void should_return_201_with_refresh_cookie_when_registration_succeeds() throws Exception {
            when(authUseCase.register(any())).thenReturn(jwtPair());

            mockMvc.perform(post("/auth/register")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"email\":\"a@b.com\",\"password\":\"secret123\"}"))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.refreshToken").doesNotExist())
                    .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("refreshToken=refresh-jwt")))
                    .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("HttpOnly")));
        }
    }

    @Nested
    class RefreshToken {

        @Test
        void should_rotate_tokens_from_cookie_when_refresh_cookie_present() throws Exception {
            when(authUseCase.refreshToken("old-refresh-jwt")).thenReturn(jwtPair());

            mockMvc.perform(post("/auth/refresh-token")
                            .cookie(new Cookie("refreshToken", "old-refresh-jwt")))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.accessToken.tokenValue").value("access-jwt"))
                    .andExpect(jsonPath("$.refreshToken").doesNotExist())
                    // rotation: the NEW refresh token is set as a fresh cookie
                    .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("refreshToken=refresh-jwt")));

            verify(authUseCase).refreshToken(eq("old-refresh-jwt"));
        }

        @Test
        void should_return_401_when_refresh_cookie_missing() throws Exception {
            mockMvc.perform(post("/auth/refresh-token"))
                    .andExpect(status().isUnauthorized());

            verify(authUseCase, never()).refreshToken(any());
        }
    }

    @Nested
    class Logout {

        @Test
        void should_revoke_token_and_expire_cookie_when_logout_with_cookie() throws Exception {
            mockMvc.perform(post("/auth/logout")
                            .cookie(new Cookie("refreshToken", "refresh-jwt")))
                    .andExpect(status().isNoContent())
                    .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("refreshToken=;")))
                    .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Max-Age=0")));

            verify(authUseCase).logout("refresh-jwt");
        }

        @Test
        void should_stay_idempotent_and_expire_cookie_when_logout_without_cookie() throws Exception {
            mockMvc.perform(post("/auth/logout"))
                    .andExpect(status().isNoContent())
                    .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Max-Age=0")));

            verify(authUseCase, never()).logout(any());
        }
    }
}
