package kh.karazin.foodwise.auth.service;

import kh.karazin.foodwise.auth.dto.LoginRequest;
import kh.karazin.foodwise.auth.dto.RegistrationRequest;
import kh.karazin.foodwise.auth.entity.RefreshTokenEntity;
import kh.karazin.foodwise.auth.entity.UserEntity;
import kh.karazin.foodwise.auth.repository.RefreshTokenRepository;
import kh.karazin.foodwise.auth.repository.UserRepository;
import kh.karazin.foodwise.common.exception.FoodWiseException;
import kh.karazin.foodwise.common.jwt.Authorities;
import kh.karazin.foodwise.common.jwt.JwtProvider;
import kh.karazin.foodwise.common.jwt.JwtResponse;
import kh.karazin.foodwise.common.jwt.Role;
import kh.karazin.foodwise.common.outbox.OutboxPublisher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock private UserRepository userRepository;
    @Mock private RefreshTokenRepository refreshTokenRepository;
    @Mock private PasswordEncoder passwordEncoder;
    @Mock private JwtProvider jwtProvider;
    @Mock private OutboxPublisher outboxPublisher;
    @Mock private GoogleOAuthService googleOAuthService;
    @Mock private AppleOAuthService appleOAuthService;

    @InjectMocks
    private AuthService authService;

    private UUID userId;
    private UserEntity testUser;

    @BeforeEach
    void setUp() {
        userId = UUID.randomUUID();
        testUser = new UserEntity("test@example.com", "hashedPassword");
        testUser.setId(userId);
    }

    private void mockJwtGeneration() {
        when(jwtProvider.generateAccessToken(anyString(), any(Authorities.class))).thenReturn("access-token");
        when(jwtProvider.getAccessTokenExpDate()).thenReturn(Instant.now().plusSeconds(3600));
        when(jwtProvider.generateRefreshToken(anyString())).thenReturn("refresh-token");
        when(jwtProvider.getRefreshTokenExpDate()).thenReturn(Instant.now().plusSeconds(86400));
        when(refreshTokenRepository.save(any(RefreshTokenEntity.class)))
                .thenAnswer(inv -> inv.getArgument(0));
    }

    @Nested
    class Registration {

        @Test
        void success_returnsJwtResponse() {
            var request = new RegistrationRequest("new@example.com", "password123", "Test User");

            when(userRepository.existsByEmail("new@example.com")).thenReturn(false);
            when(passwordEncoder.encode("password123")).thenReturn("hashedPassword");
            when(userRepository.save(any(UserEntity.class))).thenAnswer(inv -> {
                UserEntity saved = inv.getArgument(0);
                saved.setId(userId);
                return saved;
            });
            mockJwtGeneration();

            JwtResponse response = authService.register(request);

            assertNotNull(response);
            assertEquals("access-token", response.accessToken().tokenValue());
            assertEquals("refresh-token", response.refreshToken().tokenValue());
        }

        @Test
        void duplicateEmail_throwsException() {
            var request = new RegistrationRequest("existing@example.com", "password123", "Test");
            when(userRepository.existsByEmail("existing@example.com")).thenReturn(true);

            assertThrows(IllegalArgumentException.class, () -> authService.register(request));
        }

        @Test
        void publishesUserCreatedEvent() {
            var request = new RegistrationRequest("kafka@example.com", "password123", "Kafka User");

            when(userRepository.existsByEmail("kafka@example.com")).thenReturn(false);
            when(passwordEncoder.encode("password123")).thenReturn("hashedPassword");
            when(userRepository.save(any(UserEntity.class))).thenAnswer(inv -> {
                UserEntity saved = inv.getArgument(0);
                saved.setId(userId);
                return saved;
            });
            mockJwtGeneration();

            authService.register(request);

            verify(outboxPublisher).saveEvent(eq("user.created"), eq(userId.toString()), eq("user.created"), any(), any());
        }
    }

    @Nested
    class EmailLogin {

        @Test
        void success_returnsTokens() {
            var request = new LoginRequest("test@example.com", "password123");

            when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
            when(passwordEncoder.matches("password123", "hashedPassword")).thenReturn(true);
            mockJwtGeneration();

            JwtResponse response = authService.login(request);

            assertNotNull(response);
            assertEquals("access-token", response.accessToken().tokenValue());
        }

        @Test
        void wrongPassword_throwsUnauthorized() {
            var request = new LoginRequest("test@example.com", "wrongPassword");

            when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
            when(passwordEncoder.matches(eq("wrongPassword"), anyString())).thenReturn(false);

            FoodWiseException ex = assertThrows(FoodWiseException.class, () -> authService.login(request));
            assertEquals("unauthorizedError", ex.getErrorDetails().message());
        }

        /**
         * Pack 1, task 1.3 — account enumeration via {@code /auth/login} is
         * closed. Before the fix this path threw {@code USER_NOT_FOUND} (HTTP
         * 404), which an attacker used to probe which emails are registered.
         * It now throws the same {@code UNAUTHORIZED_ERROR} (HTTP 401) as a
         * wrong-password attempt — indistinguishable to the caller.
         */
        @Test
        void nonExistentUser_throwsUnauthorized() {
            var request = new LoginRequest("nobody@example.com", "password123");
            when(userRepository.findByEmail("nobody@example.com")).thenReturn(Optional.empty());
            // Bcrypt verification still runs against a stable guard hash so the
            // response time is identical to the wrong-password branch.
            when(passwordEncoder.matches(eq("password123"), anyString())).thenReturn(false);

            FoodWiseException ex = assertThrows(FoodWiseException.class, () -> authService.login(request));
            assertEquals("unauthorizedError", ex.getErrorDetails().message());
        }

        /**
         * The {@code ENUMERATION_GUARD_HASH} constant in {@link AuthService}
         * must remain a valid bcrypt encoding that rejects any plausible
         * plaintext — otherwise an attacker who learns the constant could
         * craft a password that authenticates as the "unknown user" sentinel.
         * BCrypt is a one-way function, so this is true by construction, but
         * we pin it explicitly: the live {@code BCryptPasswordEncoder} must
         * return {@code false} for a handful of guessed plaintexts.
         */
        @Test
        void enumerationGuardHash_rejectsPlausiblePlaintexts() {
            org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder live =
                    new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder();
            String guard = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";

            for (String guess : new String[]{
                    "password", "password123", "admin", "12345678", "", "letmein", "qwerty"}) {
                assertEquals(false, live.matches(guess, guard),
                        "ENUMERATION_GUARD_HASH must not be matchable by common passwords");
            }
        }

        @Test
        void bothBranchesReturnSameErrorMessage_preventingEnumeration() {
            // Branch A: unknown email
            var unknownEmailReq = new LoginRequest("ghost@example.com", "any-password");
            when(userRepository.findByEmail("ghost@example.com")).thenReturn(Optional.empty());
            when(passwordEncoder.matches(eq("any-password"), anyString())).thenReturn(false);
            FoodWiseException unknownEx = assertThrows(FoodWiseException.class,
                    () -> authService.login(unknownEmailReq));

            // Branch B: known email, wrong password
            var wrongPwdReq = new LoginRequest("test@example.com", "wrongPwd");
            when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
            when(passwordEncoder.matches(eq("wrongPwd"), anyString())).thenReturn(false);
            FoodWiseException wrongPwdEx = assertThrows(FoodWiseException.class,
                    () -> authService.login(wrongPwdReq));

            assertEquals(unknownEx.getErrorDetails().message(), wrongPwdEx.getErrorDetails().message());
            assertEquals(unknownEx.getErrorDetails().httpStatus(), wrongPwdEx.getErrorDetails().httpStatus());
        }
    }

    @Nested
    class GoogleLogin {

        @Test
        void existingGoogleUser_returnsTokens() {
            var googleInfo = new GoogleOAuthService.GoogleUserInfo("google-123", "google@example.com", "Google User", null);
            when(googleOAuthService.verify("google-id-token")).thenReturn(googleInfo);
            when(userRepository.findByGoogleId("google-123")).thenReturn(Optional.of(testUser));
            mockJwtGeneration();

            JwtResponse response = authService.loginWithGoogle("google-id-token");

            assertNotNull(response);
            assertEquals("access-token", response.accessToken().tokenValue());
            verify(userRepository, never()).save(any());
        }

        @Test
        void newGoogleUser_createsAccountAndReturnsTokens() {
            var googleInfo = new GoogleOAuthService.GoogleUserInfo("google-456", "new-google@example.com", "New Google", null);
            when(googleOAuthService.verify("google-id-token")).thenReturn(googleInfo);
            when(userRepository.findByGoogleId("google-456")).thenReturn(Optional.empty());
            when(userRepository.findByEmail("new-google@example.com")).thenReturn(Optional.empty());
            when(userRepository.save(any(UserEntity.class))).thenAnswer(inv -> {
                UserEntity saved = inv.getArgument(0);
                saved.setId(userId);
                return saved;
            });
            mockJwtGeneration();

            JwtResponse response = authService.loginWithGoogle("google-id-token");

            assertNotNull(response);
            verify(userRepository).save(any(UserEntity.class));
            verify(outboxPublisher).saveEvent(eq("user.created"), anyString(), eq("user.created"), any(), any());
        }

        @Test
        void existingEmailUser_linksGoogleAccount() {
            var googleInfo = new GoogleOAuthService.GoogleUserInfo("google-789", "test@example.com", "Test", null);
            when(googleOAuthService.verify("google-id-token")).thenReturn(googleInfo);
            when(userRepository.findByGoogleId("google-789")).thenReturn(Optional.empty());
            when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
            when(userRepository.save(testUser)).thenReturn(testUser);
            mockJwtGeneration();

            JwtResponse response = authService.loginWithGoogle("google-id-token");

            assertNotNull(response);
            assertEquals("google-789", testUser.getGoogleId());
            verify(userRepository).save(testUser);
            verify(outboxPublisher, never()).saveEvent(any(), any(), any(), any(), any());
        }

        @Test
        void invalidToken_throwsUnauthorized() {
            when(googleOAuthService.verify("bad-token")).thenThrow(
                    FoodWiseException.errorWithDescription(
                            kh.karazin.foodwise.common.exception.FoodWiseErrorCode.UNAUTHORIZED_ERROR, "Invalid Google ID token"));

            FoodWiseException ex = assertThrows(FoodWiseException.class, () -> authService.loginWithGoogle("bad-token"));
            assertEquals("unauthorizedError", ex.getErrorDetails().message());
        }
    }

    @Nested
    class AppleLogin {

        @Test
        void existingAppleUser_returnsTokens() {
            var appleInfo = new AppleOAuthService.AppleUserInfo("apple-123", "apple@example.com", null);
            when(appleOAuthService.verify("apple-id-token")).thenReturn(appleInfo);
            when(userRepository.findByAppleId("apple-123")).thenReturn(Optional.of(testUser));
            mockJwtGeneration();

            JwtResponse response = authService.loginWithApple("apple-id-token");

            assertNotNull(response);
            verify(userRepository, never()).save(any());
        }

        @Test
        void newAppleUser_createsAccountAndReturnsTokens() {
            var appleInfo = new AppleOAuthService.AppleUserInfo("apple-456", "new-apple@example.com", null);
            when(appleOAuthService.verify("apple-id-token")).thenReturn(appleInfo);
            when(userRepository.findByAppleId("apple-456")).thenReturn(Optional.empty());
            when(userRepository.findByEmail("new-apple@example.com")).thenReturn(Optional.empty());
            when(userRepository.save(any(UserEntity.class))).thenAnswer(inv -> {
                UserEntity saved = inv.getArgument(0);
                saved.setId(userId);
                return saved;
            });
            mockJwtGeneration();

            JwtResponse response = authService.loginWithApple("apple-id-token");

            assertNotNull(response);
            verify(userRepository).save(any(UserEntity.class));
            verify(outboxPublisher).saveEvent(eq("user.created"), anyString(), eq("user.created"), any(), any());
        }

        @Test
        void existingEmailUser_linksAppleAccount() {
            var appleInfo = new AppleOAuthService.AppleUserInfo("apple-789", "test@example.com", null);
            when(appleOAuthService.verify("apple-id-token")).thenReturn(appleInfo);
            when(userRepository.findByAppleId("apple-789")).thenReturn(Optional.empty());
            when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
            when(userRepository.save(testUser)).thenReturn(testUser);
            mockJwtGeneration();

            authService.loginWithApple("apple-id-token");

            assertEquals("apple-789", testUser.getAppleId());
            verify(userRepository).save(testUser);
        }

        @Test
        void hiddenEmail_usesPrivateRelayEmail() {
            var appleInfo = new AppleOAuthService.AppleUserInfo("apple-hidden", null, null);
            when(appleOAuthService.verify("apple-id-token")).thenReturn(appleInfo);
            when(userRepository.findByAppleId("apple-hidden")).thenReturn(Optional.empty());
            when(userRepository.save(any(UserEntity.class))).thenAnswer(inv -> {
                UserEntity saved = inv.getArgument(0);
                saved.setId(userId);
                return saved;
            });
            mockJwtGeneration();

            authService.loginWithApple("apple-id-token");

            verify(userRepository).save(argThat(user ->
                    user.getEmail().equals("apple-hidden@privaterelay.appleid.com")));
        }
    }

    @Nested
    class RefreshToken {

        @Test
        void validToken_returnsNewTokens() {
            // Stored entity matches the SHA-256 hash of "refresh-token" (computed at runtime by AuthService.sha256)
            var storedEntity = RefreshTokenEntity.builder()
                    .user(testUser)
                    .token("ignored-hash-matched-by-any")
                    .expiresAt(java.time.LocalDateTime.now().plusDays(1))
                    .revoked(false)
                    .build();

            when(jwtProvider.validateRefreshToken("refresh-token")).thenReturn(true);
            when(refreshTokenRepository.findByTokenAndRevokedFalse(anyString()))
                    .thenReturn(Optional.of(storedEntity));
            when(refreshTokenRepository.save(any(RefreshTokenEntity.class)))
                    .thenAnswer(inv -> inv.getArgument(0));
            when(jwtProvider.generateAccessToken(anyString(), any(Authorities.class))).thenReturn("new-access");
            when(jwtProvider.getAccessTokenExpDate()).thenReturn(Instant.now().plusSeconds(3600));
            when(jwtProvider.generateRefreshToken(anyString())).thenReturn("new-refresh");
            when(jwtProvider.getRefreshTokenExpDate()).thenReturn(Instant.now().plusSeconds(86400));

            JwtResponse response = authService.refreshToken("refresh-token");

            assertEquals("new-access", response.accessToken().tokenValue());
            assertEquals("new-refresh", response.refreshToken().tokenValue());
            assertTrue(storedEntity.getRevoked(), "Old refresh token must be revoked (rotation)");
        }

        @Test
        void invalidToken_throwsUnauthorized() {
            when(jwtProvider.validateRefreshToken("bad-token")).thenReturn(false);

            FoodWiseException ex = assertThrows(FoodWiseException.class,
                    () -> authService.refreshToken("bad-token"));
            assertEquals("unauthorizedError", ex.getErrorDetails().message());
        }
    }
}
