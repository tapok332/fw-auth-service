package kh.karazin.foodwise.auth.application.usecase;

import kh.karazin.foodwise.auth.application.port.in.LoginCommand;
import kh.karazin.foodwise.auth.application.port.in.RegisterCommand;
import kh.karazin.foodwise.auth.application.port.out.AppleTokenVerifier;
import kh.karazin.foodwise.auth.application.port.out.AppleUserInfo;
import kh.karazin.foodwise.auth.application.port.out.GoogleTokenVerifier;
import kh.karazin.foodwise.auth.application.port.out.GoogleUserInfo;
import kh.karazin.foodwise.auth.application.port.out.RefreshTokenRepository;
import kh.karazin.foodwise.auth.application.port.out.TokenService;
import kh.karazin.foodwise.auth.application.port.out.UserEventPublisher;
import kh.karazin.foodwise.auth.application.port.out.UserRepository;
import kh.karazin.foodwise.auth.domain.RefreshToken;
import kh.karazin.foodwise.auth.domain.User;
import kh.karazin.foodwise.auth.domain.UserId;
import kh.karazin.foodwise.common.exception.FoodWiseException;
import kh.karazin.foodwise.common.jwt.Authorities;
import kh.karazin.foodwise.common.jwt.JwtResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Instant;
import java.time.LocalDateTime;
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
    @Mock private TokenService tokenService;
    @Mock private UserEventPublisher userEventPublisher;
    @Mock private GoogleTokenVerifier googleTokenVerifier;
    @Mock private AppleTokenVerifier appleTokenVerifier;

    @InjectMocks
    private AuthService authService;

    private UUID userId;
    private User testUser;

    @BeforeEach
    void setUp() {
        userId = UUID.randomUUID();
        testUser = new User(new UserId(userId), "test@example.com", "hashedPassword",
                null, null, Set.of(), Set.of("CLIENT"), true);
    }

    private void mockTokenGeneration() {
        when(tokenService.generateAccessToken(anyString(), any(Authorities.class))).thenReturn("access-token");
        when(tokenService.getAccessTokenExpDate()).thenReturn(Instant.now().plusSeconds(3600));
        when(tokenService.generateRefreshToken(anyString())).thenReturn("refresh-token");
        when(tokenService.getRefreshTokenExpDate()).thenReturn(Instant.now().plusSeconds(86400));
        when(refreshTokenRepository.save(any(RefreshToken.class))).thenAnswer(inv -> inv.getArgument(0));
    }

    private static User savedWithId(UUID id, User u) {
        return new User(new UserId(id), u.email(), u.passwordHash(), u.googleId(), u.appleId(),
                u.grants(), u.roleNames(), u.active());
    }

    @Nested
    class Registration {

        @Test
        void success_returnsJwtResponse() {
            var request = new RegisterCommand("new@example.com", "password123", "Test User");

            when(userRepository.existsByEmail("new@example.com")).thenReturn(false);
            when(passwordEncoder.encode("password123")).thenReturn("hashedPassword");
            when(userRepository.save(any(User.class))).thenAnswer(inv -> savedWithId(userId, inv.getArgument(0)));
            mockTokenGeneration();

            JwtResponse response = authService.register(request);

            assertNotNull(response);
            assertEquals("access-token", response.accessToken().tokenValue());
            assertEquals("refresh-token", response.refreshToken().tokenValue());
        }

        @Test
        void duplicateEmail_throwsException() {
            var request = new RegisterCommand("existing@example.com", "password123", "Test");
            when(userRepository.existsByEmail("existing@example.com")).thenReturn(true);

            assertThrows(IllegalArgumentException.class, () -> authService.register(request));
        }

        @Test
        void publishesUserCreatedEvent() {
            var request = new RegisterCommand("kafka@example.com", "password123", "Kafka User");

            when(userRepository.existsByEmail("kafka@example.com")).thenReturn(false);
            when(passwordEncoder.encode("password123")).thenReturn("hashedPassword");
            when(userRepository.save(any(User.class))).thenAnswer(inv -> savedWithId(userId, inv.getArgument(0)));
            mockTokenGeneration();

            authService.register(request);

            verify(userEventPublisher).userCreated(eq(new UserId(userId)), eq("kafka@example.com"), eq("Kafka User"));
        }
    }

    @Nested
    class EmailLogin {

        @Test
        void success_returnsTokens() {
            var request = new LoginCommand("test@example.com", "password123");

            when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
            when(passwordEncoder.matches("password123", "hashedPassword")).thenReturn(true);
            mockTokenGeneration();

            JwtResponse response = authService.login(request);

            assertNotNull(response);
            assertEquals("access-token", response.accessToken().tokenValue());
        }

        @Test
        void wrongPassword_throwsUnauthorized() {
            var request = new LoginCommand("test@example.com", "wrongPassword");

            when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
            when(passwordEncoder.matches(eq("wrongPassword"), anyString())).thenReturn(false);

            FoodWiseException ex = assertThrows(FoodWiseException.class, () -> authService.login(request));
            assertEquals("unauthorizedError", ex.getErrorDetails().message());
        }

        /**
         * Pack 1, task 1.3 — account enumeration via {@code /auth/login} is
         * closed. An unknown email now throws the same {@code UNAUTHORIZED_ERROR}
         * (HTTP 401) as a wrong password — indistinguishable to the caller.
         */
        @Test
        void nonExistentUser_throwsUnauthorized() {
            var request = new LoginCommand("nobody@example.com", "password123");
            when(userRepository.findByEmail("nobody@example.com")).thenReturn(Optional.empty());
            // Bcrypt verification still runs against a stable guard hash so the
            // response time is identical to the wrong-password branch.
            when(passwordEncoder.matches(eq("password123"), anyString())).thenReturn(false);

            FoodWiseException ex = assertThrows(FoodWiseException.class, () -> authService.login(request));
            assertEquals("unauthorizedError", ex.getErrorDetails().message());
        }

        /**
         * The {@code ENUMERATION_GUARD_HASH} constant in {@code AuthService}
         * must remain a valid bcrypt encoding that rejects any plausible
         * plaintext — otherwise an attacker who learns the constant could craft
         * a password that authenticates as the "unknown user" sentinel.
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
            var unknownEmailReq = new LoginCommand("ghost@example.com", "any-password");
            when(userRepository.findByEmail("ghost@example.com")).thenReturn(Optional.empty());
            when(passwordEncoder.matches(eq("any-password"), anyString())).thenReturn(false);
            FoodWiseException unknownEx = assertThrows(FoodWiseException.class,
                    () -> authService.login(unknownEmailReq));

            // Branch B: known email, wrong password
            var wrongPwdReq = new LoginCommand("test@example.com", "wrongPwd");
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
            var googleInfo = new GoogleUserInfo("google-123", "google@example.com", "Google User", null);
            when(googleTokenVerifier.verify("google-id-token")).thenReturn(googleInfo);
            when(userRepository.findByGoogleId("google-123")).thenReturn(Optional.of(testUser));
            mockTokenGeneration();

            JwtResponse response = authService.loginWithGoogle("google-id-token");

            assertNotNull(response);
            assertEquals("access-token", response.accessToken().tokenValue());
            verify(userRepository, never()).save(any());
        }

        @Test
        void newGoogleUser_createsAccountAndReturnsTokens() {
            var googleInfo = new GoogleUserInfo("google-456", "new-google@example.com", "New Google", null);
            when(googleTokenVerifier.verify("google-id-token")).thenReturn(googleInfo);
            when(userRepository.findByGoogleId("google-456")).thenReturn(Optional.empty());
            when(userRepository.findByEmail("new-google@example.com")).thenReturn(Optional.empty());
            when(userRepository.save(any(User.class))).thenAnswer(inv -> savedWithId(userId, inv.getArgument(0)));
            mockTokenGeneration();

            JwtResponse response = authService.loginWithGoogle("google-id-token");

            assertNotNull(response);
            verify(userRepository).save(any(User.class));
            verify(userEventPublisher).userCreated(any(UserId.class), eq("new-google@example.com"), eq("New Google"));
        }

        @Test
        void existingEmailUser_linksGoogleAccount() {
            var googleInfo = new GoogleUserInfo("google-789", "test@example.com", "Test", null);
            when(googleTokenVerifier.verify("google-id-token")).thenReturn(googleInfo);
            when(userRepository.findByGoogleId("google-789")).thenReturn(Optional.empty());
            when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
            when(userRepository.save(testUser)).thenReturn(testUser);
            mockTokenGeneration();

            JwtResponse response = authService.loginWithGoogle("google-id-token");

            assertNotNull(response);
            assertEquals("google-789", testUser.googleId());
            verify(userRepository).save(testUser);
            verify(userEventPublisher, never()).userCreated(any(), any(), any());
        }

        @Test
        void invalidToken_throwsUnauthorized() {
            when(googleTokenVerifier.verify("bad-token")).thenThrow(
                    FoodWiseException.errorWithDescription(
                            kh.karazin.foodwise.common.exception.FoodWiseErrorCode.UNAUTHORIZED_ERROR,
                            "Invalid Google ID token"));

            FoodWiseException ex = assertThrows(FoodWiseException.class, () -> authService.loginWithGoogle("bad-token"));
            assertEquals("unauthorizedError", ex.getErrorDetails().message());
        }
    }

    @Nested
    class AppleLogin {

        @Test
        void existingAppleUser_returnsTokens() {
            var appleInfo = new AppleUserInfo("apple-123", "apple@example.com", null);
            when(appleTokenVerifier.verify("apple-id-token")).thenReturn(appleInfo);
            when(userRepository.findByAppleId("apple-123")).thenReturn(Optional.of(testUser));
            mockTokenGeneration();

            JwtResponse response = authService.loginWithApple("apple-id-token");

            assertNotNull(response);
            verify(userRepository, never()).save(any());
        }

        @Test
        void newAppleUser_createsAccountAndReturnsTokens() {
            var appleInfo = new AppleUserInfo("apple-456", "new-apple@example.com", null);
            when(appleTokenVerifier.verify("apple-id-token")).thenReturn(appleInfo);
            when(userRepository.findByAppleId("apple-456")).thenReturn(Optional.empty());
            when(userRepository.findByEmail("new-apple@example.com")).thenReturn(Optional.empty());
            when(userRepository.save(any(User.class))).thenAnswer(inv -> savedWithId(userId, inv.getArgument(0)));
            mockTokenGeneration();

            JwtResponse response = authService.loginWithApple("apple-id-token");

            assertNotNull(response);
            verify(userRepository).save(any(User.class));
            verify(userEventPublisher).userCreated(any(UserId.class), eq("new-apple@example.com"), isNull());
        }

        @Test
        void existingEmailUser_linksAppleAccount() {
            var appleInfo = new AppleUserInfo("apple-789", "test@example.com", null);
            when(appleTokenVerifier.verify("apple-id-token")).thenReturn(appleInfo);
            when(userRepository.findByAppleId("apple-789")).thenReturn(Optional.empty());
            when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
            when(userRepository.save(testUser)).thenReturn(testUser);
            mockTokenGeneration();

            authService.loginWithApple("apple-id-token");

            assertEquals("apple-789", testUser.appleId());
            verify(userRepository).save(testUser);
        }

        @Test
        void hiddenEmail_usesPrivateRelayEmail() {
            var appleInfo = new AppleUserInfo("apple-hidden", null, null);
            when(appleTokenVerifier.verify("apple-id-token")).thenReturn(appleInfo);
            when(userRepository.findByAppleId("apple-hidden")).thenReturn(Optional.empty());
            when(userRepository.save(any(User.class))).thenAnswer(inv -> savedWithId(userId, inv.getArgument(0)));
            mockTokenGeneration();

            authService.loginWithApple("apple-id-token");

            verify(userRepository).save(argThat(user ->
                    user.email().equals("apple-hidden@privaterelay.appleid.com")));
        }
    }

    @Nested
    class Refresh {

        @Test
        void validToken_returnsNewTokens() {
            var storedToken = new RefreshToken(UUID.randomUUID(), new UserId(userId),
                    "stored-hash", LocalDateTime.now().plusDays(1), false);

            when(tokenService.validateRefreshToken("refresh-token")).thenReturn(true);
            when(refreshTokenRepository.findActiveByHash(anyString())).thenReturn(Optional.of(storedToken));
            when(refreshTokenRepository.save(any(RefreshToken.class))).thenAnswer(inv -> inv.getArgument(0));
            when(userRepository.findById(new UserId(userId))).thenReturn(Optional.of(testUser));
            when(tokenService.generateAccessToken(anyString(), any(Authorities.class))).thenReturn("new-access");
            when(tokenService.getAccessTokenExpDate()).thenReturn(Instant.now().plusSeconds(3600));
            when(tokenService.generateRefreshToken(anyString())).thenReturn("new-refresh");
            when(tokenService.getRefreshTokenExpDate()).thenReturn(Instant.now().plusSeconds(86400));

            JwtResponse response = authService.refreshToken("refresh-token");

            assertEquals("new-access", response.accessToken().tokenValue());
            assertEquals("new-refresh", response.refreshToken().tokenValue());
            assertTrue(storedToken.revoked(), "Old refresh token must be revoked (rotation)");
        }

        @Test
        void invalidToken_throwsUnauthorized() {
            when(tokenService.validateRefreshToken("bad-token")).thenReturn(false);

            FoodWiseException ex = assertThrows(FoodWiseException.class,
                    () -> authService.refreshToken("bad-token"));
            assertEquals("unauthorizedError", ex.getErrorDetails().message());
        }
    }
}
