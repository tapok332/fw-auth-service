package kh.karazin.foodwise.auth.service;

import kh.karazin.foodwise.auth.dto.LoginRequest;
import kh.karazin.foodwise.auth.dto.RegistrationRequest;
import kh.karazin.foodwise.auth.entity.RefreshTokenEntity;
import kh.karazin.foodwise.auth.entity.UserEntity;
import kh.karazin.foodwise.auth.repository.RefreshTokenRepository;
import kh.karazin.foodwise.auth.repository.UserRepository;
import kh.karazin.foodwise.common.dto.internal.InternalUserInfoDto;
import kh.karazin.foodwise.common.event.EventTopics;
import kh.karazin.foodwise.common.event.payload.UserCreatedPayload;
import kh.karazin.foodwise.common.exception.FoodWiseErrorCode;
import kh.karazin.foodwise.common.exception.FoodWiseException;
import kh.karazin.foodwise.common.jwt.Authorities;
import kh.karazin.foodwise.common.jwt.JwtProvider;
import kh.karazin.foodwise.common.jwt.JwtResponse;
import kh.karazin.foodwise.common.jwt.Role;
import kh.karazin.foodwise.common.jwt.TokenModel;
import kh.karazin.foodwise.common.outbox.OutboxPublisher;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;
import java.util.UUID;

@Slf4j
@Service
@RequiredArgsConstructor
public class AuthService {

    /**
     * Stable bcrypt hash compared against when the email lookup misses, so that
     * the response time of {@link #login} is identical for unknown emails and
     * for known emails with wrong passwords. Prevents user-enumeration via a
     * response-time side channel. The plaintext that produced this hash is
     * irrelevant and not stored anywhere; any well-formed bcrypt string works.
     */
    private static final String ENUMERATION_GUARD_HASH =
            "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtProvider jwtProvider;
    private final OutboxPublisher outboxPublisher;
    private final GoogleOAuthService googleOAuthService;
    private final AppleOAuthService appleOAuthService;

    @Transactional
    public JwtResponse register(RegistrationRequest request) {
        if (userRepository.existsByEmail(request.email())) {
            throw new IllegalArgumentException("User with email already exists");
        }

        String hashedPassword = passwordEncoder.encode(request.password());
        var user = userRepository.save(new UserEntity(request.email(), hashedPassword));

        publishUserCreated(user, request.name());

        return generateJwt(user, new Authorities(Set.of(), Set.of(Role.CLIENT)));
    }

    /**
     * Authenticates a user by email + password. Returns identical {@code 401}
     * for an unknown email and for a wrong password so the response does not
     * disclose whether the account exists (Pack 1, task 1.3 — closes the
     * {@code USER_NOT_FOUND (404)} vs {@code UNAUTHORIZED_ERROR (401)} fork
     * exploited by account-enumeration probes). The bcrypt verification runs
     * on every code path to keep timing identical too.
     */
    @Transactional
    public JwtResponse login(LoginRequest request) {
        var userOpt = userRepository.findByEmail(request.email());

        // Always execute the bcrypt comparison so the response time of a
        // missing-email login is indistinguishable from a wrong-password login.
        String hashToCheck = userOpt.map(UserEntity::getPassword).orElse(ENUMERATION_GUARD_HASH);
        boolean passwordOk = passwordEncoder.matches(request.password(), hashToCheck);

        if (userOpt.isEmpty() || !passwordOk) {
            // INFO-level audit trail: observability without leaking the email
            // to the HTTP response (and without storing the email in the log
            // message itself — only a coarse "exists?" flag).
            log.info("Failed login attempt (account_exists={})", userOpt.isPresent());
            throw FoodWiseException.errorWithDescription(
                    FoodWiseErrorCode.UNAUTHORIZED_ERROR, "Invalid credentials");
        }

        var user = userOpt.get();
        return generateJwt(user, toAuthorities(user));
    }

    @Transactional
    public JwtResponse loginWithGoogle(String idToken) {
        var googleUser = googleOAuthService.verify(idToken);
        log.info("Google OAuth login: email={}, googleId={}", googleUser.email(), googleUser.googleId());

        var user = userRepository.findByGoogleId(googleUser.googleId())
                .orElseGet(() -> {
                    var existing = userRepository.findByEmail(googleUser.email()).orElse(null);
                    if (existing != null) {
                        existing.setGoogleId(googleUser.googleId());
                        return userRepository.save(existing);
                    }
                    var newUser = UserEntity.builder()
                            .email(googleUser.email())
                            .googleId(googleUser.googleId())
                            .authorities(new UserEntity.AuthoritiesJson(Set.of(), Set.of("CLIENT")))
                            .build();
                    newUser = userRepository.save(newUser);
                    publishUserCreated(newUser, googleUser.name());
                    return newUser;
                });

        return generateJwt(user, toAuthorities(user));
    }

    @Transactional
    public JwtResponse loginWithApple(String idToken) {
        var appleUser = appleOAuthService.verify(idToken);
        log.info("Apple OAuth login: email={}, appleId={}", appleUser.email(), appleUser.appleId());

        var user = userRepository.findByAppleId(appleUser.appleId())
                .orElseGet(() -> {
                    if (appleUser.email() != null) {
                        var existing = userRepository.findByEmail(appleUser.email()).orElse(null);
                        if (existing != null) {
                            existing.setAppleId(appleUser.appleId());
                            return userRepository.save(existing);
                        }
                    }
                    String email = appleUser.email() != null
                            ? appleUser.email()
                            : appleUser.appleId() + "@privaterelay.appleid.com";
                    var newUser = UserEntity.builder()
                            .email(email)
                            .appleId(appleUser.appleId())
                            .authorities(new UserEntity.AuthoritiesJson(Set.of(), Set.of("CLIENT")))
                            .build();
                    newUser = userRepository.save(newUser);
                    publishUserCreated(newUser, appleUser.name());
                    return newUser;
                });

        return generateJwt(user, toAuthorities(user));
    }

    @Transactional
    public JwtResponse refreshToken(String refreshToken) {
        if (!jwtProvider.validateRefreshToken(refreshToken)) {
            throw FoodWiseException.errorWithDescription(
                    FoodWiseErrorCode.UNAUTHORIZED_ERROR, "Invalid refresh token");
        }

        String tokenHash = sha256(refreshToken);
        var stored = refreshTokenRepository.findByTokenAndRevokedFalse(tokenHash)
                .orElseThrow(() -> FoodWiseException.errorWithDescription(
                        FoodWiseErrorCode.UNAUTHORIZED_ERROR, "Refresh token not found or revoked"));

        if (stored.getExpiresAt().isBefore(LocalDateTime.now())) {
            throw FoodWiseException.errorWithDescription(
                    FoodWiseErrorCode.UNAUTHORIZED_ERROR, "Refresh token expired");
        }

        // Revoke old token (rotation)
        stored.setRevoked(true);
        refreshTokenRepository.save(stored);

        var user = stored.getUser();
        return generateJwt(user, toAuthorities(user));
    }

    /**
     * Read-only lookup for the internal endpoint {@code GET /internal/users/{id}}.
     * Returns the typed wire DTO described in ADR 0010; throws
     * {@link FoodWiseException} {@code USER_NOT_FOUND} when the user is absent
     * so the {@code GlobalExceptionHandler} maps it to {@code 404}.
     */
    @Transactional(readOnly = true)
    public InternalUserInfoDto getUserInfo(UUID userId) {
        UserEntity user = userRepository.findById(userId)
                .orElseThrow(() -> FoodWiseException.errorWithDescription(
                        FoodWiseErrorCode.USER_NOT_FOUND, userId));
        return new InternalUserInfoDto(user.getId(), user.getEmail(), user.getIsActive());
    }

    @Transactional
    public void logout(String refreshToken) {
        String tokenHash = sha256(refreshToken);
        refreshTokenRepository.findByTokenAndRevokedFalse(tokenHash)
                .ifPresent(token -> {
                    token.setRevoked(true);
                    refreshTokenRepository.save(token);
                });
    }

    private void publishUserCreated(UserEntity user, String name) {
        var payload = new UserCreatedPayload(
                user.getId().toString(), user.getEmail(), name);
        outboxPublisher.saveEvent(
                EventTopics.USER_CREATED,
                user.getId().toString(),
                EventTopics.USER_CREATED,
                payload,
                null);
    }

    private JwtResponse generateJwt(UserEntity user, Authorities authorities) {
        String subject = user.getId().toString();
        String accessToken = jwtProvider.generateAccessToken(subject, authorities);
        String refreshToken = jwtProvider.generateRefreshToken(subject);

        // Store refresh token hash in DB
        String tokenHash = sha256(refreshToken);
        LocalDateTime expiresAt = LocalDateTime.ofInstant(
                jwtProvider.getRefreshTokenExpDate(), ZoneId.systemDefault());

        var refreshEntity = RefreshTokenEntity.builder()
                .user(user)
                .token(tokenHash)
                .expiresAt(expiresAt)
                .build();
        refreshTokenRepository.save(refreshEntity);

        return new JwtResponse(
                new TokenModel(accessToken, jwtProvider.getAccessTokenExpDate()),
                new TokenModel(refreshToken, jwtProvider.getRefreshTokenExpDate()));
    }

    private Authorities toAuthorities(UserEntity user) {
        if (user.getAuthorities() != null) {
            Set<Role> roles = new HashSet<>();
            for (String r : user.getAuthorities().getRoles()) {
                try { roles.add(Role.valueOf(r)); } catch (IllegalArgumentException ignored) {}
            }
            return new Authorities(
                    user.getAuthorities().getGrants() != null ? user.getAuthorities().getGrants() : Set.of(),
                    roles);
        }
        return new Authorities(Set.of(), Set.of(Role.CLIENT));
    }

    private static String sha256(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }
}
