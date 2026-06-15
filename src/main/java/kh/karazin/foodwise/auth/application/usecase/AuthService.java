package kh.karazin.foodwise.auth.application.usecase;

import kh.karazin.foodwise.auth.application.port.in.AuthUseCase;
import kh.karazin.foodwise.auth.application.port.in.LoginCommand;
import kh.karazin.foodwise.auth.application.port.in.RegisterCommand;
import kh.karazin.foodwise.auth.application.port.in.UserQueryUseCase;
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
import kh.karazin.foodwise.auth.domain.exception.RefreshTokenExpiredException;
import kh.karazin.foodwise.common.exception.FoodWiseErrorCode;
import kh.karazin.foodwise.common.exception.FoodWiseException;
import kh.karazin.foodwise.common.jwt.Authorities;
import kh.karazin.foodwise.common.jwt.JwtResponse;
import kh.karazin.foodwise.common.jwt.Role;
import kh.karazin.foodwise.common.jwt.TokenModel;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Set;
import java.util.UUID;

@Slf4j
@Service
@RequiredArgsConstructor
class AuthService implements AuthUseCase, UserQueryUseCase {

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
    private final TokenService tokenService;
    private final UserEventPublisher userEventPublisher;
    private final GoogleTokenVerifier googleTokenVerifier;
    private final AppleTokenVerifier appleTokenVerifier;

    @Override
    @Transactional
    public JwtResponse register(RegisterCommand command) {
        if (userRepository.existsByEmail(command.email())) {
            throw new IllegalArgumentException("User with email already exists");
        }

        String hashedPassword = passwordEncoder.encode(command.password());
        User user = userRepository.save(User.register(command.email(), hashedPassword));

        userEventPublisher.userCreated(user.id(), user.email(), command.name());

        return issueTokens(user, new Authorities(Set.of(), Set.of(Role.CLIENT)));
    }

    /**
     * Authenticates a user by email + password. Returns identical {@code 401}
     * for an unknown email and for a wrong password so the response does not
     * disclose whether the account exists (Pack 1, task 1.3). The bcrypt
     * verification runs on every code path to keep timing identical too.
     */
    @Override
    @Transactional
    public JwtResponse login(LoginCommand command) {
        var userOpt = userRepository.findByEmail(command.email());

        // Always execute the bcrypt comparison so the response time of a
        // missing-email login is indistinguishable from a wrong-password login.
        String hashToCheck = userOpt.map(User::passwordHash).orElse(ENUMERATION_GUARD_HASH);
        boolean passwordOk = passwordEncoder.matches(command.password(), hashToCheck);

        if (userOpt.isEmpty() || !passwordOk) {
            // INFO-level audit trail: observability without leaking the email.
            log.info("Failed login attempt (account_exists={})", userOpt.isPresent());
            throw FoodWiseException.errorWithDescription(
                    FoodWiseErrorCode.UNAUTHORIZED_ERROR, "Invalid credentials");
        }

        var user = userOpt.get();
        return issueTokens(user, user.resolveAuthorities());
    }

    @Override
    @Transactional
    public JwtResponse loginWithGoogle(String idToken) {
        GoogleUserInfo googleUser = googleTokenVerifier.verify(idToken);
        log.info("Google OAuth login: email={}, googleId={}", googleUser.email(), googleUser.googleId());

        var user = userRepository.findByGoogleId(googleUser.googleId())
                .orElseGet(() -> {
                    var existing = userRepository.findByEmail(googleUser.email()).orElse(null);
                    if (existing != null) {
                        existing.linkGoogle(googleUser.googleId());
                        return userRepository.save(existing);
                    }
                    var created = userRepository.save(User.fromGoogle(googleUser.email(), googleUser.googleId()));
                    userEventPublisher.userCreated(created.id(), created.email(), googleUser.name());
                    return created;
                });

        return issueTokens(user, user.resolveAuthorities());
    }

    @Override
    @Transactional
    public JwtResponse loginWithApple(String idToken) {
        AppleUserInfo appleUser = appleTokenVerifier.verify(idToken);
        log.info("Apple OAuth login: email={}, appleId={}", appleUser.email(), appleUser.appleId());

        var user = userRepository.findByAppleId(appleUser.appleId())
                .orElseGet(() -> {
                    if (appleUser.email() != null) {
                        var existing = userRepository.findByEmail(appleUser.email()).orElse(null);
                        if (existing != null) {
                            existing.linkApple(appleUser.appleId());
                            return userRepository.save(existing);
                        }
                    }
                    String email = appleUser.email() != null
                            ? appleUser.email()
                            : appleUser.appleId() + "@privaterelay.appleid.com";
                    var created = userRepository.save(User.fromApple(email, appleUser.appleId()));
                    userEventPublisher.userCreated(created.id(), created.email(), appleUser.name());
                    return created;
                });

        return issueTokens(user, user.resolveAuthorities());
    }

    @Override
    @Transactional
    public JwtResponse refreshToken(String refreshToken) {
        if (!tokenService.validateRefreshToken(refreshToken)) {
            throw FoodWiseException.errorWithDescription(
                    FoodWiseErrorCode.UNAUTHORIZED_ERROR, "Invalid refresh token");
        }

        String tokenHash = RefreshToken.hashOf(refreshToken);
        RefreshToken stored = refreshTokenRepository.findActiveByHash(tokenHash)
                .orElseThrow(() -> FoodWiseException.errorWithDescription(
                        FoodWiseErrorCode.UNAUTHORIZED_ERROR, "Refresh token not found or revoked"));

        try {
            stored.ensureNotExpired(LocalDateTime.now());
        } catch (RefreshTokenExpiredException e) {
            throw FoodWiseException.errorWithDescription(
                    FoodWiseErrorCode.UNAUTHORIZED_ERROR, "Refresh token expired");
        }

        // Rotation: the presented token is single-use — revoke before re-issuing.
        stored.revoke();
        refreshTokenRepository.save(stored);

        User user = userRepository.findById(stored.userId())
                .orElseThrow(() -> FoodWiseException.errorWithDescription(
                        FoodWiseErrorCode.UNAUTHORIZED_ERROR, "Refresh token not found or revoked"));
        return issueTokens(user, user.resolveAuthorities());
    }

    @Override
    @Transactional(readOnly = true)
    public User getUser(UUID userId) {
        return userRepository.findById(new UserId(userId))
                .orElseThrow(() -> FoodWiseException.errorWithDescription(
                        FoodWiseErrorCode.USER_NOT_FOUND, userId));
    }

    @Override
    @Transactional
    public void logout(String refreshToken) {
        String tokenHash = RefreshToken.hashOf(refreshToken);
        refreshTokenRepository.findActiveByHash(tokenHash)
                .ifPresent(token -> {
                    token.revoke();
                    refreshTokenRepository.save(token);
                });
    }

    private JwtResponse issueTokens(User user, Authorities authorities) {
        String subject = user.id().value().toString();
        String accessToken = tokenService.generateAccessToken(subject, authorities);
        String refreshToken = tokenService.generateRefreshToken(subject);

        LocalDateTime expiresAt = LocalDateTime.ofInstant(
                tokenService.getRefreshTokenExpDate(), ZoneId.systemDefault());
        refreshTokenRepository.save(RefreshToken.issue(user.id(), refreshToken, expiresAt));

        return new JwtResponse(
                new TokenModel(accessToken, tokenService.getAccessTokenExpDate()),
                new TokenModel(refreshToken, tokenService.getRefreshTokenExpDate()));
    }
}
