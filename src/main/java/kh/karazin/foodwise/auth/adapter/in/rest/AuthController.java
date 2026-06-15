package kh.karazin.foodwise.auth.adapter.in.rest;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import kh.karazin.foodwise.auth.adapter.in.rest.dto.AuthTokenResponse;
import kh.karazin.foodwise.auth.adapter.in.rest.dto.LoginRequest;
import kh.karazin.foodwise.auth.adapter.in.rest.dto.OAuthRequest;
import kh.karazin.foodwise.auth.adapter.in.rest.dto.RegistrationRequest;
import kh.karazin.foodwise.auth.application.port.in.AuthUseCase;
import kh.karazin.foodwise.common.exception.FoodWiseErrorCode;
import kh.karazin.foodwise.common.exception.FoodWiseException;
import kh.karazin.foodwise.common.jwt.JwtResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import static kh.karazin.foodwise.auth.adapter.in.rest.RefreshTokenCookieFactory.REFRESH_COOKIE;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
@Tag(name = "Authentication", description = "Registration, login, OAuth, and token management. "
        + "The refresh token is delivered only via an httpOnly cookie (ADR 0013).")
public class AuthController {

    private final AuthUseCase authUseCase;
    private final RefreshTokenCookieFactory refreshCookies;

    @Operation(summary = "Register new user with email/password")
    @PostMapping("/register")
    public ResponseEntity<AuthTokenResponse> register(@Valid @RequestBody RegistrationRequest request) {
        return respondWith(HttpStatus.CREATED, authUseCase.register(request.toCommand()));
    }

    @Operation(summary = "Login with email/password")
    @PostMapping("/login")
    public ResponseEntity<AuthTokenResponse> login(@Valid @RequestBody LoginRequest request) {
        return respondWith(HttpStatus.OK, authUseCase.login(request.toCommand()));
    }

    @Operation(summary = "Login or register with Google",
            description = "Send the ID token from Google Sign-In SDK. Creates account on first login.")
    @PostMapping("/google")
    public ResponseEntity<AuthTokenResponse> loginWithGoogle(@Valid @RequestBody OAuthRequest request) {
        return respondWith(HttpStatus.OK, authUseCase.loginWithGoogle(request.idToken()));
    }

    @Operation(summary = "Login or register with Apple",
            description = "Send the identity token from Sign in with Apple. Creates account on first login.")
    @PostMapping("/apple")
    public ResponseEntity<AuthTokenResponse> loginWithApple(@Valid @RequestBody OAuthRequest request) {
        return respondWith(HttpStatus.OK, authUseCase.loginWithApple(request.idToken()));
    }

    @Operation(summary = "Refresh access token",
            description = "Rotates the token pair using the httpOnly refresh cookie; no request body.")
    @PostMapping("/refresh-token")
    public ResponseEntity<AuthTokenResponse> refreshToken(
            @CookieValue(name = REFRESH_COOKIE, required = false) String refreshToken) {
        if (refreshToken == null || refreshToken.isBlank()) {
            throw FoodWiseException.errorWithDescription(
                    FoodWiseErrorCode.UNAUTHORIZED_ERROR, "Missing refresh token");
        }
        return respondWith(HttpStatus.OK, authUseCase.refreshToken(refreshToken));
    }

    @Operation(summary = "Logout — revoke refresh token and clear its cookie",
            description = "Idempotent: succeeds (204) even when no refresh cookie is present.")
    @PostMapping("/logout")
    public ResponseEntity<Void> logout(
            @CookieValue(name = REFRESH_COOKIE, required = false) String refreshToken) {
        if (refreshToken != null && !refreshToken.isBlank()) {
            authUseCase.logout(refreshToken);
        }
        return ResponseEntity.noContent()
                .header(HttpHeaders.SET_COOKIE, refreshCookies.expire().toString())
                .build();
    }

    /** Splits the issued pair: access token → JSON body, refresh token → httpOnly cookie. */
    private ResponseEntity<AuthTokenResponse> respondWith(HttpStatus status, JwtResponse tokens) {
        return ResponseEntity.status(status)
                .header(HttpHeaders.SET_COOKIE, refreshCookies.issue(tokens.refreshToken()).toString())
                .body(new AuthTokenResponse(tokens.accessToken()));
    }
}
