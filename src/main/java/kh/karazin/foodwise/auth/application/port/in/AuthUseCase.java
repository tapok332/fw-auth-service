package kh.karazin.foodwise.auth.application.port.in;

import kh.karazin.foodwise.common.jwt.JwtResponse;

/**
 * Driving port for authentication flows. Each issuing method returns the freshly
 * minted access/refresh pair; the driving adapter is responsible for splitting it
 * into the access-token body plus the httpOnly refresh cookie (ADR 0013).
 */
public interface AuthUseCase {

    JwtResponse register(RegisterCommand command);

    JwtResponse login(LoginCommand command);

    JwtResponse loginWithGoogle(String idToken);

    JwtResponse loginWithApple(String idToken);

    JwtResponse refreshToken(String refreshToken);

    void logout(String refreshToken);
}
