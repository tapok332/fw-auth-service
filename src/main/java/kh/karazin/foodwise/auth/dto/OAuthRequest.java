package kh.karazin.foodwise.auth.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Request for OAuth login (Google or Apple).
 * Client sends the ID token received from the provider SDK.
 */
public record OAuthRequest(
        @NotBlank(message = "ID token is required")
        String idToken
) {}
