package kh.karazin.foodwise.auth.adapter.in.rest.dto;

import kh.karazin.foodwise.common.jwt.TokenModel;

/**
 * Wire DTO for token-issuing endpoints. Carries only the access token — the
 * refresh token travels exclusively in the httpOnly cookie (ADR 0013) and must
 * never appear in a JSON body readable by browser scripts.
 */
public record AuthTokenResponse(TokenModel accessToken) {}
