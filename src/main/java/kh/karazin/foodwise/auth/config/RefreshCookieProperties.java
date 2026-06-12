package kh.karazin.foodwise.auth.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Transport settings for the refresh-token cookie (ADR 0013).
 *
 * @param secure {@code false} only for local dev over plain http://localhost —
 *               browsers refuse Secure cookies on non-https origins (except
 *               Chrome's localhost carve-out, which Safari does not share).
 */
@ConfigurationProperties(prefix = "auth.refresh-cookie")
public record RefreshCookieProperties(boolean secure) {}
