package kh.karazin.foodwise.auth.config;

import kh.karazin.foodwise.common.jwt.JwtFilter;
import kh.karazin.foodwise.common.jwt.JwtProvider;
import kh.karazin.foodwise.common.security.InternalAuthFilter;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

/**
 * Security configuration for fw-auth-service.
 *
 * <h3>Authorization model</h3>
 * <ul>
 *   <li>Public endpoints (anonymous unauthenticated callers): {@code /auth/register},
 *       {@code /auth/login}, {@code /auth/google}, {@code /auth/apple},
 *       {@code /auth/refresh-token}, {@code /auth/logout}.</li>
 *   <li>{@code /auth/refresh-token} and {@code /auth/logout} are authenticated by
 *       possession of the httpOnly refresh cookie itself (ADR 0013), not by a Bearer
 *       token — a client whose access token already expired must still be able to
 *       log out. Cross-site abuse is blocked by {@code SameSite=Strict} on the cookie,
 *       and logout without a cookie is a harmless idempotent 204.</li>
 *   <li>{@code /internal/**} — gated by {@link InternalAuthFilter} (X-Internal-Token).</li>
 *   <li>{@code /actuator/health} — public for K8s probes.</li>
 * </ul>
 *
 * <p>{@link JwtFilter} still parses Bearer tokens when present. The shared
 * {@link kh.karazin.foodwise.common.security.XUserHeadersAuthFilter} is intentionally
 * NOT used here — auth-service is the JWT issuer, so it validates tokens directly
 * rather than trusting gateway-injected headers.
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final JwtProvider jwtProvider;

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http,
                                           @Value("${internal.service.secret}") String internalSecret) throws Exception {
        return http
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(
                                "/auth/register",
                                "/auth/login",
                                "/auth/google",
                                "/auth/apple",
                                "/auth/refresh-token",
                                "/auth/logout").permitAll()
                        .requestMatchers("/swagger-ui/**", "/v3/api-docs/**", "/actuator/health").permitAll()
                        .requestMatchers("/internal/**").permitAll()
                        .anyRequest().authenticated())
                .addFilterBefore(new InternalAuthFilter(internalSecret), UsernamePasswordAuthenticationFilter.class)
                .addFilterBefore(new JwtFilter(jwtProvider), UsernamePasswordAuthenticationFilter.class)
                .build();
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
