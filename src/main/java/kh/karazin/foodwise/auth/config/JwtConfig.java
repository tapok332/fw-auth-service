package kh.karazin.foodwise.auth.config;

import kh.karazin.foodwise.common.jwt.JwtProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;

@Configuration
@EnableConfigurationProperties(RefreshCookieProperties.class)
public class JwtConfig {

    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    public JwtProvider jwtProvider(
            @Value("${jwt.secret.access}") String accessSecret,
            @Value("${jwt.secret.refresh}") String refreshSecret,
            @Value("${jwt.exp-date.access.expMinutes}") long accessMinutes,
            @Value("${jwt.exp-date.refresh.expDays}") long refreshDays) {
        return new JwtProvider(accessSecret, refreshSecret, accessMinutes, refreshDays);
    }
}
