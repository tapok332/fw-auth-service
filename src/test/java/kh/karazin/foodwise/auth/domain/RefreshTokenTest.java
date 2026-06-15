package kh.karazin.foodwise.auth.domain;

import kh.karazin.foodwise.auth.domain.exception.RefreshTokenExpiredException;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.assertThatCode;

class RefreshTokenTest {

    @Test
    void hashOf_isDeterministicAnd64HexChars() {
        String a = RefreshToken.hashOf("raw-token");
        String b = RefreshToken.hashOf("raw-token");

        assertThat(a).isEqualTo(b);
        assertThat(a).hasSize(64).matches("[0-9a-f]{64}");
        assertThat(RefreshToken.hashOf("other")).isNotEqualTo(a);
    }

    @Test
    void issue_storesHashNotRawAndStartsUnrevoked() {
        var token = RefreshToken.issue(UserId.newId(), "raw-token", LocalDateTime.now().plusDays(1));

        assertThat(token.id()).isNull();
        assertThat(token.revoked()).isFalse();
        assertThat(token.tokenHash()).isEqualTo(RefreshToken.hashOf("raw-token"));
        assertThat(token.tokenHash()).isNotEqualTo("raw-token");
    }

    @Test
    void ensureNotExpired_throwsForPastExpiry() {
        var token = RefreshToken.issue(UserId.newId(), "raw", LocalDateTime.now().minusSeconds(1));

        assertThatThrownBy(() -> token.ensureNotExpired(LocalDateTime.now()))
                .isInstanceOf(RefreshTokenExpiredException.class);
    }

    @Test
    void ensureNotExpired_passesForFutureExpiry() {
        var token = RefreshToken.issue(UserId.newId(), "raw", LocalDateTime.now().plusDays(1));

        assertThatCode(() -> token.ensureNotExpired(LocalDateTime.now())).doesNotThrowAnyException();
    }

    @Test
    void revoke_marksTokenRevoked() {
        var token = RefreshToken.issue(UserId.newId(), "raw", LocalDateTime.now().plusDays(1));

        token.revoke();

        assertThat(token.revoked()).isTrue();
    }
}
