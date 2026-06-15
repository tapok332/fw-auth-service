package kh.karazin.foodwise.auth.adapter.in.rest;

import kh.karazin.foodwise.auth.application.port.in.UserQueryUseCase;
import kh.karazin.foodwise.auth.domain.User;
import kh.karazin.foodwise.common.dto.internal.InternalUserInfoDto;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.*;

import java.util.Map;
import java.util.UUID;

/**
 * Internal endpoints for inter-service identity lookups (not exposed via gateway).
 *
 * <p>Returns typed {@link InternalUserInfoDto} per ADR 0010 (no {@code ApiResponse}
 * wrapper, no public DTO leak).
 */
@RestController
@RequestMapping("/internal")
@RequiredArgsConstructor
public class InternalAuthController {

    private final UserQueryUseCase userQueryUseCase;

    @GetMapping("/users/{userId}")
    public InternalUserInfoDto getUserById(@PathVariable UUID userId) {
        User user = userQueryUseCase.getUser(userId);
        return new InternalUserInfoDto(user.id().value(), user.email(), user.active());
    }

    @GetMapping("/validate-token")
    public Map<String, Boolean> validateToken() {
        // If request reaches here, the Gateway already validated the JWT
        return Map.of("valid", true);
    }
}
