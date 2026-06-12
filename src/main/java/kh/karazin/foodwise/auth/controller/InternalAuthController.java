package kh.karazin.foodwise.auth.controller;

import kh.karazin.foodwise.auth.service.AuthService;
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

    private final AuthService authService;

    @GetMapping("/users/{userId}")
    public InternalUserInfoDto getUserById(@PathVariable UUID userId) {
        return authService.getUserInfo(userId);
    }

    @GetMapping("/validate-token")
    public Map<String, Boolean> validateToken() {
        // If request reaches here, the Gateway already validated the JWT
        return Map.of("valid", true);
    }
}
