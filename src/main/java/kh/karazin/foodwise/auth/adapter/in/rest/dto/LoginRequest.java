package kh.karazin.foodwise.auth.adapter.in.rest.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import kh.karazin.foodwise.auth.application.port.in.LoginCommand;

public record LoginRequest(
        @NotBlank @Email String email,
        @NotBlank @Size(min = 8) String password
) {
    public LoginCommand toCommand() {
        return new LoginCommand(email, password);
    }
}
