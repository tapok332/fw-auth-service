package kh.karazin.foodwise.auth.adapter.in.rest.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import kh.karazin.foodwise.auth.application.port.in.RegisterCommand;

public record RegistrationRequest(
        @NotBlank(message = "Email is required")
        @Email(message = "Email should be valid")
        String email,
        @NotBlank(message = "Password is required")
        @Size(min = 8, message = "Password must be at least 8 characters")
        String password,
        String name
) {
    public RegisterCommand toCommand() {
        return new RegisterCommand(email, password, name);
    }
}
