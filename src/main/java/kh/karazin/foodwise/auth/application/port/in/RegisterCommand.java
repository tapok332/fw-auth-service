package kh.karazin.foodwise.auth.application.port.in;

/**
 * Command to register a new local (email/password) user. The {@code name} is
 * only forwarded to the {@code user.created} event; it is not stored by auth.
 */
public record RegisterCommand(String email, String password, String name) {}
