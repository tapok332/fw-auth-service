package kh.karazin.foodwise.auth.application.port.in;

/**
 * Command to authenticate a local user by email and password.
 */
public record LoginCommand(String email, String password) {}
