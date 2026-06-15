package kh.karazin.foodwise.auth.domain;

import kh.karazin.foodwise.common.jwt.Authorities;
import kh.karazin.foodwise.common.jwt.Role;

import java.util.HashSet;
import java.util.Set;

/**
 * User aggregate — the identity FoodWise authenticates.
 *
 * <p>A user is created either with an email/password pair (local registration)
 * or via an OAuth provider (Google/Apple), in which case the password is absent
 * and the provider id is stored. Every freshly created user starts with the
 * single {@link Role#CLIENT} role and no fine-grained grants.
 *
 * <p>Authorities are stored as raw strings (mirroring the JSONB column) and
 * resolved on demand into the shared {@link Authorities} contract: unknown role
 * strings are skipped tolerantly so a forward-compatible role added by a newer
 * service never breaks token issuance here.
 */
public class User {

    private final UserId id;
    private final String email;
    private final String passwordHash;
    private String googleId;
    private String appleId;
    private final Set<String> grants;
    private final Set<String> roleNames;
    private final boolean active;

    public User(UserId id, String email, String passwordHash, String googleId, String appleId,
                Set<String> grants, Set<String> roleNames, boolean active) {
        this.id = id;
        this.email = email;
        this.passwordHash = passwordHash;
        this.googleId = googleId;
        this.appleId = appleId;
        this.grants = grants;
        this.roleNames = roleNames;
        this.active = active;
    }

    /** Creates a user from a local email/password registration. */
    public static User register(String email, String passwordHash) {
        return new User(UserId.newId(), email, passwordHash, null, null,
                Set.of(), Set.of(Role.CLIENT.name()), true);
    }

    /** Creates a user on first Google sign-in. */
    public static User fromGoogle(String email, String googleId) {
        return new User(UserId.newId(), email, null, googleId, null,
                Set.of(), Set.of(Role.CLIENT.name()), true);
    }

    /** Creates a user on first Apple sign-in. */
    public static User fromApple(String email, String appleId) {
        return new User(UserId.newId(), email, null, null, appleId,
                Set.of(), Set.of(Role.CLIENT.name()), true);
    }

    /** Links an existing (email-registered) account to a Google identity. */
    public void linkGoogle(String googleId) {
        this.googleId = googleId;
    }

    /** Links an existing (email-registered) account to an Apple identity. */
    public void linkApple(String appleId) {
        this.appleId = appleId;
    }

    /**
     * Resolves the stored role/grant strings into the shared {@link Authorities}
     * contract used for token issuance. Unknown role strings are dropped; a user
     * without any stored authorities defaults to {@link Role#CLIENT}.
     */
    public Authorities resolveAuthorities() {
        if (roleNames == null) {
            return new Authorities(Set.of(), Set.of(Role.CLIENT));
        }
        Set<Role> roles = new HashSet<>();
        for (String name : roleNames) {
            try {
                roles.add(Role.valueOf(name));
            } catch (IllegalArgumentException ignored) {
                // forward-compatible: skip roles this service does not know
            }
        }
        return new Authorities(grants != null ? grants : Set.of(), roles);
    }

    public UserId id() {
        return id;
    }

    public String email() {
        return email;
    }

    public String passwordHash() {
        return passwordHash;
    }

    public String googleId() {
        return googleId;
    }

    public String appleId() {
        return appleId;
    }

    public Set<String> grants() {
        return grants;
    }

    public Set<String> roleNames() {
        return roleNames;
    }

    public boolean active() {
        return active;
    }
}
