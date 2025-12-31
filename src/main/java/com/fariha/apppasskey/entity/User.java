package com.fariha.apppasskey.entity;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

@Entity
@Table(name = "users")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(unique = true, nullable = false)
    private String email;

    @Column(unique = true, nullable = false)
    private String username;

    @Column(name = "password_hash")
    private String passwordHash;

    @Column(name = "email_verified")
    @Builder.Default
    private boolean emailVerified = false;

    @Builder.Default
    private boolean enabled = true;

    @Column(name = "auth_methods")
    @Builder.Default
    private String authMethods = "";

    public boolean hasAuthMethod(String method) {
        return authMethods != null && authMethods.contains(method);
    }

    public void addAuthMethod(String method) {
        if (authMethods == null || authMethods.isEmpty()) {
            authMethods = method;
        } else if (!hasAuthMethod(method)) {
            authMethods = authMethods + "," + method;
        }
    }

    public void removeAuthMethod(String method) {
        if (authMethods != null) {
            authMethods = authMethods.replace("," + method, "")
                    .replace(method + ",", "")
                    .replace(method, "");
        }
    }

    public Set<String> getAuthMethodsSet() {
        if (authMethods == null || authMethods.isEmpty()) {
            return new HashSet<>();
        }
        return new HashSet<>(java.util.Arrays.asList(authMethods.split(",")));
    }

    @CreationTimestamp
    @Column(name = "created_at", updatable = false)
    private Instant createdAt;

    @UpdateTimestamp
    @Column(name = "updated_at")
    private Instant updatedAt;

    @OneToMany(mappedBy = "user", cascade = CascadeType.ALL, orphanRemoval = true)
    @Builder.Default
    private Set<OAuthConnection> oauthConnections = new HashSet<>();

    @OneToMany(mappedBy = "user", cascade = CascadeType.ALL, orphanRemoval = true)
    @Builder.Default
    private Set<RefreshToken> refreshTokens = new HashSet<>();
}
