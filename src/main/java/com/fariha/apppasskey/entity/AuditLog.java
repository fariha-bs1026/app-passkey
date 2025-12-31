package com.fariha.apppasskey.entity;

import jakarta.persistence.*;
import lombok.*;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "audit_logs", indexes = {
    @Index(name = "idx_audit_user_id", columnList = "userId"),
    @Index(name = "idx_audit_event_type", columnList = "eventType"),
    @Index(name = "idx_audit_timestamp", columnList = "timestamp"),
    @Index(name = "idx_audit_ip_address", columnList = "ipAddress")
})
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class AuditLog {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    private UUID userId;

    private String userIdentifier;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private EventType eventType;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private EventStatus status;

    @Enumerated(EnumType.STRING)
    private AuthMethod authMethod;

    @Column(nullable = false)
    private String ipAddress;

    @Column(length = 500)
    private String userAgent;

    private String sessionId;

    private String credentialId;

    private String authenticatorAaguid;

    @Column(length = 1000)
    private String errorMessage;

    @Column(columnDefinition = "TEXT")
    private String details;

    @Column(nullable = false)
    private Instant timestamp;

    private String geoLocation;

    private Integer riskScore;

    public enum EventType {
        PASSWORD_LOGIN_ATTEMPT,
        PASSWORD_LOGIN_SUCCESS,
        PASSWORD_LOGIN_FAILURE,

        PASSKEY_REGISTRATION_START,
        PASSKEY_REGISTRATION_SUCCESS,
        PASSKEY_REGISTRATION_FAILURE,
        PASSKEY_AUTH_START,
        PASSKEY_AUTH_SUCCESS,
        PASSKEY_AUTH_FAILURE,
        PASSKEY_DELETED,

        OAUTH_LOGIN_ATTEMPT,
        OAUTH_LOGIN_SUCCESS,
        OAUTH_LOGIN_FAILURE,
        OAUTH_ACCOUNT_LINKED,

        TOKEN_REFRESH,
        TOKEN_REFRESH_FAILURE,
        TOKEN_REVOKED,

        LOGOUT,
        SESSION_EXPIRED,

        ACCOUNT_CREATED,
        ACCOUNT_LOCKED,
        ACCOUNT_UNLOCKED,
        PASSWORD_CHANGED,
        EMAIL_VERIFIED,

        RECOVERY_INITIATED,
        RECOVERY_COMPLETED,
        RECOVERY_FAILED,

        SUSPICIOUS_ACTIVITY,
        RATE_LIMIT_EXCEEDED,
        INVALID_TOKEN_USED
    }

    public enum EventStatus {
        SUCCESS,
        FAILURE,
        PENDING,
        BLOCKED
    }

    public enum AuthMethod {
        PASSWORD,
        PASSKEY,
        OAUTH_GOOGLE,
        REFRESH_TOKEN,
        RECOVERY_CODE
    }
}
