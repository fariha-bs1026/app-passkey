package com.fariha.apppasskey.service;

import com.fariha.apppasskey.entity.AuditLog;
import com.fariha.apppasskey.entity.AuditLog.*;
import com.fariha.apppasskey.entity.User;
import com.fariha.apppasskey.repository.AuditLogRepository;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuditService {

    private final AuditLogRepository auditLogRepository;

    private static final int SUSPICIOUS_FAILURE_THRESHOLD = 5;
    private static final Duration FAILURE_WINDOW = Duration.ofMinutes(15);

    @Async
    public void logEvent(AuditLog.AuditLogBuilder builder) {
        try {
            AuditLog auditLog = builder
                    .timestamp(Instant.now())
                    .build();
            auditLogRepository.save(auditLog);
            log.debug("Audit log recorded: {} - {}", auditLog.getEventType(), auditLog.getStatus());
        } catch (Exception e) {
            log.error("Failed to save audit log", e);
        }
    }

    public void logPasswordLoginAttempt(String userIdentifier, String ipAddress, String userAgent) {
        logEvent(AuditLog.builder()
                .userIdentifier(userIdentifier)
                .eventType(EventType.PASSWORD_LOGIN_ATTEMPT)
                .status(EventStatus.PENDING)
                .authMethod(AuthMethod.PASSWORD)
                .ipAddress(ipAddress)
                .userAgent(userAgent));
    }

    public void logPasswordLoginSuccess(User user, String ipAddress, String userAgent) {
        logEvent(AuditLog.builder()
                .userId(user.getId())
                .userIdentifier(user.getEmail())
                .eventType(EventType.PASSWORD_LOGIN_SUCCESS)
                .status(EventStatus.SUCCESS)
                .authMethod(AuthMethod.PASSWORD)
                .ipAddress(ipAddress)
                .userAgent(userAgent));
    }

    public void logPasswordLoginFailure(String userIdentifier, String ipAddress, String userAgent, String error) {
        logEvent(AuditLog.builder()
                .userIdentifier(userIdentifier)
                .eventType(EventType.PASSWORD_LOGIN_FAILURE)
                .status(EventStatus.FAILURE)
                .authMethod(AuthMethod.PASSWORD)
                .ipAddress(ipAddress)
                .userAgent(userAgent)
                .errorMessage(error));

        checkForSuspiciousActivity(ipAddress, userIdentifier);
    }

    public void logPasskeyRegistrationStart(User user, String ipAddress, String userAgent) {
        logEvent(AuditLog.builder()
                .userId(user.getId())
                .userIdentifier(user.getEmail())
                .eventType(EventType.PASSKEY_REGISTRATION_START)
                .status(EventStatus.PENDING)
                .authMethod(AuthMethod.PASSKEY)
                .ipAddress(ipAddress)
                .userAgent(userAgent));
    }

    public void logPasskeyRegistrationSuccess(User user, String credentialId, String aaguid,
                                               String ipAddress, String userAgent) {
        logEvent(AuditLog.builder()
                .userId(user.getId())
                .userIdentifier(user.getEmail())
                .eventType(EventType.PASSKEY_REGISTRATION_SUCCESS)
                .status(EventStatus.SUCCESS)
                .authMethod(AuthMethod.PASSKEY)
                .credentialId(credentialId)
                .authenticatorAaguid(aaguid)
                .ipAddress(ipAddress)
                .userAgent(userAgent));
    }

    public void logPasskeyRegistrationFailure(User user, String ipAddress, String userAgent, String error) {
        logEvent(AuditLog.builder()
                .userId(user.getId())
                .userIdentifier(user.getEmail())
                .eventType(EventType.PASSKEY_REGISTRATION_FAILURE)
                .status(EventStatus.FAILURE)
                .authMethod(AuthMethod.PASSKEY)
                .ipAddress(ipAddress)
                .userAgent(userAgent)
                .errorMessage(error));
    }

    public void logPasskeyAuthStart(String ipAddress, String userAgent) {
        logEvent(AuditLog.builder()
                .eventType(EventType.PASSKEY_AUTH_START)
                .status(EventStatus.PENDING)
                .authMethod(AuthMethod.PASSKEY)
                .ipAddress(ipAddress)
                .userAgent(userAgent));
    }

    public void logPasskeyAuthSuccess(User user, String credentialId, String aaguid,
                                       String ipAddress, String userAgent) {
        logEvent(AuditLog.builder()
                .userId(user.getId())
                .userIdentifier(user.getEmail())
                .eventType(EventType.PASSKEY_AUTH_SUCCESS)
                .status(EventStatus.SUCCESS)
                .authMethod(AuthMethod.PASSKEY)
                .credentialId(credentialId)
                .authenticatorAaguid(aaguid)
                .ipAddress(ipAddress)
                .userAgent(userAgent));
    }

    public void logPasskeyAuthFailure(String ipAddress, String userAgent, String error) {
        logEvent(AuditLog.builder()
                .eventType(EventType.PASSKEY_AUTH_FAILURE)
                .status(EventStatus.FAILURE)
                .authMethod(AuthMethod.PASSKEY)
                .ipAddress(ipAddress)
                .userAgent(userAgent)
                .errorMessage(error));

        checkForSuspiciousActivity(ipAddress, null);
    }

    public void logPasskeyDeleted(User user, String credentialId, String ipAddress, String userAgent) {
        logEvent(AuditLog.builder()
                .userId(user.getId())
                .userIdentifier(user.getEmail())
                .eventType(EventType.PASSKEY_DELETED)
                .status(EventStatus.SUCCESS)
                .authMethod(AuthMethod.PASSKEY)
                .credentialId(credentialId)
                .ipAddress(ipAddress)
                .userAgent(userAgent));
    }

    public void logOAuthLoginSuccess(User user, String provider, String ipAddress, String userAgent) {
        logEvent(AuditLog.builder()
                .userId(user.getId())
                .userIdentifier(user.getEmail())
                .eventType(EventType.OAUTH_LOGIN_SUCCESS)
                .status(EventStatus.SUCCESS)
                .authMethod(provider.equalsIgnoreCase("google") ? AuthMethod.OAUTH_GOOGLE : null)
                .ipAddress(ipAddress)
                .userAgent(userAgent)
                .details("{\"provider\": \"" + provider + "\"}"));
    }

    public void logTokenRefresh(User user, String ipAddress, String userAgent) {
        logEvent(AuditLog.builder()
                .userId(user.getId())
                .userIdentifier(user.getEmail())
                .eventType(EventType.TOKEN_REFRESH)
                .status(EventStatus.SUCCESS)
                .authMethod(AuthMethod.REFRESH_TOKEN)
                .ipAddress(ipAddress)
                .userAgent(userAgent));
    }

    public void logTokenRefreshFailure(String ipAddress, String userAgent, String error) {
        logEvent(AuditLog.builder()
                .eventType(EventType.TOKEN_REFRESH_FAILURE)
                .status(EventStatus.FAILURE)
                .authMethod(AuthMethod.REFRESH_TOKEN)
                .ipAddress(ipAddress)
                .userAgent(userAgent)
                .errorMessage(error));
    }

    public void logLogout(User user, String ipAddress, String userAgent) {
        logEvent(AuditLog.builder()
                .userId(user.getId())
                .userIdentifier(user.getEmail())
                .eventType(EventType.LOGOUT)
                .status(EventStatus.SUCCESS)
                .ipAddress(ipAddress)
                .userAgent(userAgent));
    }

    public void logAccountCreated(User user, String ipAddress, String userAgent) {
        logEvent(AuditLog.builder()
                .userId(user.getId())
                .userIdentifier(user.getEmail())
                .eventType(EventType.ACCOUNT_CREATED)
                .status(EventStatus.SUCCESS)
                .ipAddress(ipAddress)
                .userAgent(userAgent));
    }

    public void logRateLimitExceeded(String ipAddress, String userAgent, String endpoint) {
        logEvent(AuditLog.builder()
                .eventType(EventType.RATE_LIMIT_EXCEEDED)
                .status(EventStatus.BLOCKED)
                .ipAddress(ipAddress)
                .userAgent(userAgent)
                .details("{\"endpoint\": \"" + endpoint + "\"}"));
    }

    public void logSuspiciousActivity(String ipAddress, String userIdentifier, String reason, int riskScore) {
        logEvent(AuditLog.builder()
                .userIdentifier(userIdentifier)
                .eventType(EventType.SUSPICIOUS_ACTIVITY)
                .status(EventStatus.BLOCKED)
                .ipAddress(ipAddress)
                .errorMessage(reason)
                .riskScore(riskScore));
    }

    public void logRecoveryInitiated(User user, String ipAddress, String userAgent) {
        logEvent(AuditLog.builder()
                .userId(user.getId())
                .userIdentifier(user.getEmail())
                .eventType(EventType.RECOVERY_INITIATED)
                .status(EventStatus.PENDING)
                .authMethod(AuthMethod.RECOVERY_CODE)
                .ipAddress(ipAddress)
                .userAgent(userAgent));
    }

    public void logRecoveryCompleted(User user, String ipAddress, String userAgent) {
        logEvent(AuditLog.builder()
                .userId(user.getId())
                .userIdentifier(user.getEmail())
                .eventType(EventType.RECOVERY_COMPLETED)
                .status(EventStatus.SUCCESS)
                .authMethod(AuthMethod.RECOVERY_CODE)
                .ipAddress(ipAddress)
                .userAgent(userAgent));
    }

    private void checkForSuspiciousActivity(String ipAddress, String userIdentifier) {
        Instant since = Instant.now().minus(FAILURE_WINDOW);
        long failureCount = auditLogRepository.countFailedAttemptsFromIp(ipAddress, since);

        if (failureCount >= SUSPICIOUS_FAILURE_THRESHOLD) {
            int riskScore = Math.min(100, (int) (failureCount * 10));
            logSuspiciousActivity(ipAddress, userIdentifier,
                    "Multiple failed authentication attempts detected", riskScore);
            log.warn("Suspicious activity detected from IP: {}. {} failures in {} minutes",
                    ipAddress, failureCount, FAILURE_WINDOW.toMinutes());
        }
    }

    public static String getClientIp(HttpServletRequest request) {
        String xForwardedFor = request.getHeader("X-Forwarded-For");
        if (xForwardedFor != null && !xForwardedFor.isEmpty()) {
            return xForwardedFor.split(",")[0].trim();
        }
        String xRealIp = request.getHeader("X-Real-IP");
        if (xRealIp != null && !xRealIp.isEmpty()) {
            return xRealIp;
        }
        return request.getRemoteAddr();
    }

    public static String getUserAgent(HttpServletRequest request) {
        String userAgent = request.getHeader("User-Agent");
        return userAgent != null ? userAgent.substring(0, Math.min(userAgent.length(), 500)) : "Unknown";
    }

    public List<AuditLog> getUserAuditHistory(UUID userId, int page, int size) {
        return auditLogRepository.findByUserIdOrderByTimestampDesc(userId,
                org.springframework.data.domain.PageRequest.of(page, size)).getContent();
    }

    public List<AuditLog> getPasskeyHistory(String credentialId) {
        return auditLogRepository.findByCredentialIdOrderByTimestampDesc(credentialId);
    }
}
