package com.fariha.apppasskey.repository;

import com.fariha.apppasskey.entity.AuditLog;
import com.fariha.apppasskey.entity.AuditLog.EventType;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public interface AuditLogRepository extends JpaRepository<AuditLog, UUID> {

    Page<AuditLog> findByUserIdOrderByTimestampDesc(UUID userId, Pageable pageable);

    List<AuditLog> findByIpAddressAndTimestampAfter(String ipAddress, Instant since);

    @Query("SELECT a FROM AuditLog a WHERE a.userIdentifier = :identifier " +
           "AND a.eventType IN :eventTypes AND a.status = 'FAILURE' " +
           "AND a.timestamp > :since ORDER BY a.timestamp DESC")
    List<AuditLog> findRecentFailedAttempts(
            @Param("identifier") String identifier,
            @Param("eventTypes") List<EventType> eventTypes,
            @Param("since") Instant since);

    @Query("SELECT COUNT(a) FROM AuditLog a WHERE a.ipAddress = :ip " +
           "AND a.status = 'FAILURE' AND a.timestamp > :since")
    long countFailedAttemptsFromIp(@Param("ip") String ip, @Param("since") Instant since);

    @Query("SELECT a FROM AuditLog a WHERE a.eventType = 'SUSPICIOUS_ACTIVITY' " +
           "AND a.timestamp > :since ORDER BY a.timestamp DESC")
    List<AuditLog> findRecentSuspiciousActivity(@Param("since") Instant since);

    @Query("SELECT a.eventType, a.status, COUNT(a) FROM AuditLog a " +
           "WHERE a.userId = :userId AND a.timestamp > :since " +
           "GROUP BY a.eventType, a.status")
    List<Object[]> getAuthSummaryForUser(@Param("userId") UUID userId, @Param("since") Instant since);

    List<AuditLog> findByCredentialIdOrderByTimestampDesc(String credentialId);

    void deleteByTimestampBefore(Instant before);
}
