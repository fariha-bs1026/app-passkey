package com.fariha.apppasskey.repository;

import com.fariha.apppasskey.entity.RecoveryCode;
import com.fariha.apppasskey.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public interface RecoveryCodeRepository extends JpaRepository<RecoveryCode, UUID> {

    List<RecoveryCode> findByUserAndUsedFalse(User user);

    long countByUserAndUsedFalse(User user);

    @Modifying
    void deleteByUser(User user);

    @Query("SELECT r FROM RecoveryCode r WHERE r.user = :user " +
           "AND r.used = false AND (r.expiresAt IS NULL OR r.expiresAt > :now)")
    List<RecoveryCode> findValidCodesForUser(@Param("user") User user, @Param("now") Instant now);

    @Query("SELECT COUNT(r) > 0 FROM RecoveryCode r WHERE r.user = :user " +
           "AND r.used = false AND (r.expiresAt IS NULL OR r.expiresAt > :now)")
    boolean hasValidCodes(@Param("user") User user, @Param("now") Instant now);
}
