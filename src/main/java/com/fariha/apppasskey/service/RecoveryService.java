package com.fariha.apppasskey.service;

import com.fariha.apppasskey.entity.RecoveryCode;
import com.fariha.apppasskey.entity.User;
import com.fariha.apppasskey.repository.RecoveryCodeRepository;
import com.fariha.apppasskey.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Service
@RequiredArgsConstructor
@Slf4j
public class RecoveryService {

    private final RecoveryCodeRepository recoveryCodeRepository;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    private static final int RECOVERY_CODE_COUNT = 8;
    private static final int CODE_LENGTH = 10;
    private static final String CODE_CHARACTERS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    private final SecureRandom secureRandom = new SecureRandom();

    @Transactional
    public List<String> generateRecoveryCodes(String userEmail) {
        User user = userRepository.findByEmail(userEmail)
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        recoveryCodeRepository.deleteByUser(user);

        List<String> plainCodes = new ArrayList<>();
        List<RecoveryCode> hashedCodes = new ArrayList<>();

        for (int i = 0; i < RECOVERY_CODE_COUNT; i++) {
            String plainCode = generateRandomCode();
            plainCodes.add(formatCode(plainCode));

            RecoveryCode recoveryCode = RecoveryCode.builder()
                    .user(user)
                    .codeHash(passwordEncoder.encode(plainCode))
                    .used(false)
                    .build();
            hashedCodes.add(recoveryCode);
        }

        recoveryCodeRepository.saveAll(hashedCodes);
        log.info("Generated {} recovery codes for user: {}", RECOVERY_CODE_COUNT, userEmail);

        return plainCodes;
    }

    @Transactional
    public User verifyRecoveryCode(String userEmail, String code) {
        User user = userRepository.findByEmail(userEmail)
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        String normalizedCode = code.replaceAll("[\\s-]", "").toUpperCase();

        List<RecoveryCode> validCodes = recoveryCodeRepository.findValidCodesForUser(user, Instant.now());

        for (RecoveryCode recoveryCode : validCodes) {
            if (passwordEncoder.matches(normalizedCode, recoveryCode.getCodeHash())) {
                recoveryCode.setUsed(true);
                recoveryCode.setUsedAt(Instant.now());
                recoveryCodeRepository.save(recoveryCode);

                log.info("Recovery code used for user: {}. Remaining codes: {}",
                        userEmail, validCodes.size() - 1);

                return user;
            }
        }

        log.warn("Invalid recovery code attempt for user: {}", userEmail);
        throw new RuntimeException("Invalid or expired recovery code");
    }

    public int getRemainingCodeCount(String userEmail) {
        User user = userRepository.findByEmail(userEmail)
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        return (int) recoveryCodeRepository.countByUserAndUsedFalse(user);
    }

    public boolean hasRecoveryCodes(String userEmail) {
        User user = userRepository.findByEmail(userEmail)
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        return recoveryCodeRepository.hasValidCodes(user, Instant.now());
    }

    private String generateRandomCode() {
        StringBuilder sb = new StringBuilder(CODE_LENGTH);
        for (int i = 0; i < CODE_LENGTH; i++) {
            sb.append(CODE_CHARACTERS.charAt(secureRandom.nextInt(CODE_CHARACTERS.length())));
        }
        return sb.toString();
    }

    private String formatCode(String code) {
        if (code.length() <= 5) {
            return code;
        }
        return code.substring(0, 5) + "-" + code.substring(5);
    }
}
