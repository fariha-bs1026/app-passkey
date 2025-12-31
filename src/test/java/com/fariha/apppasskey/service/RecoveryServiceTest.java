package com.fariha.apppasskey.service;

import com.fariha.apppasskey.entity.RecoveryCode;
import com.fariha.apppasskey.entity.User;
import com.fariha.apppasskey.repository.RecoveryCodeRepository;
import com.fariha.apppasskey.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class RecoveryServiceTest {

    @Mock
    private RecoveryCodeRepository recoveryCodeRepository;

    @Mock
    private UserRepository userRepository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @InjectMocks
    private RecoveryService recoveryService;

    private User testUser;

    @BeforeEach
    void setUp() {
        testUser = User.builder()
                .id(UUID.randomUUID())
                .email("test@example.com")
                .username("testuser")
                .build();
    }

    @Test
    @DisplayName("Should generate 8 recovery codes")
    void generateRecoveryCodes_Success() {
        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
        when(passwordEncoder.encode(anyString())).thenReturn("hashedCode");

        List<String> codes = recoveryService.generateRecoveryCodes("test@example.com");

        assertThat(codes).hasSize(8);
        codes.forEach(code -> {
            assertThat(code).matches("[A-Z2-9]{5}-[A-Z2-9]{5}");
        });
        verify(recoveryCodeRepository).deleteByUser(testUser);
        verify(recoveryCodeRepository).saveAll(anyList());
    }

    @Test
    @DisplayName("Should throw exception when user not found for code generation")
    void generateRecoveryCodes_UserNotFound() {
        when(userRepository.findByEmail("unknown@example.com")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> recoveryService.generateRecoveryCodes("unknown@example.com"))
                .isInstanceOf(UsernameNotFoundException.class)
                .hasMessage("User not found");
    }

    @Test
    @DisplayName("Should delete existing codes before generating new ones")
    void generateRecoveryCodes_DeletesExistingCodes() {
        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
        when(passwordEncoder.encode(anyString())).thenReturn("hashedCode");

        recoveryService.generateRecoveryCodes("test@example.com");

        verify(recoveryCodeRepository).deleteByUser(testUser);
    }

    @Test
    @DisplayName("Should verify valid recovery code")
    void verifyRecoveryCode_Success() {
        RecoveryCode validCode = RecoveryCode.builder()
                .id(UUID.randomUUID())
                .user(testUser)
                .codeHash("hashedCode")
                .used(false)
                .build();

        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
        when(recoveryCodeRepository.findValidCodesForUser(eq(testUser), any(Instant.class)))
                .thenReturn(List.of(validCode));
        when(passwordEncoder.matches("ABCDE12345", "hashedCode")).thenReturn(true);

        User result = recoveryService.verifyRecoveryCode("test@example.com", "ABCDE-12345");

        assertThat(result).isEqualTo(testUser);
        assertThat(validCode.isUsed()).isTrue();
        assertThat(validCode.getUsedAt()).isNotNull();
        verify(recoveryCodeRepository).save(validCode);
    }

    @Test
    @DisplayName("Should normalize recovery code before verification")
    void verifyRecoveryCode_NormalizesCode() {
        RecoveryCode validCode = RecoveryCode.builder()
                .id(UUID.randomUUID())
                .user(testUser)
                .codeHash("hashedCode")
                .used(false)
                .build();

        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
        when(recoveryCodeRepository.findValidCodesForUser(eq(testUser), any(Instant.class)))
                .thenReturn(List.of(validCode));
        when(passwordEncoder.matches("ABCDE12345", "hashedCode")).thenReturn(true);

        recoveryService.verifyRecoveryCode("test@example.com", "abcde-12345");

        verify(passwordEncoder).matches("ABCDE12345", "hashedCode");
    }

    @Test
    @DisplayName("Should throw exception for invalid recovery code")
    void verifyRecoveryCode_InvalidCode() {
        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
        when(recoveryCodeRepository.findValidCodesForUser(eq(testUser), any(Instant.class)))
                .thenReturn(List.of());

        assertThatThrownBy(() -> recoveryService.verifyRecoveryCode("test@example.com", "INVALID"))
                .isInstanceOf(RuntimeException.class)
                .hasMessage("Invalid or expired recovery code");
    }

    @Test
    @DisplayName("Should throw exception when no codes match")
    void verifyRecoveryCode_NoMatch() {
        RecoveryCode validCode = RecoveryCode.builder()
                .id(UUID.randomUUID())
                .user(testUser)
                .codeHash("hashedCode")
                .used(false)
                .build();

        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
        when(recoveryCodeRepository.findValidCodesForUser(eq(testUser), any(Instant.class)))
                .thenReturn(List.of(validCode));
        when(passwordEncoder.matches(anyString(), eq("hashedCode"))).thenReturn(false);

        assertThatThrownBy(() -> recoveryService.verifyRecoveryCode("test@example.com", "WRONG12345"))
                .isInstanceOf(RuntimeException.class)
                .hasMessage("Invalid or expired recovery code");
    }

    @Test
    @DisplayName("Should get remaining code count")
    void getRemainingCodeCount_Success() {
        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
        when(recoveryCodeRepository.countByUserAndUsedFalse(testUser)).thenReturn(5L);

        int count = recoveryService.getRemainingCodeCount("test@example.com");

        assertThat(count).isEqualTo(5);
    }

    @Test
    @DisplayName("Should throw exception when getting count for unknown user")
    void getRemainingCodeCount_UserNotFound() {
        when(userRepository.findByEmail("unknown@example.com")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> recoveryService.getRemainingCodeCount("unknown@example.com"))
                .isInstanceOf(UsernameNotFoundException.class)
                .hasMessage("User not found");
    }

    @Test
    @DisplayName("Should return true when user has recovery codes")
    void hasRecoveryCodes_True() {
        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
        when(recoveryCodeRepository.hasValidCodes(eq(testUser), any(Instant.class))).thenReturn(true);

        boolean hasCodes = recoveryService.hasRecoveryCodes("test@example.com");

        assertThat(hasCodes).isTrue();
    }

    @Test
    @DisplayName("Should return false when user has no recovery codes")
    void hasRecoveryCodes_False() {
        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
        when(recoveryCodeRepository.hasValidCodes(eq(testUser), any(Instant.class))).thenReturn(false);

        boolean hasCodes = recoveryService.hasRecoveryCodes("test@example.com");

        assertThat(hasCodes).isFalse();
    }

    @Test
    @DisplayName("Should throw exception when checking codes for unknown user")
    void hasRecoveryCodes_UserNotFound() {
        when(userRepository.findByEmail("unknown@example.com")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> recoveryService.hasRecoveryCodes("unknown@example.com"))
                .isInstanceOf(UsernameNotFoundException.class)
                .hasMessage("User not found");
    }
}
