package com.fariha.apppasskey.service;

import com.fariha.apppasskey.entity.RefreshToken;
import com.fariha.apppasskey.entity.User;
import com.fariha.apppasskey.exception.InvalidTokenException;
import com.fariha.apppasskey.repository.RefreshTokenRepository;
import com.fariha.apppasskey.security.JwtTokenProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class TokenServiceTest {

    @Mock
    private RefreshTokenRepository refreshTokenRepository;

    @Mock
    private JwtTokenProvider jwtTokenProvider;

    @Mock
    private PasswordEncoder passwordEncoder;

    @InjectMocks
    private TokenService tokenService;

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
    @DisplayName("Should create refresh token successfully")
    void createRefreshToken_Success() {
        when(jwtTokenProvider.generateRefreshToken()).thenReturn("raw-token-uuid");
        when(passwordEncoder.encode("raw-token-uuid")).thenReturn("hashed-token");
        when(jwtTokenProvider.getRefreshExpiration()).thenReturn(604800000L);
        when(refreshTokenRepository.save(any(RefreshToken.class))).thenAnswer(invocation -> {
            RefreshToken token = invocation.getArgument(0);
            token.setId(UUID.randomUUID());
            return token;
        });

        RefreshToken result = tokenService.createRefreshToken(testUser, "Chrome Browser", "192.168.1.1");

        assertThat(result).isNotNull();
        assertThat(result.getUser()).isEqualTo(testUser);
        assertThat(result.getTokenHash()).isEqualTo("raw-token-uuid");
        assertThat(result.getDeviceInfo()).isEqualTo("Chrome Browser");
        assertThat(result.getIpAddress()).isEqualTo("192.168.1.1");
        verify(refreshTokenRepository).save(any(RefreshToken.class));
    }

    @Test
    @DisplayName("Should validate and rotate refresh token successfully")
    void validateAndRotateRefreshToken_Success() {
        String rawToken = "valid-raw-token";
        RefreshToken existingToken = RefreshToken.builder()
                .id(UUID.randomUUID())
                .user(testUser)
                .tokenHash("hashed-token")
                .deviceInfo("Chrome Browser")
                .ipAddress("192.168.1.1")
                .expiresAt(Instant.now().plusSeconds(3600))
                .revoked(false)
                .build();

        when(refreshTokenRepository.findAll()).thenReturn(List.of(existingToken));
        when(passwordEncoder.matches(rawToken, "hashed-token")).thenReturn(true);
        when(jwtTokenProvider.generateRefreshToken()).thenReturn("new-raw-token");
        when(passwordEncoder.encode("new-raw-token")).thenReturn("new-hashed-token");
        when(jwtTokenProvider.getRefreshExpiration()).thenReturn(604800000L);
        when(refreshTokenRepository.save(any(RefreshToken.class))).thenAnswer(invocation -> {
            RefreshToken token = invocation.getArgument(0);
            if (token.getId() == null) {
                token.setId(UUID.randomUUID());
            }
            return token;
        });

        RefreshToken result = tokenService.validateAndRotateRefreshToken(rawToken);

        assertThat(result).isNotNull();
        assertThat(existingToken.isRevoked()).isTrue();
        assertThat(existingToken.getRevokedAt()).isNotNull();
        verify(refreshTokenRepository, times(2)).save(any(RefreshToken.class));
    }

    @Test
    @DisplayName("Should throw exception for invalid refresh token")
    void validateAndRotateRefreshToken_InvalidToken() {
        when(refreshTokenRepository.findAll()).thenReturn(Collections.emptyList());

        assertThatThrownBy(() -> tokenService.validateAndRotateRefreshToken("invalid-token"))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessage("Invalid or expired refresh token");
    }

    @Test
    @DisplayName("Should throw exception for expired refresh token")
    void validateAndRotateRefreshToken_ExpiredToken() {
        RefreshToken expiredToken = RefreshToken.builder()
                .id(UUID.randomUUID())
                .user(testUser)
                .tokenHash("hashed-token")
                .expiresAt(Instant.now().minusSeconds(3600))
                .revoked(false)
                .build();

        when(refreshTokenRepository.findAll()).thenReturn(List.of(expiredToken));

        assertThatThrownBy(() -> tokenService.validateAndRotateRefreshToken("some-token"))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessage("Invalid or expired refresh token");
    }

    @Test
    @DisplayName("Should throw exception for revoked refresh token")
    void validateAndRotateRefreshToken_RevokedToken() {
        RefreshToken revokedToken = RefreshToken.builder()
                .id(UUID.randomUUID())
                .user(testUser)
                .tokenHash("hashed-token")
                .expiresAt(Instant.now().plusSeconds(3600))
                .revoked(true)
                .build();

        when(refreshTokenRepository.findAll()).thenReturn(List.of(revokedToken));

        assertThatThrownBy(() -> tokenService.validateAndRotateRefreshToken("some-token"))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessage("Invalid or expired refresh token");
    }

    @Test
    @DisplayName("Should revoke all user tokens")
    void revokeAllUserTokens_Success() {
        tokenService.revokeAllUserTokens(testUser);

        verify(refreshTokenRepository).revokeAllByUser(eq(testUser), any(Instant.class));
    }

    @Test
    @DisplayName("Should revoke single token")
    void revokeToken_Success() {
        String rawToken = "token-to-revoke";
        RefreshToken token = RefreshToken.builder()
                .id(UUID.randomUUID())
                .user(testUser)
                .tokenHash("hashed-token")
                .revoked(false)
                .build();

        when(refreshTokenRepository.findAll()).thenReturn(List.of(token));
        when(passwordEncoder.matches(rawToken, "hashed-token")).thenReturn(true);

        tokenService.revokeToken(rawToken);

        assertThat(token.isRevoked()).isTrue();
        assertThat(token.getRevokedAt()).isNotNull();
        verify(refreshTokenRepository).save(token);
    }

    @Test
    @DisplayName("Should do nothing when revoking non-existent token")
    void revokeToken_TokenNotFound() {
        when(refreshTokenRepository.findAll()).thenReturn(Collections.emptyList());

        tokenService.revokeToken("non-existent-token");

        verify(refreshTokenRepository, never()).save(any(RefreshToken.class));
    }
}
