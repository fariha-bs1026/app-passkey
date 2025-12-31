package com.fariha.apppasskey.service;

import com.fariha.apppasskey.entity.RefreshToken;
import com.fariha.apppasskey.entity.User;
import com.fariha.apppasskey.exception.InvalidTokenException;
import com.fariha.apppasskey.repository.RefreshTokenRepository;
import com.fariha.apppasskey.security.JwtTokenProvider;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

@Service
@RequiredArgsConstructor
public class TokenService {

    private final RefreshTokenRepository refreshTokenRepository;
    private final JwtTokenProvider jwtTokenProvider;
    private final PasswordEncoder passwordEncoder;

    @Transactional
    public RefreshToken createRefreshToken(User user, String deviceInfo, String ipAddress) {
        String rawToken = jwtTokenProvider.generateRefreshToken();
        String tokenHash = passwordEncoder.encode(rawToken);

        RefreshToken refreshToken = RefreshToken.builder()
                .user(user)
                .tokenHash(tokenHash)
                .deviceInfo(deviceInfo)
                .ipAddress(ipAddress)
                .expiresAt(Instant.now().plusMillis(jwtTokenProvider.getRefreshExpiration()))
                .build();

        RefreshToken saved = refreshTokenRepository.save(refreshToken);

        return RefreshToken.builder()
                .id(saved.getId())
                .user(saved.getUser())
                .tokenHash(rawToken)
                .deviceInfo(saved.getDeviceInfo())
                .ipAddress(saved.getIpAddress())
                .expiresAt(saved.getExpiresAt())
                .createdAt(saved.getCreatedAt())
                .build();
    }

    @Transactional
    public RefreshToken validateAndRotateRefreshToken(String rawToken) {
        RefreshToken existingToken = refreshTokenRepository.findAll().stream()
                .filter(rt -> !rt.isRevoked())
                .filter(rt -> rt.getExpiresAt().isAfter(Instant.now()))
                .filter(rt -> passwordEncoder.matches(rawToken, rt.getTokenHash()))
                .findFirst()
                .orElseThrow(() -> new InvalidTokenException("Invalid or expired refresh token"));

        existingToken.setRevoked(true);
        existingToken.setRevokedAt(Instant.now());
        refreshTokenRepository.save(existingToken);

        return createRefreshToken(
                existingToken.getUser(),
                existingToken.getDeviceInfo(),
                existingToken.getIpAddress()
        );
    }

    @Transactional
    public void revokeAllUserTokens(User user) {
        refreshTokenRepository.revokeAllByUser(user, Instant.now());
    }

    @Transactional
    public void revokeToken(String rawToken) {
        refreshTokenRepository.findAll().stream()
                .filter(rt -> !rt.isRevoked())
                .filter(rt -> passwordEncoder.matches(rawToken, rt.getTokenHash()))
                .findFirst()
                .ifPresent(rt -> {
                    rt.setRevoked(true);
                    rt.setRevokedAt(Instant.now());
                    refreshTokenRepository.save(rt);
                });
    }
}
