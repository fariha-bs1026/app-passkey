package com.fariha.apppasskey.security;

import com.fariha.apppasskey.config.JwtConfig;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;

import java.util.Collections;

import static org.assertj.core.api.Assertions.assertThat;

class JwtTokenProviderTest {

    private JwtTokenProvider jwtTokenProvider;
    private JwtConfig jwtConfig;

    @BeforeEach
    void setUp() {
        jwtConfig = new JwtConfig();
        jwtConfig.setSecret("test-secret-key-for-testing-purposes-only-256-bits-long");
        jwtConfig.setAccessExpiration(900000L);
        jwtConfig.setRefreshExpiration(604800000L);

        jwtTokenProvider = new JwtTokenProvider(jwtConfig);
        jwtTokenProvider.init();
    }

    @Test
    @DisplayName("Should generate valid access token from username")
    void generateAccessToken_FromUsername() {
        String token = jwtTokenProvider.generateAccessToken("test@example.com");

        assertThat(token).isNotNull();
        assertThat(token).isNotEmpty();
        assertThat(jwtTokenProvider.validateToken(token)).isTrue();
    }

    @Test
    @DisplayName("Should generate valid access token from authentication")
    void generateAccessToken_FromAuthentication() {
        UserDetails userDetails = new User(
                "test@example.com",
                "password",
                Collections.singletonList(new SimpleGrantedAuthority("ROLE_USER"))
        );
        Authentication authentication = new UsernamePasswordAuthenticationToken(
                userDetails, null, userDetails.getAuthorities()
        );

        String token = jwtTokenProvider.generateAccessToken(authentication);

        assertThat(token).isNotNull();
        assertThat(jwtTokenProvider.validateToken(token)).isTrue();
        assertThat(jwtTokenProvider.getUsernameFromToken(token)).isEqualTo("test@example.com");
    }

    @Test
    @DisplayName("Should generate refresh token as UUID")
    void generateRefreshToken_ReturnsUUID() {
        String refreshToken = jwtTokenProvider.generateRefreshToken();

        assertThat(refreshToken).isNotNull();
        assertThat(refreshToken).matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    }

    @Test
    @DisplayName("Should extract username from valid token")
    void getUsernameFromToken_ValidToken() {
        String email = "user@example.com";
        String token = jwtTokenProvider.generateAccessToken(email);

        String extractedUsername = jwtTokenProvider.getUsernameFromToken(token);

        assertThat(extractedUsername).isEqualTo(email);
    }

    @Test
    @DisplayName("Should validate valid token")
    void validateToken_ValidToken() {
        String token = jwtTokenProvider.generateAccessToken("test@example.com");

        boolean isValid = jwtTokenProvider.validateToken(token);

        assertThat(isValid).isTrue();
    }

    @Test
    @DisplayName("Should reject malformed token")
    void validateToken_MalformedToken() {
        boolean isValid = jwtTokenProvider.validateToken("malformed.token.here");

        assertThat(isValid).isFalse();
    }

    @Test
    @DisplayName("Should reject empty token")
    void validateToken_EmptyToken() {
        boolean isValid = jwtTokenProvider.validateToken("");

        assertThat(isValid).isFalse();
    }

    @Test
    @DisplayName("Should reject token with invalid signature")
    void validateToken_InvalidSignature() {
        String token = jwtTokenProvider.generateAccessToken("test@example.com");
        String tamperedToken = token.substring(0, token.length() - 5) + "xxxxx";

        boolean isValid = jwtTokenProvider.validateToken(tamperedToken);

        assertThat(isValid).isFalse();
    }

    @Test
    @DisplayName("Should return refresh expiration from config")
    void getRefreshExpiration_ReturnsConfigValue() {
        long expiration = jwtTokenProvider.getRefreshExpiration();

        assertThat(expiration).isEqualTo(604800000L);
    }

    @Test
    @DisplayName("Should generate unique tokens each time")
    void generateAccessToken_UniqueTokens() {
        String token1 = jwtTokenProvider.generateAccessToken("test@example.com");
        String token2 = jwtTokenProvider.generateAccessToken("test@example.com");

        assertThat(token1).isNotEqualTo(token2);
    }

    @Test
    @DisplayName("Should generate unique refresh tokens each time")
    void generateRefreshToken_UniqueTokens() {
        String refreshToken1 = jwtTokenProvider.generateRefreshToken();
        String refreshToken2 = jwtTokenProvider.generateRefreshToken();

        assertThat(refreshToken1).isNotEqualTo(refreshToken2);
    }
}
