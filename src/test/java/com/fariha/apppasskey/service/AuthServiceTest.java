package com.fariha.apppasskey.service;

import com.fariha.apppasskey.config.JwtConfig;
import com.fariha.apppasskey.dto.request.LoginRequest;
import com.fariha.apppasskey.dto.request.RefreshTokenRequest;
import com.fariha.apppasskey.dto.request.RegisterRequest;
import com.fariha.apppasskey.dto.response.AccountStatusResponse;
import com.fariha.apppasskey.dto.response.AuthResponse;
import com.fariha.apppasskey.dto.response.UserResponse;
import com.fariha.apppasskey.entity.Passkey;
import com.fariha.apppasskey.entity.RefreshToken;
import com.fariha.apppasskey.entity.User;
import com.fariha.apppasskey.repository.PasskeyRepository;
import com.fariha.apppasskey.security.JwtTokenProvider;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;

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
class AuthServiceTest {

    @Mock
    private UserService userService;

    @Mock
    private TokenService tokenService;

    @Mock
    private JwtTokenProvider jwtTokenProvider;

    @Mock
    private JwtConfig jwtConfig;

    @Mock
    private AuthenticationManager authenticationManager;

    @Mock
    private PasskeyRepository passkeyRepository;

    @Mock
    private HttpServletRequest httpRequest;

    @InjectMocks
    private AuthService authService;

    private User testUser;

    @BeforeEach
    void setUp() {
        testUser = User.builder()
                .id(UUID.randomUUID())
                .email("test@example.com")
                .username("testuser")
                .passwordHash("hashedPassword")
                .authMethods("password")
                .enabled(true)
                .build();
    }

    @Test
    @DisplayName("Should register user successfully")
    void register_Success() {
        RegisterRequest request = RegisterRequest.builder()
                .email("newuser@example.com")
                .username("newuser")
                .password("password123")
                .build();

        User newUser = User.builder()
                .id(UUID.randomUUID())
                .email("newuser@example.com")
                .username("newuser")
                .authMethods("password")
                .build();

        RefreshToken refreshToken = RefreshToken.builder()
                .id(UUID.randomUUID())
                .user(newUser)
                .tokenHash("refresh-token")
                .expiresAt(Instant.now().plusSeconds(3600))
                .build();

        UserResponse userResponse = UserResponse.builder()
                .email("newuser@example.com")
                .username("newuser")
                .build();

        when(userService.createUser(anyString(), anyString(), anyString())).thenReturn(newUser);
        when(jwtTokenProvider.generateAccessToken(anyString())).thenReturn("access-token");
        when(tokenService.createRefreshToken(any(User.class), anyString(), anyString())).thenReturn(refreshToken);
        when(jwtConfig.getAccessExpiration()).thenReturn(900000L);
        when(userService.toUserResponse(newUser)).thenReturn(userResponse);
        when(httpRequest.getHeader("User-Agent")).thenReturn("Test Browser");
        when(httpRequest.getRemoteAddr()).thenReturn("127.0.0.1");

        AuthResponse response = authService.register(request, httpRequest);

        assertThat(response.getAccessToken()).isEqualTo("access-token");
        assertThat(response.getRefreshToken()).isEqualTo("refresh-token");
        assertThat(response.getUser().getEmail()).isEqualTo("newuser@example.com");
        verify(userService).createUser("newuser@example.com", "newuser", "password123");
    }

    @Test
    @DisplayName("Should login successfully with password user")
    void login_Success() {
        LoginRequest request = LoginRequest.builder()
                .emailOrUsername("test@example.com")
                .password("password123")
                .build();

        RefreshToken refreshToken = RefreshToken.builder()
                .id(UUID.randomUUID())
                .user(testUser)
                .tokenHash("refresh-token")
                .build();

        UserResponse userResponse = UserResponse.builder()
                .email("test@example.com")
                .username("testuser")
                .build();

        Authentication authentication = mock(Authentication.class);

        when(userService.findByEmailOrUsername("test@example.com")).thenReturn(testUser);
        when(authenticationManager.authenticate(any(UsernamePasswordAuthenticationToken.class)))
                .thenReturn(authentication);
        when(jwtTokenProvider.generateAccessToken(authentication)).thenReturn("access-token");
        when(tokenService.createRefreshToken(any(User.class), anyString(), anyString())).thenReturn(refreshToken);
        when(jwtConfig.getAccessExpiration()).thenReturn(900000L);
        when(userService.toUserResponse(testUser)).thenReturn(userResponse);
        when(httpRequest.getHeader("User-Agent")).thenReturn("Test Browser");
        when(httpRequest.getRemoteAddr()).thenReturn("127.0.0.1");

        AuthResponse response = authService.login(request, httpRequest);

        assertThat(response.getAccessToken()).isEqualTo("access-token");
        assertThat(response.getRefreshToken()).isEqualTo("refresh-token");
    }

    @Test
    @DisplayName("Should reject login for OAuth-only user")
    void login_OAuthOnlyUser() {
        User oauthUser = User.builder()
                .id(UUID.randomUUID())
                .email("oauth@example.com")
                .username("oauthuser")
                .authMethods("google")
                .build();

        LoginRequest request = LoginRequest.builder()
                .emailOrUsername("oauth@example.com")
                .password("anypassword")
                .build();

        when(userService.findByEmailOrUsername("oauth@example.com")).thenReturn(oauthUser);

        assertThatThrownBy(() -> authService.login(request, httpRequest))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessageContaining("Password login not available");
    }

    @Test
    @DisplayName("Should refresh token successfully")
    void refreshToken_Success() {
        RefreshTokenRequest request = new RefreshTokenRequest();
        request.setRefreshToken("valid-refresh-token");

        RefreshToken newRefreshToken = RefreshToken.builder()
                .id(UUID.randomUUID())
                .user(testUser)
                .tokenHash("new-refresh-token")
                .build();

        UserResponse userResponse = UserResponse.builder()
                .email("test@example.com")
                .username("testuser")
                .build();

        when(tokenService.validateAndRotateRefreshToken("valid-refresh-token")).thenReturn(newRefreshToken);
        when(jwtTokenProvider.generateAccessToken(testUser.getEmail())).thenReturn("new-access-token");
        when(jwtConfig.getAccessExpiration()).thenReturn(900000L);
        when(userService.toUserResponse(testUser)).thenReturn(userResponse);

        AuthResponse response = authService.refreshToken(request);

        assertThat(response.getAccessToken()).isEqualTo("new-access-token");
        assertThat(response.getRefreshToken()).isEqualTo("new-refresh-token");
    }

    @Test
    @DisplayName("Should logout and revoke token")
    void logout_Success() {
        authService.logout("refresh-token");

        verify(tokenService).revokeToken("refresh-token");
    }

    @Test
    @DisplayName("Should handle logout without refresh token")
    void logout_NoToken() {
        authService.logout(null);

        verify(tokenService, never()).revokeToken(anyString());
    }

    @Test
    @DisplayName("Should get current user")
    void getCurrentUser_Success() {
        Authentication authentication = mock(Authentication.class);
        SecurityContext securityContext = mock(SecurityContext.class);

        when(securityContext.getAuthentication()).thenReturn(authentication);
        when(authentication.getName()).thenReturn("test@example.com");
        SecurityContextHolder.setContext(securityContext);

        UserResponse userResponse = UserResponse.builder()
                .email("test@example.com")
                .username("testuser")
                .build();

        when(userService.findByEmail("test@example.com")).thenReturn(testUser);
        when(userService.toUserResponse(testUser)).thenReturn(userResponse);

        UserResponse response = authService.getCurrentUser();

        assertThat(response.getEmail()).isEqualTo("test@example.com");
        assertThat(response.getUsername()).isEqualTo("testuser");
    }

    @Test
    @DisplayName("Should get account status")
    void getAccountStatus_Success() {
        Authentication authentication = mock(Authentication.class);
        SecurityContext securityContext = mock(SecurityContext.class);

        when(securityContext.getAuthentication()).thenReturn(authentication);
        when(authentication.getName()).thenReturn("test@example.com");
        SecurityContextHolder.setContext(securityContext);

        when(userService.findByEmail("test@example.com")).thenReturn(testUser);
        when(passkeyRepository.findByUser(testUser)).thenReturn(Collections.emptyList());

        AccountStatusResponse response = authService.getAccountStatus();

        assertThat(response.getEmail()).isEqualTo("test@example.com");
        assertThat(response.getUsername()).isEqualTo("testuser");
        assertThat(response.isHasPassword()).isTrue();
        assertThat(response.isHasGoogle()).isFalse();
        assertThat(response.getPasskeyCount()).isZero();
    }

    @Test
    @DisplayName("Should count passkeys in account status")
    void getAccountStatus_WithPasskeys() {
        Authentication authentication = mock(Authentication.class);
        SecurityContext securityContext = mock(SecurityContext.class);

        when(securityContext.getAuthentication()).thenReturn(authentication);
        when(authentication.getName()).thenReturn("test@example.com");
        SecurityContextHolder.setContext(securityContext);

        testUser.setAuthMethods("password,passkey");
        Passkey passkey1 = Passkey.builder().id(UUID.randomUUID()).build();
        Passkey passkey2 = Passkey.builder().id(UUID.randomUUID()).build();

        when(userService.findByEmail("test@example.com")).thenReturn(testUser);
        when(passkeyRepository.findByUser(testUser)).thenReturn(List.of(passkey1, passkey2));

        AccountStatusResponse response = authService.getAccountStatus();

        assertThat(response.isHasPasskey()).isTrue();
        assertThat(response.getPasskeyCount()).isEqualTo(2);
    }
}
