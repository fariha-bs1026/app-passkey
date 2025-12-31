package com.fariha.apppasskey.controller;

import com.fariha.apppasskey.dto.request.LoginRequest;
import com.fariha.apppasskey.dto.request.RegisterRequest;
import com.fariha.apppasskey.dto.request.RefreshTokenRequest;
import com.fariha.apppasskey.dto.response.AuthResponse;
import com.fariha.apppasskey.entity.User;
import com.fariha.apppasskey.repository.RefreshTokenRepository;
import com.fariha.apppasskey.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.*;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
class AuthControllerIntegrationTest {

    @LocalServerPort
    private int port;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    private RestTemplate restTemplate;
    private String baseUrl;

    @BeforeEach
    void setUp() {
        restTemplate = new RestTemplate();
        baseUrl = "http://localhost:" + port + "/api/auth";
        refreshTokenRepository.deleteAll();
        userRepository.deleteAll();
    }

    @Test
    @DisplayName("Should register new user successfully")
    void register_Success() {
        RegisterRequest request = RegisterRequest.builder()
                .email("newuser@example.com")
                .username("newuser")
                .password("password123")
                .build();

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<RegisterRequest> entity = new HttpEntity<>(request, headers);

        ResponseEntity<AuthResponse> response = restTemplate.exchange(
                baseUrl + "/register",
                HttpMethod.POST,
                entity,
                AuthResponse.class
        );

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(response.getBody()).isNotNull();
        assertThat(response.getBody().getAccessToken()).isNotNull();
        assertThat(response.getBody().getRefreshToken()).isNotNull();
        assertThat(response.getBody().getUser().getEmail()).isEqualTo("newuser@example.com");
        assertThat(userRepository.findByEmail("newuser@example.com")).isPresent();
    }

    @Test
    @DisplayName("Should reject registration with duplicate email")
    void register_DuplicateEmail() {
        createUser("existing@example.com", "existinguser", "password123");

        RegisterRequest request = RegisterRequest.builder()
                .email("existing@example.com")
                .username("newuser")
                .password("password123")
                .build();

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<RegisterRequest> entity = new HttpEntity<>(request, headers);

        assertThatThrownBy(() -> restTemplate.exchange(
                baseUrl + "/register",
                HttpMethod.POST,
                entity,
                String.class
        )).isInstanceOf(HttpClientErrorException.Conflict.class);
    }

    @Test
    @DisplayName("Should reject registration with invalid email format")
    void register_InvalidEmail() {
        RegisterRequest request = RegisterRequest.builder()
                .email("invalid-email")
                .username("testuser")
                .password("password123")
                .build();

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<RegisterRequest> entity = new HttpEntity<>(request, headers);

        assertThatThrownBy(() -> restTemplate.exchange(
                baseUrl + "/register",
                HttpMethod.POST,
                entity,
                String.class
        )).isInstanceOf(HttpClientErrorException.BadRequest.class);
    }

    @Test
    @DisplayName("Should reject registration with short password")
    void register_ShortPassword() {
        RegisterRequest request = RegisterRequest.builder()
                .email("test@example.com")
                .username("testuser")
                .password("short")
                .build();

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<RegisterRequest> entity = new HttpEntity<>(request, headers);

        assertThatThrownBy(() -> restTemplate.exchange(
                baseUrl + "/register",
                HttpMethod.POST,
                entity,
                String.class
        )).isInstanceOf(HttpClientErrorException.BadRequest.class);
    }

    @Test
    @DisplayName("Should login successfully with email")
    void login_WithEmail_Success() {
        createUser("test@example.com", "testuser", "password123");

        LoginRequest request = LoginRequest.builder()
                .emailOrUsername("test@example.com")
                .password("password123")
                .build();

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<LoginRequest> entity = new HttpEntity<>(request, headers);

        ResponseEntity<AuthResponse> response = restTemplate.exchange(
                baseUrl + "/login",
                HttpMethod.POST,
                entity,
                AuthResponse.class
        );

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(response.getBody()).isNotNull();
        assertThat(response.getBody().getAccessToken()).isNotNull();
        assertThat(response.getBody().getRefreshToken()).isNotNull();
        assertThat(response.getBody().getUser().getEmail()).isEqualTo("test@example.com");
    }

    @Test
    @DisplayName("Should login successfully with username")
    void login_WithUsername_Success() {
        createUser("test@example.com", "testuser", "password123");

        LoginRequest request = LoginRequest.builder()
                .emailOrUsername("testuser")
                .password("password123")
                .build();

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<LoginRequest> entity = new HttpEntity<>(request, headers);

        ResponseEntity<AuthResponse> response = restTemplate.exchange(
                baseUrl + "/login",
                HttpMethod.POST,
                entity,
                AuthResponse.class
        );

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(response.getBody()).isNotNull();
        assertThat(response.getBody().getUser().getUsername()).isEqualTo("testuser");
    }

    @Test
    @DisplayName("Should reject login with wrong password")
    void login_WrongPassword() {
        createUser("test@example.com", "testuser", "password123");

        LoginRequest request = LoginRequest.builder()
                .emailOrUsername("test@example.com")
                .password("wrongpassword")
                .build();

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<LoginRequest> entity = new HttpEntity<>(request, headers);

        assertThatThrownBy(() -> restTemplate.exchange(
                baseUrl + "/login",
                HttpMethod.POST,
                entity,
                String.class
        )).isInstanceOf(HttpClientErrorException.Unauthorized.class);
    }

    @Test
    @DisplayName("Should reject login for non-existent user")
    void login_UserNotFound() {
        LoginRequest request = LoginRequest.builder()
                .emailOrUsername("nonexistent@example.com")
                .password("password123")
                .build();

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<LoginRequest> entity = new HttpEntity<>(request, headers);

        assertThatThrownBy(() -> restTemplate.exchange(
                baseUrl + "/login",
                HttpMethod.POST,
                entity,
                String.class
        )).isInstanceOf(HttpClientErrorException.Unauthorized.class);
    }

    @Test
    @DisplayName("Should reject login for OAuth-only user")
    void login_OAuthOnlyUser() {
        User oauthUser = User.builder()
                .email("oauth@example.com")
                .username("oauthuser")
                .authMethods("google")
                .emailVerified(true)
                .enabled(true)
                .build();
        userRepository.save(oauthUser);

        LoginRequest request = LoginRequest.builder()
                .emailOrUsername("oauth@example.com")
                .password("anypassword")
                .build();

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<LoginRequest> entity = new HttpEntity<>(request, headers);

        assertThatThrownBy(() -> restTemplate.exchange(
                baseUrl + "/login",
                HttpMethod.POST,
                entity,
                String.class
        )).isInstanceOf(HttpClientErrorException.Unauthorized.class);
    }

    @Test
    @DisplayName("Should refresh token successfully")
    void refreshToken_Success() {
        createUser("test@example.com", "testuser", "password123");
        String refreshToken = loginAndGetRefreshToken("test@example.com", "password123");

        RefreshTokenRequest request = new RefreshTokenRequest();
        request.setRefreshToken(refreshToken);

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<RefreshTokenRequest> entity = new HttpEntity<>(request, headers);

        ResponseEntity<AuthResponse> response = restTemplate.exchange(
                baseUrl + "/refresh",
                HttpMethod.POST,
                entity,
                AuthResponse.class
        );

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(response.getBody()).isNotNull();
        assertThat(response.getBody().getAccessToken()).isNotNull();
        assertThat(response.getBody().getRefreshToken()).isNotNull();
    }

    @Test
    @DisplayName("Should reject invalid refresh token")
    void refreshToken_InvalidToken() {
        RefreshTokenRequest request = new RefreshTokenRequest();
        request.setRefreshToken("invalid-token");

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<RefreshTokenRequest> entity = new HttpEntity<>(request, headers);

        assertThatThrownBy(() -> restTemplate.exchange(
                baseUrl + "/refresh",
                HttpMethod.POST,
                entity,
                String.class
        )).isInstanceOf(HttpClientErrorException.Unauthorized.class);
    }

    @Test
    @DisplayName("Should logout successfully")
    void logout_Success() {
        createUser("test@example.com", "testuser", "password123");
        String refreshToken = loginAndGetRefreshToken("test@example.com", "password123");

        RefreshTokenRequest logoutRequest = new RefreshTokenRequest();
        logoutRequest.setRefreshToken(refreshToken);

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<RefreshTokenRequest> logoutEntity = new HttpEntity<>(logoutRequest, headers);

        ResponseEntity<Void> logoutResponse = restTemplate.exchange(
                baseUrl + "/logout",
                HttpMethod.POST,
                logoutEntity,
                Void.class
        );

        assertThat(logoutResponse.getStatusCode()).isEqualTo(HttpStatus.OK);

        RefreshTokenRequest refreshRequest = new RefreshTokenRequest();
        refreshRequest.setRefreshToken(refreshToken);
        HttpEntity<RefreshTokenRequest> refreshEntity = new HttpEntity<>(refreshRequest, headers);

        assertThatThrownBy(() -> restTemplate.exchange(
                baseUrl + "/refresh",
                HttpMethod.POST,
                refreshEntity,
                String.class
        )).isInstanceOf(HttpClientErrorException.Unauthorized.class);
    }

    @Test
    @DisplayName("Should get current user when authenticated")
    void getCurrentUser_Authenticated() {
        createUser("test@example.com", "testuser", "password123");
        String accessToken = loginAndGetAccessToken("test@example.com", "password123");

        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(accessToken);
        HttpEntity<Void> entity = new HttpEntity<>(headers);

        ResponseEntity<String> response = restTemplate.exchange(
                baseUrl + "/me",
                HttpMethod.GET,
                entity,
                String.class
        );

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(response.getBody()).contains("test@example.com");
        assertThat(response.getBody()).contains("testuser");
    }

    @Test
    @DisplayName("Should reject get current user when not authenticated")
    void getCurrentUser_NotAuthenticated() {
        HttpEntity<Void> entity = new HttpEntity<>(new HttpHeaders());

        assertThatThrownBy(() -> restTemplate.exchange(
                baseUrl + "/me",
                HttpMethod.GET,
                entity,
                String.class
        )).isInstanceOf(HttpClientErrorException.class);
    }

    @Test
    @DisplayName("Should get account status")
    void getAccountStatus_Success() {
        createUser("test@example.com", "testuser", "password123");
        String accessToken = loginAndGetAccessToken("test@example.com", "password123");

        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(accessToken);
        HttpEntity<Void> entity = new HttpEntity<>(headers);

        ResponseEntity<String> response = restTemplate.exchange(
                baseUrl + "/account-status",
                HttpMethod.GET,
                entity,
                String.class
        );

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(response.getBody()).contains("test@example.com");
        assertThat(response.getBody()).contains("\"hasPassword\":true");
    }

    private User createUser(String email, String username, String password) {
        User user = User.builder()
                .email(email)
                .username(username)
                .passwordHash(passwordEncoder.encode(password))
                .authMethods("password")
                .emailVerified(false)
                .enabled(true)
                .build();
        return userRepository.save(user);
    }

    private String loginAndGetAccessToken(String email, String password) {
        LoginRequest request = LoginRequest.builder()
                .emailOrUsername(email)
                .password(password)
                .build();

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<LoginRequest> entity = new HttpEntity<>(request, headers);

        ResponseEntity<AuthResponse> response = restTemplate.exchange(
                baseUrl + "/login",
                HttpMethod.POST,
                entity,
                AuthResponse.class
        );

        return response.getBody().getAccessToken();
    }

    private String loginAndGetRefreshToken(String email, String password) {
        LoginRequest request = LoginRequest.builder()
                .emailOrUsername(email)
                .password(password)
                .build();

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<LoginRequest> entity = new HttpEntity<>(request, headers);

        ResponseEntity<AuthResponse> response = restTemplate.exchange(
                baseUrl + "/login",
                HttpMethod.POST,
                entity,
                AuthResponse.class
        );

        return response.getBody().getRefreshToken();
    }
}
