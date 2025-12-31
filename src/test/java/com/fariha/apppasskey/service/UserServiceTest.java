package com.fariha.apppasskey.service;

import com.fariha.apppasskey.dto.response.UserResponse;
import com.fariha.apppasskey.entity.User;
import com.fariha.apppasskey.exception.UserAlreadyExistsException;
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
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class UserServiceTest {

    @Mock
    private UserRepository userRepository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @InjectMocks
    private UserService userService;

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
                .emailVerified(false)
                .createdAt(Instant.now())
                .build();
    }

    @Test
    @DisplayName("Should create user successfully with valid data")
    void createUser_Success() {
        when(userRepository.existsByEmail(anyString())).thenReturn(false);
        when(userRepository.existsByUsername(anyString())).thenReturn(false);
        when(passwordEncoder.encode(anyString())).thenReturn("encodedPassword");
        when(userRepository.save(any(User.class))).thenReturn(testUser);

        User result = userService.createUser("test@example.com", "testuser", "password123");

        assertThat(result).isNotNull();
        assertThat(result.getEmail()).isEqualTo("test@example.com");
        verify(userRepository).save(any(User.class));
    }

    @Test
    @DisplayName("Should throw exception when email already exists")
    void createUser_DuplicateEmail() {
        when(userRepository.existsByEmail("test@example.com")).thenReturn(true);

        assertThatThrownBy(() -> userService.createUser("test@example.com", "testuser", "password123"))
                .isInstanceOf(UserAlreadyExistsException.class)
                .hasMessage("Email already in use");

        verify(userRepository, never()).save(any(User.class));
    }

    @Test
    @DisplayName("Should throw exception when username already exists")
    void createUser_DuplicateUsername() {
        when(userRepository.existsByEmail(anyString())).thenReturn(false);
        when(userRepository.existsByUsername("testuser")).thenReturn(true);

        assertThatThrownBy(() -> userService.createUser("test@example.com", "testuser", "password123"))
                .isInstanceOf(UserAlreadyExistsException.class)
                .hasMessage("Username already taken");

        verify(userRepository, never()).save(any(User.class));
    }

    @Test
    @DisplayName("Should create OAuth user without password")
    void createOAuthUser_Success() {
        User oauthUser = User.builder()
                .id(UUID.randomUUID())
                .email("oauth@example.com")
                .username("oauthuser")
                .authMethods("google")
                .emailVerified(true)
                .build();

        when(userRepository.save(any(User.class))).thenReturn(oauthUser);

        User result = userService.createOAuthUser("oauth@example.com", "oauthuser", "google");

        assertThat(result).isNotNull();
        assertThat(result.getAuthMethods()).isEqualTo("google");
        assertThat(result.isEmailVerified()).isTrue();
    }

    @Test
    @DisplayName("Should set password for OAuth user")
    void setPassword_Success() {
        User oauthUser = User.builder()
                .id(UUID.randomUUID())
                .email("oauth@example.com")
                .username("oauthuser")
                .authMethods("google")
                .build();

        when(passwordEncoder.encode("newPassword")).thenReturn("encodedNewPassword");
        when(userRepository.save(any(User.class))).thenReturn(oauthUser);

        userService.setPassword(oauthUser, "newPassword");

        verify(passwordEncoder).encode("newPassword");
        verify(userRepository).save(oauthUser);
        assertThat(oauthUser.getAuthMethods()).contains("password");
    }

    @Test
    @DisplayName("Should change password successfully")
    void changePassword_Success() {
        when(passwordEncoder.encode("newPassword")).thenReturn("newEncodedPassword");
        when(userRepository.save(any(User.class))).thenReturn(testUser);

        userService.changePassword(testUser, "newPassword");

        verify(passwordEncoder).encode("newPassword");
        verify(userRepository).save(testUser);
    }

    @Test
    @DisplayName("Should return true when password matches")
    void checkPassword_Matches() {
        when(passwordEncoder.matches("correctPassword", "hashedPassword")).thenReturn(true);

        boolean result = userService.checkPassword(testUser, "correctPassword");

        assertThat(result).isTrue();
    }

    @Test
    @DisplayName("Should return false when password does not match")
    void checkPassword_DoesNotMatch() {
        when(passwordEncoder.matches("wrongPassword", "hashedPassword")).thenReturn(false);

        boolean result = userService.checkPassword(testUser, "wrongPassword");

        assertThat(result).isFalse();
    }

    @Test
    @DisplayName("Should return false when user has no password")
    void checkPassword_NoPassword() {
        testUser.setPasswordHash(null);

        boolean result = userService.checkPassword(testUser, "anyPassword");

        assertThat(result).isFalse();
        verify(passwordEncoder, never()).matches(anyString(), anyString());
    }

    @Test
    @DisplayName("Should find user by email")
    void findByEmail_Success() {
        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));

        User result = userService.findByEmail("test@example.com");

        assertThat(result).isNotNull();
        assertThat(result.getEmail()).isEqualTo("test@example.com");
    }

    @Test
    @DisplayName("Should throw exception when email not found")
    void findByEmail_NotFound() {
        when(userRepository.findByEmail("notfound@example.com")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> userService.findByEmail("notfound@example.com"))
                .isInstanceOf(UsernameNotFoundException.class)
                .hasMessageContaining("User not found");
    }

    @Test
    @DisplayName("Should find user by email or username")
    void findByEmailOrUsername_Success() {
        when(userRepository.findByEmailOrUsername("testuser", "testuser")).thenReturn(Optional.of(testUser));

        User result = userService.findByEmailOrUsername("testuser");

        assertThat(result).isNotNull();
        assertThat(result.getUsername()).isEqualTo("testuser");
    }

    @Test
    @DisplayName("Should throw exception when user not found by email or username")
    void findByEmailOrUsername_NotFound() {
        when(userRepository.findByEmailOrUsername("unknown", "unknown")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> userService.findByEmailOrUsername("unknown"))
                .isInstanceOf(UsernameNotFoundException.class)
                .hasMessage("User not found");
    }

    @Test
    @DisplayName("Should convert User to UserResponse")
    void toUserResponse_Success() {
        testUser.setAuthMethods("password,google");

        UserResponse response = userService.toUserResponse(testUser);

        assertThat(response).isNotNull();
        assertThat(response.getEmail()).isEqualTo(testUser.getEmail());
        assertThat(response.getUsername()).isEqualTo(testUser.getUsername());
        assertThat(response.isEmailVerified()).isEqualTo(testUser.isEmailVerified());
        assertThat(response.getAuthMethods()).contains("password", "google");
    }
}
