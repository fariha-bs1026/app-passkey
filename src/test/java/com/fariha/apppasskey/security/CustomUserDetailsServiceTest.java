package com.fariha.apppasskey.security;

import com.fariha.apppasskey.entity.User;
import com.fariha.apppasskey.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CustomUserDetailsServiceTest {

    @Mock
    private UserRepository userRepository;

    @InjectMocks
    private CustomUserDetailsService customUserDetailsService;

    private User testUser;

    @BeforeEach
    void setUp() {
        testUser = User.builder()
                .id(UUID.randomUUID())
                .email("test@example.com")
                .username("testuser")
                .passwordHash("hashedPassword")
                .enabled(true)
                .build();
    }

    @Test
    @DisplayName("Should load user by email")
    void loadUserByUsername_ByEmail() {
        when(userRepository.findByEmailOrUsername("test@example.com", "test@example.com"))
                .thenReturn(Optional.of(testUser));

        UserDetails userDetails = customUserDetailsService.loadUserByUsername("test@example.com");

        assertThat(userDetails).isNotNull();
        assertThat(userDetails.getUsername()).isEqualTo("test@example.com");
        assertThat(userDetails.getPassword()).isEqualTo("hashedPassword");
        assertThat(userDetails.isEnabled()).isTrue();
        assertThat(userDetails.getAuthorities()).hasSize(1);
        assertThat(userDetails.getAuthorities().iterator().next().getAuthority()).isEqualTo("ROLE_USER");
    }

    @Test
    @DisplayName("Should load user by username")
    void loadUserByUsername_ByUsername() {
        when(userRepository.findByEmailOrUsername("testuser", "testuser"))
                .thenReturn(Optional.of(testUser));

        UserDetails userDetails = customUserDetailsService.loadUserByUsername("testuser");

        assertThat(userDetails).isNotNull();
        assertThat(userDetails.getUsername()).isEqualTo("test@example.com");
    }

    @Test
    @DisplayName("Should handle user without password (OAuth user)")
    void loadUserByUsername_OAuthUser() {
        User oauthUser = User.builder()
                .id(UUID.randomUUID())
                .email("oauth@example.com")
                .username("oauthuser")
                .passwordHash(null)
                .enabled(true)
                .build();

        when(userRepository.findByEmailOrUsername("oauth@example.com", "oauth@example.com"))
                .thenReturn(Optional.of(oauthUser));

        UserDetails userDetails = customUserDetailsService.loadUserByUsername("oauth@example.com");

        assertThat(userDetails).isNotNull();
        assertThat(userDetails.getPassword()).isEmpty();
    }

    @Test
    @DisplayName("Should throw exception when user not found")
    void loadUserByUsername_UserNotFound() {
        when(userRepository.findByEmailOrUsername("unknown", "unknown"))
                .thenReturn(Optional.empty());

        assertThatThrownBy(() -> customUserDetailsService.loadUserByUsername("unknown"))
                .isInstanceOf(UsernameNotFoundException.class)
                .hasMessageContaining("User not found with username or email: unknown");
    }

    @Test
    @DisplayName("Should reflect disabled user status")
    void loadUserByUsername_DisabledUser() {
        testUser.setEnabled(false);
        when(userRepository.findByEmailOrUsername("test@example.com", "test@example.com"))
                .thenReturn(Optional.of(testUser));

        UserDetails userDetails = customUserDetailsService.loadUserByUsername("test@example.com");

        assertThat(userDetails.isEnabled()).isFalse();
    }

    @Test
    @DisplayName("Should always return account non-expired")
    void loadUserByUsername_AccountNonExpired() {
        when(userRepository.findByEmailOrUsername("test@example.com", "test@example.com"))
                .thenReturn(Optional.of(testUser));

        UserDetails userDetails = customUserDetailsService.loadUserByUsername("test@example.com");

        assertThat(userDetails.isAccountNonExpired()).isTrue();
    }

    @Test
    @DisplayName("Should always return account non-locked")
    void loadUserByUsername_AccountNonLocked() {
        when(userRepository.findByEmailOrUsername("test@example.com", "test@example.com"))
                .thenReturn(Optional.of(testUser));

        UserDetails userDetails = customUserDetailsService.loadUserByUsername("test@example.com");

        assertThat(userDetails.isAccountNonLocked()).isTrue();
    }

    @Test
    @DisplayName("Should always return credentials non-expired")
    void loadUserByUsername_CredentialsNonExpired() {
        when(userRepository.findByEmailOrUsername("test@example.com", "test@example.com"))
                .thenReturn(Optional.of(testUser));

        UserDetails userDetails = customUserDetailsService.loadUserByUsername("test@example.com");

        assertThat(userDetails.isCredentialsNonExpired()).isTrue();
    }
}
