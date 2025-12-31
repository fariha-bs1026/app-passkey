package com.fariha.apppasskey.service;

import com.fariha.apppasskey.dto.response.UserResponse;
import com.fariha.apppasskey.entity.User;
import com.fariha.apppasskey.exception.UserAlreadyExistsException;
import com.fariha.apppasskey.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    @Transactional
    public User createUser(String email, String username, String password) {
        if (userRepository.existsByEmail(email)) {
            throw new UserAlreadyExistsException("Email already in use");
        }
        if (userRepository.existsByUsername(username)) {
            throw new UserAlreadyExistsException("Username already taken");
        }

        User user = User.builder()
                .email(email)
                .username(username)
                .passwordHash(passwordEncoder.encode(password))
                .authMethods("password")
                .enabled(true)
                .emailVerified(false)
                .build();

        return userRepository.save(user);
    }

    @Transactional
    public User createOAuthUser(String email, String username, String provider) {
        User user = User.builder()
                .email(email)
                .username(username)
                .passwordHash(null)
                .authMethods(provider.toLowerCase())
                .enabled(true)
                .emailVerified(true) // OAuth users are verified
                .build();

        return userRepository.save(user);
    }

    @Transactional
    public void setPassword(User user, String password) {
        user.setPasswordHash(passwordEncoder.encode(password));
        user.addAuthMethod("password");
        userRepository.save(user);
    }

    @Transactional
    public void changePassword(User user, String newPassword) {
        user.setPasswordHash(passwordEncoder.encode(newPassword));
        userRepository.save(user);
    }

    public boolean checkPassword(User user, String password) {
        if (user.getPasswordHash() == null) {
            return false;
        }
        return passwordEncoder.matches(password, user.getPasswordHash());
    }

    @Transactional(readOnly = true)
    public User findByEmailOrUsername(String emailOrUsername) {
        return userRepository.findByEmailOrUsername(emailOrUsername, emailOrUsername)
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));
    }

    @Transactional(readOnly = true)
    public User findByEmail(String email) {
        return userRepository.findByEmail(email)
                .orElseThrow(() -> new UsernameNotFoundException("User not found with email: " + email));
    }

    public UserResponse toUserResponse(User user) {
        return UserResponse.builder()
                .id(user.getId())
                .email(user.getEmail())
                .username(user.getUsername())
                .emailVerified(user.isEmailVerified())
                .authMethods(user.getAuthMethodsSet())
                .createdAt(user.getCreatedAt())
                .build();
    }
}
