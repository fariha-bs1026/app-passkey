package com.fariha.apppasskey.service;

import com.fariha.apppasskey.config.JwtConfig;
import com.fariha.apppasskey.dto.request.ChangePasswordRequest;
import com.fariha.apppasskey.dto.request.LoginRequest;
import com.fariha.apppasskey.dto.request.RefreshTokenRequest;
import com.fariha.apppasskey.dto.request.RegisterRequest;
import com.fariha.apppasskey.dto.request.SetPasswordRequest;
import com.fariha.apppasskey.dto.response.AccountStatusResponse;
import com.fariha.apppasskey.dto.response.AuthResponse;
import com.fariha.apppasskey.dto.response.UserResponse;
import com.fariha.apppasskey.entity.RefreshToken;
import com.fariha.apppasskey.entity.User;
import com.fariha.apppasskey.repository.PasskeyRepository;
import com.fariha.apppasskey.security.JwtTokenProvider;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuthService {

    private final UserService userService;
    private final TokenService tokenService;
    private final JwtTokenProvider jwtTokenProvider;
    private final JwtConfig jwtConfig;
    private final AuthenticationManager authenticationManager;
    private final PasskeyRepository passkeyRepository;

    @Transactional
    public AuthResponse register(RegisterRequest request, HttpServletRequest httpRequest) {
        User user = userService.createUser(
                request.getEmail(),
                request.getUsername(),
                request.getPassword()
        );

        String accessToken = jwtTokenProvider.generateAccessToken(user.getEmail());
        RefreshToken refreshToken = tokenService.createRefreshToken(
                user,
                httpRequest.getHeader("User-Agent"),
                getClientIp(httpRequest)
        );

        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken.getTokenHash())
                .expiresIn(jwtConfig.getAccessExpiration())
                .user(userService.toUserResponse(user))
                .build();
    }

    @Transactional
    public AuthResponse login(LoginRequest request, HttpServletRequest httpRequest) {
        log.info("Login attempt for: {}", request.getEmailOrUsername());

        User user;
        try {
            user = userService.findByEmailOrUsername(request.getEmailOrUsername());
            log.info("User found: {}, authMethods: {}, passwordHash null: {}",
                    user.getEmail(), user.getAuthMethods(), user.getPasswordHash() == null);
        } catch (UsernameNotFoundException e) {
            log.warn("User not found: {}", request.getEmailOrUsername());
            throw new BadCredentialsException("Invalid email/username or password");
        }

        boolean hasPassword = user.hasAuthMethod("password") ||
                              (user.getPasswordHash() != null && !user.getPasswordHash().isEmpty());

        log.info("Has password auth: {}", hasPassword);

        if (!hasPassword) {
            String availableMethods = String.join(", ", user.getAuthMethodsSet());
            if (availableMethods.isEmpty()) {
                availableMethods = "Google";
            }
            log.info("No password, available methods: {}", availableMethods);
            throw new BadCredentialsException(
                    "Password login not available for this account. Please use: " + availableMethods +
                    ". Or set a password in Settings after logging in."
            );
        }

        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getEmailOrUsername(),
                        request.getPassword()
                )
        );

        SecurityContextHolder.getContext().setAuthentication(authentication);

        String accessToken = jwtTokenProvider.generateAccessToken(authentication);
        RefreshToken refreshToken = tokenService.createRefreshToken(
                user,
                httpRequest.getHeader("User-Agent"),
                getClientIp(httpRequest)
        );

        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken.getTokenHash())
                .expiresIn(jwtConfig.getAccessExpiration())
                .user(userService.toUserResponse(user))
                .build();
    }

    @Transactional
    public AuthResponse refreshToken(RefreshTokenRequest request) {
        RefreshToken newRefreshToken = tokenService.validateAndRotateRefreshToken(
                request.getRefreshToken()
        );

        User user = newRefreshToken.getUser();
        String accessToken = jwtTokenProvider.generateAccessToken(user.getEmail());

        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(newRefreshToken.getTokenHash())
                .expiresIn(jwtConfig.getAccessExpiration())
                .user(userService.toUserResponse(user))
                .build();
    }

    @Transactional
    public void logout(String refreshToken) {
        if (refreshToken != null) {
            tokenService.revokeToken(refreshToken);
        }
    }

    public UserResponse getCurrentUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        String email = authentication.getName();
        User user = userService.findByEmail(email);
        return userService.toUserResponse(user);
    }

    public AccountStatusResponse getAccountStatus() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        String email = authentication.getName();
        User user = userService.findByEmail(email);

        int passkeyCount = passkeyRepository.findByUser(user).size();

        return AccountStatusResponse.builder()
                .email(user.getEmail())
                .username(user.getUsername())
                .emailVerified(user.isEmailVerified())
                .authMethods(user.getAuthMethodsSet())
                .hasPassword(user.hasAuthMethod("password"))
                .hasGoogle(user.hasAuthMethod("google"))
                .hasPasskey(user.hasAuthMethod("passkey"))
                .passkeyCount(passkeyCount)
                .build();
    }

    @Transactional
    public void setPassword(SetPasswordRequest request) {
        if (!request.getPassword().equals(request.getConfirmPassword())) {
            throw new IllegalArgumentException("Passwords do not match");
        }

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        String email = authentication.getName();
        User user = userService.findByEmail(email);

        if (user.hasAuthMethod("password")) {
            throw new IllegalStateException("Password already set. Use change password instead.");
        }

        userService.setPassword(user, request.getPassword());
    }

    @Transactional
    public void changePassword(ChangePasswordRequest request) {
        if (!request.getNewPassword().equals(request.getConfirmPassword())) {
            throw new IllegalArgumentException("New passwords do not match");
        }

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        String email = authentication.getName();
        User user = userService.findByEmail(email);

        if (!user.hasAuthMethod("password")) {
            throw new IllegalStateException("No password set. Use set password instead.");
        }

        if (!userService.checkPassword(user, request.getCurrentPassword())) {
            throw new BadCredentialsException("Current password is incorrect");
        }

        userService.changePassword(user, request.getNewPassword());
    }

    private String getClientIp(HttpServletRequest request) {
        String xForwardedFor = request.getHeader("X-Forwarded-For");
        if (xForwardedFor != null && !xForwardedFor.isEmpty()) {
            return xForwardedFor.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }
}
