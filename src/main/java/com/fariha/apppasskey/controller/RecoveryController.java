package com.fariha.apppasskey.controller;

import com.fariha.apppasskey.config.JwtConfig;
import com.fariha.apppasskey.dto.response.AuthResponse;
import com.fariha.apppasskey.entity.User;
import com.fariha.apppasskey.security.JwtTokenProvider;
import com.fariha.apppasskey.service.AuditService;
import com.fariha.apppasskey.service.RecoveryService;
import com.fariha.apppasskey.service.TokenService;
import com.fariha.apppasskey.service.UserService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/recovery")
@RequiredArgsConstructor
@Slf4j
public class RecoveryController {

    private final RecoveryService recoveryService;
    private final TokenService tokenService;
    private final JwtTokenProvider jwtTokenProvider;
    private final UserService userService;
    private final JwtConfig jwtConfig;
    private final AuditService auditService;

    /**
     * Generate new recovery codes for the authenticated user.
     * This invalidates any existing recovery codes.
     */
    @PostMapping("/generate")
    public ResponseEntity<Map<String, Object>> generateRecoveryCodes(
            @AuthenticationPrincipal UserDetails userDetails,
            HttpServletRequest request) {

        String ipAddress = AuditService.getClientIp(request);
        String userAgent = AuditService.getUserAgent(request);

        List<String> codes = recoveryService.generateRecoveryCodes(userDetails.getUsername());

        log.info("Generated {} recovery codes for user: {}", codes.size(), userDetails.getUsername());

        return ResponseEntity.ok(Map.of(
                "message", "Recovery codes generated successfully. Please save them securely. These will only be shown once!",
                "codes", codes,
                "count", codes.size()
        ));
    }

    /**
     * Get the count of remaining recovery codes.
     */
    @GetMapping("/status")
    public ResponseEntity<Map<String, Object>> getRecoveryStatus(
            @AuthenticationPrincipal UserDetails userDetails) {

        int remainingCodes = recoveryService.getRemainingCodeCount(userDetails.getUsername());
        boolean hasRecoveryCodes = recoveryService.hasRecoveryCodes(userDetails.getUsername());

        return ResponseEntity.ok(Map.of(
                "hasRecoveryCodes", hasRecoveryCodes,
                "remainingCodes", remainingCodes,
                "recommendRegenerate", remainingCodes <= 2
        ));
    }

    /**
     * Verify a recovery code and issue tokens.
     * This is a public endpoint for account recovery.
     */
    @PostMapping("/verify")
    public ResponseEntity<?> verifyRecoveryCode(
            @RequestBody Map<String, String> request,
            HttpServletRequest servletRequest) {

        String email = request.get("email");
        String code = request.get("code");

        if (email == null || email.isBlank() || code == null || code.isBlank()) {
            return ResponseEntity.badRequest().body(Map.of(
                    "error", "Email and recovery code are required"
            ));
        }

        String ipAddress = AuditService.getClientIp(servletRequest);
        String userAgent = AuditService.getUserAgent(servletRequest);

        try {
            User user = recoveryService.verifyRecoveryCode(email, code);

            String accessToken = jwtTokenProvider.generateAccessToken(user.getEmail());
            var refreshToken = tokenService.createRefreshToken(user, userAgent, ipAddress);

            auditService.logRecoveryCompleted(user, ipAddress, userAgent);

            int remainingCodes = recoveryService.getRemainingCodeCount(email);

            return ResponseEntity.ok(AuthResponse.builder()
                    .accessToken(accessToken)
                    .refreshToken(refreshToken.getTokenHash())
                    .expiresIn(jwtConfig.getAccessExpiration())
                    .user(userService.toUserResponse(user))
                    .build());

        } catch (Exception e) {
            log.warn("Recovery code verification failed for email: {}", email);
            return ResponseEntity.badRequest().body(Map.of(
                    "error", "Invalid or expired recovery code"
            ));
        }
    }
}
