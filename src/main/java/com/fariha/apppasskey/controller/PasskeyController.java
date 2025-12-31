package com.fariha.apppasskey.controller;

import com.fariha.apppasskey.config.JwtConfig;
import com.fariha.apppasskey.dto.response.AuthResponse;
import com.fariha.apppasskey.entity.Passkey;
import com.fariha.apppasskey.entity.User;
import com.fariha.apppasskey.security.JwtTokenProvider;
import com.fariha.apppasskey.service.AuditService;
import com.fariha.apppasskey.service.PasskeyService;
import com.fariha.apppasskey.service.TokenService;
import com.fariha.apppasskey.service.UserService;
import com.fariha.apppasskey.repository.UserRepository;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/passkey")
@RequiredArgsConstructor
@Slf4j
public class PasskeyController {

    private final PasskeyService passkeyService;
    private final JwtTokenProvider jwtTokenProvider;
    private final TokenService tokenService;
    private final UserService userService;
    private final UserRepository userRepository;
    private final AuditService auditService;
    private final JwtConfig jwtConfig;

    @PostMapping("/register/options")
    public ResponseEntity<Map<String, Object>> getRegistrationOptions(
            @RequestParam(required = false) String authenticatorType,
            HttpServletRequest request) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        String email = auth.getName();

        String ipAddress = AuditService.getClientIp(request);
        String userAgent = AuditService.getUserAgent(request);

        User user = userRepository.findByEmail(email).orElse(null);
        if (user != null) {
            auditService.logPasskeyRegistrationStart(user, ipAddress, userAgent);
        }

        Map<String, Object> options;
        if (authenticatorType != null) {
            options = passkeyService.generateRegistrationOptions(email, authenticatorType);
        } else {
            options = passkeyService.generateRegistrationOptions(email);
        }
        return ResponseEntity.ok(options);
    }

    @PostMapping("/register")
    public ResponseEntity<Map<String, String>> verifyRegistration(
            @RequestBody Map<String, Object> credential,
            HttpServletRequest request) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        String email = auth.getName();

        String ipAddress = AuditService.getClientIp(request);
        String userAgent = AuditService.getUserAgent(request);

        try {
            passkeyService.verifyRegistration(email, credential);

            User user = userRepository.findByEmail(email).orElse(null);
            String credentialId = (String) credential.get("id");
            if (user != null) {
                auditService.logPasskeyRegistrationSuccess(user, credentialId, null, ipAddress, userAgent);
            }

            return ResponseEntity.ok(Map.of("message", "Passkey registered successfully"));
        } catch (Exception e) {
            User user = userRepository.findByEmail(email).orElse(null);
            if (user != null) {
                auditService.logPasskeyRegistrationFailure(user, ipAddress, userAgent, e.getMessage());
            }
            throw e;
        }
    }

    @PostMapping("/authenticate/options")
    public ResponseEntity<Map<String, Object>> getAuthenticationOptions(
            @RequestBody(required = false) Map<String, String> body,
            HttpServletRequest request) {
        String email = body != null ? body.get("email") : null;

        String ipAddress = AuditService.getClientIp(request);
        String userAgent = AuditService.getUserAgent(request);

        auditService.logPasskeyAuthStart(ipAddress, userAgent);

        Map<String, Object> options = passkeyService.generateAuthenticationOptions(email);
        return ResponseEntity.ok(options);
    }

    @PostMapping("/authenticate")
    public ResponseEntity<AuthResponse> verifyAuthentication(
            @RequestBody Map<String, Object> credential,
            HttpServletRequest request) {

        String ipAddress = AuditService.getClientIp(request);
        String userAgent = AuditService.getUserAgent(request);

        try {
            User user = passkeyService.verifyAuthentication(credential);

            String credentialId = (String) credential.get("id");
            auditService.logPasskeyAuthSuccess(user, credentialId, null, ipAddress, userAgent);

            String accessToken = jwtTokenProvider.generateAccessToken(user.getEmail());
            var refreshToken = tokenService.createRefreshToken(
                    user,
                    userAgent,
                    ipAddress
            );

            return ResponseEntity.ok(AuthResponse.builder()
                    .accessToken(accessToken)
                    .refreshToken(refreshToken.getTokenHash())
                    .expiresIn(jwtConfig.getAccessExpiration())
                    .user(userService.toUserResponse(user))
                    .build());
        } catch (Exception e) {
            auditService.logPasskeyAuthFailure(ipAddress, userAgent, e.getMessage());
            throw e;
        }
    }

    @DeleteMapping("/{credentialId}")
    public ResponseEntity<Map<String, String>> deletePasskey(
            @PathVariable String credentialId,
            HttpServletRequest request) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        String email = auth.getName();

        String ipAddress = AuditService.getClientIp(request);
        String userAgent = AuditService.getUserAgent(request);

        passkeyService.deletePasskey(email, credentialId);

        User user = userRepository.findByEmail(email).orElse(null);
        if (user != null) {
            auditService.logPasskeyDeleted(user, credentialId, ipAddress, userAgent);
        }

        return ResponseEntity.ok(Map.of("message", "Passkey deleted successfully"));
    }

    public record PasskeyInfo(
            String credentialId,
            String label,
            String createdAt,
            String lastUsedAt,
            String transports,
            String type
    ) {}

    @GetMapping("/list")
    public ResponseEntity<List<PasskeyInfo>> listPasskeysWithDetails() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        String email = auth.getName();
        List<Passkey> passkeys = passkeyService.getUserPasskeys(email);

        List<PasskeyInfo> passkeyInfos = passkeys.stream()
                .map(p -> {
                    String type = "passkey";
                    if (p.getTransports() != null) {
                        if (p.getTransports().contains("usb") || p.getTransports().contains("nfc")) {
                            type = "security_key";
                        } else if (p.getTransports().contains("internal")) {
                            type = "platform";
                        }
                    }
                    return new PasskeyInfo(
                            p.getCredentialId(),
                            p.getLabel(),
                            p.getCreatedAt() != null ? p.getCreatedAt().toString() : null,
                            p.getLastUsedAt() != null ? p.getLastUsedAt().toString() : null,
                            p.getTransports(),
                            type
                    );
                })
                .toList();

        return ResponseEntity.ok(passkeyInfos);
    }
}
