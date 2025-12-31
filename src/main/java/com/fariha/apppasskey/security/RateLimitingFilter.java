package com.fariha.apppasskey.security;

import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.Refill;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
@Slf4j
public class RateLimitingFilter extends OncePerRequestFilter {

    private final Map<String, Bucket> ipBuckets = new ConcurrentHashMap<>();
    private final Map<String, Bucket> authBuckets = new ConcurrentHashMap<>();
    private final Map<String, Integer> failedAttempts = new ConcurrentHashMap<>();

    private static final int GENERAL_REQUESTS_PER_MINUTE = 100;
    private static final int AUTH_REQUESTS_PER_MINUTE = 10;
    private static final int PASSKEY_AUTH_REQUESTS_PER_MINUTE = 5;

    @Value("${app.rate-limiting.enabled:true}")
    private boolean rateLimitingEnabled;

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        if (!rateLimitingEnabled) {
            filterChain.doFilter(request, response);
            return;
        }

        String clientIp = getClientIP(request);
        String path = request.getRequestURI();

        if (isAuthEndpoint(path)) {
            Bucket authBucket = authBuckets.computeIfAbsent(clientIp, this::createAuthBucket);

            if (!authBucket.tryConsume(1)) {
                log.warn("Rate limit exceeded for auth endpoint from IP: {}", clientIp);
                sendTooManyRequestsResponse(response, "Too many authentication attempts. Please try again later.");
                return;
            }

            int failures = failedAttempts.getOrDefault(clientIp, 0);
            if (failures >= 3) {
                long delayMs = calculateProgressiveDelay(failures);
                log.warn("Progressive delay {}ms applied for IP: {} after {} failures", delayMs, clientIp, failures);

                try {
                    Thread.sleep(Math.min(delayMs, 30000));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        } else if (isPasskeyAuthEndpoint(path)) {
            Bucket authBucket = authBuckets.computeIfAbsent(clientIp + "-passkey", this::createPasskeyAuthBucket);

            if (!authBucket.tryConsume(1)) {
                log.warn("Rate limit exceeded for passkey auth from IP: {}", clientIp);
                sendTooManyRequestsResponse(response, "Too many passkey authentication attempts. Please try again later.");
                return;
            }
        } else {
            Bucket bucket = ipBuckets.computeIfAbsent(clientIp, this::createGeneralBucket);

            if (!bucket.tryConsume(1)) {
                log.warn("General rate limit exceeded from IP: {}", clientIp);
                sendTooManyRequestsResponse(response, "Too many requests. Please slow down.");
                return;
            }
        }

        filterChain.doFilter(request, response);
    }

    private Bucket createGeneralBucket(String key) {
        Bandwidth limit = Bandwidth.classic(GENERAL_REQUESTS_PER_MINUTE,
                Refill.greedy(GENERAL_REQUESTS_PER_MINUTE, Duration.ofMinutes(1)));
        return Bucket.builder().addLimit(limit).build();
    }

    private Bucket createAuthBucket(String key) {
        Bandwidth limit = Bandwidth.classic(AUTH_REQUESTS_PER_MINUTE,
                Refill.greedy(AUTH_REQUESTS_PER_MINUTE, Duration.ofMinutes(1)));
        return Bucket.builder().addLimit(limit).build();
    }

    private Bucket createPasskeyAuthBucket(String key) {
        Bandwidth limit = Bandwidth.classic(PASSKEY_AUTH_REQUESTS_PER_MINUTE,
                Refill.greedy(PASSKEY_AUTH_REQUESTS_PER_MINUTE, Duration.ofMinutes(1)));
        return Bucket.builder().addLimit(limit).build();
    }

    private boolean isAuthEndpoint(String path) {
        return path.startsWith("/api/auth/login") ||
               path.startsWith("/api/auth/register");
    }

    private boolean isPasskeyAuthEndpoint(String path) {
        return path.startsWith("/api/passkey/authenticate");
    }

    private String getClientIP(HttpServletRequest request) {
        String xForwardedFor = request.getHeader("X-Forwarded-For");
        if (xForwardedFor != null && !xForwardedFor.isEmpty()) {
            return xForwardedFor.split(",")[0].trim();
        }

        String xRealIp = request.getHeader("X-Real-IP");
        if (xRealIp != null && !xRealIp.isEmpty()) {
            return xRealIp;
        }

        return request.getRemoteAddr();
    }

    private long calculateProgressiveDelay(int failures) {
        return (long) Math.pow(2, failures - 3) * 1000;
    }

    private void sendTooManyRequestsResponse(HttpServletResponse response, String message) throws IOException {
        response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
        response.setContentType("application/json");
        response.getWriter().write("{\"error\": \"" + message + "\", \"status\": 429}");
    }

    public void recordFailedAttempt(String clientIp) {
        failedAttempts.merge(clientIp, 1, Integer::sum);
        log.info("Failed attempt recorded for IP: {}. Total failures: {}",
                clientIp, failedAttempts.get(clientIp));
    }

    public void clearFailedAttempts(String clientIp) {
        failedAttempts.remove(clientIp);
    }

    public void cleanupOldBuckets() {
        log.debug("Cleaning up rate limiting buckets. IP buckets: {}, Auth buckets: {}",
                ipBuckets.size(), authBuckets.size());
    }
}
