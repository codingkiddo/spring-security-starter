package com.codingkiddo.securitystarter.auth;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.stereotype.Service;
import org.springframework.web.bind.annotation.ResponseStatus;

@Service
@Profile("local")
public class RefreshTokenService {

    private static final SecureRandom RNG = new SecureRandom();
    private final Map<String, Stored> store = new ConcurrentHashMap<>();
    private final UserDetailsService userDetailsService;

    public RefreshTokenService(UserDetailsService userDetailsService) {
        this.userDetailsService = userDetailsService;
    }

    public String issueRefreshToken(String username, String tenantId, Instant now, long ttlSeconds) {
        String token = randomToken();
        store.put(token, new Stored(username, tenantId, now.plusSeconds(ttlSeconds)));
        return token;
    }

    public void revoke(String refreshToken) {
        store.remove(refreshToken);
    }

    public RefreshSession rotate(String refreshToken) {
        Stored existing = store.remove(refreshToken);
        if (existing == null || existing.expiresAt().isBefore(Instant.now())) {
            throw new InvalidRefreshToken();
        }

        var user = userDetailsService.loadUserByUsername(existing.username());
        Authentication auth =
                new UsernamePasswordAuthenticationToken(user.getUsername(), "N/A", user.getAuthorities());

        String newToken = randomToken();
        long remaining =
                Math.max(
                        30, Instant.now().until(existing.expiresAt(), java.time.temporal.ChronoUnit.SECONDS));
        store.put(
                newToken,
                new Stored(existing.username(), existing.tenantId(), Instant.now().plusSeconds(remaining)));

        return new RefreshSession(newToken, existing.tenantId(), auth);
    }

    private static String randomToken() {
        byte[] bytes = new byte[48];
        RNG.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private record Stored(String username, String tenantId, Instant expiresAt) {}

    public record RefreshSession(
            String newRefreshToken, String tenantId, Authentication authentication) {}

    @ResponseStatus(HttpStatus.UNAUTHORIZED)
    private static class InvalidRefreshToken extends RuntimeException {}
}
