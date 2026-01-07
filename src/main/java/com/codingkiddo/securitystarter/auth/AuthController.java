package com.codingkiddo.securitystarter.auth;

import com.codingkiddo.securitystarter.config.AppSecurityProperties;
import jakarta.validation.Valid;
import java.time.Instant;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@Profile("local")
@RequestMapping("/auth")
public class AuthController {

    private final AuthenticationManager authenticationManager;
    private final TokenService tokenService;
    private final RefreshTokenService refreshTokenService;
    private final AppSecurityProperties props;

    public AuthController(
            AuthenticationManager authenticationManager,
            TokenService tokenService,
            RefreshTokenService refreshTokenService,
            AppSecurityProperties props) {
        this.authenticationManager = authenticationManager;
        this.tokenService = tokenService;
        this.refreshTokenService = refreshTokenService;
        this.props = props;
    }

    @PostMapping("/login")
    public TokenResponse login(@Valid @RequestBody LoginRequest req) {
        Authentication auth;
        try {
            auth =
                    authenticationManager.authenticate(
                            new UsernamePasswordAuthenticationToken(req.username(), req.password()));
        } catch (BadCredentialsException e) {
            throw new UnauthorizedException();
        }

        String tenantId =
                switch (req.username()) {
                    case "bob" -> "t2";
                    default -> "t1";
                };

        Instant now = Instant.now();
        String access =
                tokenService.issueAccessToken(
                        auth, tenantId, now, props.localJwt().accessTokenTtlSeconds());
        String refresh =
                refreshTokenService.issueRefreshToken(
                        req.username(), tenantId, now, props.localJwt().refreshTokenTtlSeconds());

        return new TokenResponse(access, refresh, props.localJwt().accessTokenTtlSeconds());
    }

    @PostMapping("/refresh")
    public TokenResponse refresh(@Valid @RequestBody RefreshRequest req) {
        RefreshTokenService.RefreshSession session = refreshTokenService.rotate(req.refreshToken());
        Instant now = Instant.now();

        String access =
                tokenService.issueAccessToken(
                        session.authentication(),
                        session.tenantId(),
                        now,
                        props.localJwt().accessTokenTtlSeconds());
        return new TokenResponse(
                access, session.newRefreshToken(), props.localJwt().accessTokenTtlSeconds());
    }

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(@Valid @RequestBody LogoutRequest req) {
        refreshTokenService.revoke(req.refreshToken());
    }

    @ResponseStatus(HttpStatus.UNAUTHORIZED)
    private static class UnauthorizedException extends RuntimeException {}
}
