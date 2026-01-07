package com.codingkiddo.securitystarter.auth;

import com.codingkiddo.securitystarter.config.AppSecurityProperties;
import java.time.Instant;
import java.util.List;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;

@Service
@Profile("local")
public class TokenService {

    private final JwtEncoder jwtEncoder;
    private final AppSecurityProperties props;

    public TokenService(JwtEncoder jwtEncoder, AppSecurityProperties props) {
        this.jwtEncoder = jwtEncoder;
        this.props = props;
    }

    public String issueAccessToken(
            Authentication auth, String tenantId, Instant now, long ttlSeconds) {
        List<String> roles =
                auth.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority)
                        .map(a -> a.startsWith("ROLE_") ? a.substring("ROLE_".length()) : a)
                        .toList();

        JwtClaimsSet claims =
                JwtClaimsSet.builder()
                        .issuer(props.localJwt().issuer())
                        .issuedAt(now)
                        .expiresAt(now.plusSeconds(ttlSeconds))
                        .subject(String.valueOf(auth.getName()))
                        .claim("roles", roles)
                        .claim("tenant_id", tenantId)
                        .build();

        return jwtEncoder.encode(JwtEncoderParameters.from(claims)).getTokenValue();
    }
}
