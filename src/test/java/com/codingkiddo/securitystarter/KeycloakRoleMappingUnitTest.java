package com.codingkiddo.securitystarter;

import static org.assertj.core.api.Assertions.assertThat;

import com.codingkiddo.securitystarter.config.SecurityKeycloakConfig;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;

class KeycloakRoleMappingUnitTest {

    @Test
    void maps_realm_roles_to_role_authorities() {
        Jwt jwt =
                Jwt.withTokenValue("t")
                        .header("alg", "none")
                        .claim("sub", "alice")
                        .claim("realm_access", Map.of("roles", List.of("USER", "ADMIN")))
                        .issuedAt(Instant.now())
                        .expiresAt(Instant.now().plusSeconds(60))
                        .build();

        JwtAuthenticationConverter converter =
                new SecurityKeycloakConfig().jwtAuthenticationConverter();
        var auth = converter.convert(jwt);

        assertThat(auth).isNotNull();
        assertThat(auth.getAuthorities().stream().map(a -> a.getAuthority()).toList())
                .contains("ROLE_USER", "ROLE_ADMIN");
    }
}
