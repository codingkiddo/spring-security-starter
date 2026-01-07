package com.codingkiddo.securitystarter.api;

import java.util.List;
import java.util.Map;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class MeController {

    @GetMapping("/me")
    public Map<String, Object> me(Authentication authentication) {
        String name = authentication.getName();
        List<String> authorities =
                authentication.getAuthorities().stream().map(a -> a.getAuthority()).toList();

        String tenantId = null;
        if (authentication instanceof JwtAuthenticationToken jwtAuth) {
            Object claim = jwtAuth.getToken().getClaims().get("tenant_id");
            if (claim != null) {
                tenantId = String.valueOf(claim);
            }
        }

        return Map.of(
                "name", name,
                "tenant_id", tenantId,
                "authorities", authorities);
    }
}
