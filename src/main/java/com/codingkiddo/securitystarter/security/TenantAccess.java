package com.codingkiddo.securitystarter.security;

import java.util.Objects;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;

@Component
public class TenantAccess {

    public boolean canAccessTenant(String tenantId, Authentication authentication) {
        if (authentication == null || !authentication.isAuthenticated()) {
            return false;
        }

        // Allow admins to cross tenant in this demo
        boolean isAdmin =
                authentication.getAuthorities().stream()
                        .anyMatch(a -> Objects.equals(a.getAuthority(), "ROLE_ADMIN"));
        if (isAdmin) {
            return true;
        }

        if (authentication instanceof JwtAuthenticationToken jwtAuth) {
            Object claim = jwtAuth.getToken().getClaims().get("tenant_id");
            return claim != null && Objects.equals(String.valueOf(claim), tenantId);
        }

        return false;
    }
}
