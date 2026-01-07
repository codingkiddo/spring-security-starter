package com.codingkiddo.securitystarter.api;

import java.util.List;
import java.util.Map;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/tenant")
public class TenantController {

    @GetMapping("/{tenantId}/devices")
    @PreAuthorize("@tenantAccess.canAccessTenant(#tenantId, authentication)")
    public Map<String, Object> devices(@PathVariable String tenantId) {
        return Map.of(
                "tenantId",
                tenantId,
                "devices",
                List.of(
                        Map.of("deviceId", "gw-001", "type", "gateway"),
                        Map.of("deviceId", "ph-013", "type", "phone")));
    }
}
