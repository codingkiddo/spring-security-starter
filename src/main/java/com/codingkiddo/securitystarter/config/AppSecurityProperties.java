package com.codingkiddo.securitystarter.config;

import jakarta.validation.constraints.NotEmpty;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "app.security")
public record AppSecurityProperties(Cors cors, LocalJwt localJwt) {

    public record Cors(@NotEmpty List<String> allowedOrigins) {}

    public record LocalJwt(String issuer, long accessTokenTtlSeconds, long refreshTokenTtlSeconds) {}
}
