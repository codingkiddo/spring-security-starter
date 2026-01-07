package com.codingkiddo.securitystarter.auth;

public record TokenResponse(String accessToken, String refreshToken, long expiresInSeconds) {}
