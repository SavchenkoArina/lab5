package com.example.lab3.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.UUID;

@Component
public class JwtTokenProvider {

    private final SecretKey key;
    private final long accessExpirationMs;
    private final long refreshExpirationMs;

    public JwtTokenProvider(
            @Value("${jwt.secret}") String secret,
            @Value("${jwt.access-expiration-ms}") long accessExpirationMs,
            @Value("${jwt.refresh-expiration-ms}") long refreshExpirationMs) {
        this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        this.accessExpirationMs = accessExpirationMs;
        this.refreshExpirationMs = refreshExpirationMs;
    }

    public record GeneratedToken(String token, Instant expiry) {}

    public GeneratedToken generateAccessToken(String username, String role) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Instant expiry = now.plusMillis(accessExpirationMs).truncatedTo(ChronoUnit.SECONDS);

        String token = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject(username)
                .claim("type", "access")
                .claim("role", role)
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiry))
                .signWith(key, Jwts.SIG.HS256)
                .compact();

        return new GeneratedToken(token, expiry);
    }

    public GeneratedToken generateRefreshToken(String username) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Instant expiry = now.plusMillis(refreshExpirationMs).truncatedTo(ChronoUnit.SECONDS);

        String token = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject(username)
                .claim("type", "refresh")
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiry))
                .signWith(key, Jwts.SIG.HS256)
                .compact();

        return new GeneratedToken(token, expiry);
    }

    public Claims validateAndParse(String token, String expectedType) {
        Claims claims = Jwts.parser()
                .verifyWith(key)
                .build()
                .parseSignedClaims(token)
                .getPayload();

        String type = claims.get("type", String.class);
        if (claims.getSubject() == null || claims.getId() == null || claims.getExpiration() == null) {
            throw new JwtException("Missing required claims");
        }
        if (!expectedType.equals(type)) {
            throw new JwtException("Invalid token type: expected " + expectedType);
        }
        return claims;
    }
}