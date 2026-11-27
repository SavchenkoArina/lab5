package com.example.lab3.service;

import com.example.lab3.model.SessionStatus;
import com.example.lab3.model.User;
import com.example.lab3.model.UserSession;
import com.example.lab3.exception.InvalidTokenException;
import com.example.lab3.repository.UserRepository;
import com.example.lab3.repository.UserSessionRepository;
import com.example.lab3.security.JwtTokenProvider;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Map;

@Service
public class TokenSessionService {

    private final UserSessionRepository sessionRepository;
    private final UserRepository userRepository;
    private final JwtTokenProvider jwtProvider;

    public TokenSessionService(UserSessionRepository sessionRepository,
                               UserRepository userRepository,
                               JwtTokenProvider jwtProvider) {
        this.sessionRepository = sessionRepository;
        this.userRepository = userRepository;
        this.jwtProvider = jwtProvider;
    }

    @Transactional
    public Map<String, String> issueTokenPair(User user, String deviceId) {
        String username = user.getEmail(); // если в User поле называется по-другому (например, getUsername()), замени здесь
        String role = user.getRole();

        JwtTokenProvider.GeneratedToken access = jwtProvider.generateAccessToken(username, role);
        JwtTokenProvider.GeneratedToken refresh = jwtProvider.generateRefreshToken(username);

        UserSession session = new UserSession();
        session.setUsername(username);
        session.setDeviceId(deviceId);
        session.setAccessToken(access.token());
        session.setRefreshToken(refresh.token());
        session.setAccessTokenExpiry(access.expiry());
        session.setRefreshTokenExpiry(refresh.expiry());
        session.setStatus(SessionStatus.ACTIVE);

        sessionRepository.save(session);

        return Map.of(
                "accessToken", access.token(),
                "refreshToken", refresh.token()
        );
    }

    @Transactional(noRollbackFor = InvalidTokenException.class)
    public Map<String, String> refreshTokenPair(String refreshToken) {
        if (refreshToken == null || refreshToken.isBlank()) {
            throw new InvalidTokenException("Refresh token is empty");
        }

        Claims claims;
        try {
            claims = jwtProvider.validateAndParse(refreshToken, "refresh");
        } catch (JwtException | IllegalArgumentException e) {
            throw new InvalidTokenException("Invalid or expired refresh JWT");
        }

        UserSession session = sessionRepository.findByRefreshTokenForUpdate(refreshToken)
                .orElseThrow(() -> new InvalidTokenException("Session not found"));

        Instant now = Instant.now();

        // Проверка повторного использования уже отработанного рефреш-токена (Replay Attack)
        if (session.getStatus() == SessionStatus.USED) {
            if (session.getRefreshTokenExpiry().isAfter(now)) {
                session.setStatus(SessionStatus.REVOKED);
                sessionRepository.save(session);
            }
            throw new InvalidTokenException("Refresh token reuse detected. Session revoked.");
        }

        if (session.getStatus() == SessionStatus.REVOKED) {
            throw new InvalidTokenException("Session is revoked");
        }

        if (!session.getRefreshTokenExpiry().isAfter(now)) {
            throw new InvalidTokenException("Refresh token expired in DB");
        }

        String subject = claims.getSubject();
        if (!subject.equals(session.getUsername())) {
            throw new InvalidTokenException("Token subject mismatch");
        }

        User user = userRepository.findByEmail(subject) // проверь, как называется метод поиска пользователя в твоем UserRepository
                .orElseThrow(() -> new InvalidTokenException("User not found"));

        // Переводим текущую сессию в статус USED
        session.setStatus(SessionStatus.USED);
        sessionRepository.save(session);

        // Выдаем новую пару токенов и новую сессию ACTIVE с тем же deviceId
        return issueTokenPair(user, session.getDeviceId());
    }
}
