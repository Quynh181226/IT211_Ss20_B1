package com.example.demo.service;

import com.example.demo.dto.AuthRequest;
import com.example.demo.dto.AuthResponse;
import com.example.demo.model.Employee;
import com.example.demo.model.Role;
import com.example.demo.model.Token;
import com.example.demo.repository.EmployeeRepository;
import com.example.demo.repository.TokenRepository;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.Key;
import java.util.Date;
import java.util.List;
import java.util.stream.Collectors;

@Service
public class AuthService {

    @Autowired
    private EmployeeRepository employeeRepository;

    @Autowired
    private TokenRepository tokenRepository;

    private final Key key = Keys.secretKeyFor(SignatureAlgorithm.HS256);
    private final BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder();

    private final long accessTokenExpire = 15 * 60 * 1000; // 15 phút
    private final long refreshTokenExpire = 7 * 24 * 60 * 60 * 1000; // 7 ngày

    @Transactional
    public AuthResponse login(AuthRequest request) {
        Employee employee = employeeRepository.findByUsername(request.getUsername())
                .orElseThrow(() -> new RuntimeException("Tai khoan khong ton tai"));

        if (!employee.isActive()) {
            throw new RuntimeException("Tai khoan nhan su dang bi khoa");
        }

        if (!passwordEncoder.matches(request.getPassword(), employee.getPassword())) {
            throw new RuntimeException("Mat khau khong chinh xac");
        }

        String roles = employee.getRoles().stream()
                .map(Role::getName)
                .collect(Collectors.joining(","));

        String accessTokenValue = Jwts.builder()
                .setSubject(employee.getUsername())
                .claim("roles", roles)
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + accessTokenExpire))
                .signWith(key)
                .compact();

        String refreshTokenValue = Jwts.builder()
                .setSubject(employee.getUsername())
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + refreshTokenExpire))
                .signWith(key)
                .compact();

        saveEmployeeToken(employee, accessTokenValue, "ACCESS");
        saveEmployeeToken(employee, refreshTokenValue, "REFRESH");

        return AuthResponse.builder()
                .accessToken(accessTokenValue)
                .refreshToken(refreshTokenValue)
                .build();
    }

    @Transactional
    public AuthResponse refresh(String refreshTokenValue) {
        if (!validateJwtStructure(refreshTokenValue)) {
            throw new RuntimeException("Ma lam moi khong hop le");
        }

        Token databaseToken = tokenRepository.findByTokenValue(refreshTokenValue)
                .orElseThrow(() -> new RuntimeException("Ma lam moi khong ton tai tren he thong"));

        if (databaseToken.isRevoked() || databaseToken.isExpired()) {
            throw new RuntimeException("Ma lam moi da bi thu hoi hoac het han su dung");
        }

        Employee employee = databaseToken.getEmployee();

        String roles = employee.getRoles().stream()
                .map(Role::getName)
                .collect(Collectors.joining(","));

        String newAccessTokenValue = Jwts.builder()
                .setSubject(employee.getUsername())
                .claim("roles", roles)
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + accessTokenExpire))
                .signWith(key)
                .compact();

        saveEmployeeToken(employee, newAccessTokenValue, "ACCESS");

        return AuthResponse.builder()
                .accessToken(newAccessTokenValue)
                .refreshToken(refreshTokenValue) // Giữ nguyên Refresh Token cũ
                .build();
    }

    @Transactional
    public void logout(String username) {
        Employee employee = employeeRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("Nguoi dung khong ton tai"));

        List<Token> validTokens = tokenRepository.findAllValidTokensByEmployeeId(employee.getId());

        validTokens.stream().forEach(token -> {
            token.setRevoked(true);
            token.setExpired(true);
        });

        tokenRepository.saveAll(validTokens);
    }

    private void saveEmployeeToken(Employee employee, String tokenValue, String tokenType) {
        Token token = Token.builder()
                .employee(employee)
                .tokenValue(tokenValue)
                .tokenType(tokenType)
                .revoked(false)
                .expired(false)
                .build();
        tokenRepository.save(token);
    }

    public boolean validateJwtStructure(String token) {
        try {
            Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    public String getUsernameFromToken(String token) {
        Claims claims = Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).getBody();
        return claims.getSubject();
    }
}