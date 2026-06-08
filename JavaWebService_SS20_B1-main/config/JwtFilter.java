package com.example.demo.config;

import com.example.demo.repository.TokenRepository;
import com.example.demo.service.AuthService;
import com.example.demo.model.Token;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Optional;

@Component
public class JwtFilter extends OncePerRequestFilter {

    @Autowired
    private AuthService authService;

    @Autowired
    private TokenRepository tokenRepository;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        String authHeader = request.getHeader("Authorization");

        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String jwt = authHeader.substring(7);

            // 1. Kiểm tra tính toàn vẹn (chữ ký) và thời hạn trên chính chuỗi JWT trước
            if (authService.validateJwtStructure(jwt)) {

                // 2. KIỂM TRA BẮT BUỘC TRONG DB để đảm bảo token chưa bị thu hồi (Stateful Check)
                Optional<Token> databaseToken = tokenRepository.findByTokenValue(jwt);

                if (databaseToken.isPresent() && !databaseToken.get().isRevoked() && !databaseToken.get().isExpired()) {
                    String username = authService.getUsernameFromToken(jwt);

                    UsernamePasswordAuthenticationToken authentication =
                            new UsernamePasswordAuthenticationToken(username, null, new ArrayList<>());

                    SecurityContextHolder.getContext().setAuthentication(authentication);
                } else {
                    // Nếu token có trong DB nhưng đã bị đánh dấu revoked=true hoặc expired=true
                    SecurityContextHolder.clearContext();
                }
            }
        }

        filterChain.doFilter(request, response);
    }
}