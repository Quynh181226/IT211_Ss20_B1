package com.example.demo.repository;

import com.example.demo.model.Token;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.util.List;
import java.util.Optional;

public interface TokenRepository extends JpaRepository<Token, Long> {
    Optional<Token> findByTokenValue(String tokenValue);

    // Lấy tất cả token còn hiệu lực chưa hết hạn , chưa bị thu hồi của nhân viên để phục vụ Logout
    @Query("SELECT t FROM Token t WHERE t.employee.id = :employeeId AND (t.revoked = false OR t.expired = false)")
    List<Token> findAllValidTokensByEmployeeId(Long employeeId);
}