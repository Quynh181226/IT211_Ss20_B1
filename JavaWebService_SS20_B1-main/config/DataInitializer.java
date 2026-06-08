package com.example.demo.config;

import com.example.demo.model.Employee;
import com.example.demo.repository.EmployeeRepository;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

@Configuration
public class DataInitializer {

    @Bean
    CommandLineRunner initDatabase(EmployeeRepository employeeRepository) {
        return args -> {
            if (employeeRepository.findByUsername("user").isEmpty()) {
                BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();

                Employee employee = Employee.builder()
                        .username("user")
                        .password(encoder.encode("11111111"))
                        .build();

                employeeRepository.save(employee);
                System.out.println(">>> Đã khởi tạo tài khoản 'user' với mật khẩu '11111111' thành công!");
            }
        };
    }
}