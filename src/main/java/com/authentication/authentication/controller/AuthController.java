package com.authentication.authentication.controller;

import com.authentication.authentication.model.User;
import com.authentication.authentication.payload.ApiResponse;
import com.authentication.authentication.payload.AuthResponse;
import com.authentication.authentication.security.JwtUtil;
import com.authentication.authentication.service.AuthService;
import com.authentication.authentication.repository.UserRepository;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;


import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final AuthService authService;
    private final UserRepository userRepository;

    public AuthController(AuthService authService, UserRepository userRepository) {
        this.authService = authService;
        this.userRepository = userRepository;
    }

    // Register
    @PostMapping("/register")
    public ResponseEntity<ApiResponse> register(@RequestBody User user) {
        boolean registered = authService.register(user);
        if (registered) {
            return ResponseEntity.status(HttpStatus.CREATED)
                    .body(new ApiResponse(true, "User registered successfully!"));
        }
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .body(new ApiResponse(false, "User already exists!"));
    }

    // Login
    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody User user, HttpServletResponse response) {
        String token = authService.login(user);
        if (token != null) {
            String role = JwtUtil.getRole(token);

            // Cookie Setup
            Cookie cookie = new Cookie("token", token);
            cookie.setHttpOnly(true);
            cookie.setSecure(false); // লোকাল ডেভের জন্য false
            cookie.setPath("/");
            cookie.setMaxAge(24 * 60 * 60);
            response.addCookie(cookie);

            return ResponseEntity.ok(new AuthResponse(token, "Login successful", role));
        }
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(new ApiResponse(false, "Invalid credentials!"));
    }

    // Logout
    @PostMapping("/logout")
    public ResponseEntity<ApiResponse> logout(HttpServletResponse response) {
        Cookie cookie = new Cookie("token", null);
        cookie.setHttpOnly(true);
        cookie.setSecure(false);
        cookie.setPath("/");
        cookie.setMaxAge(0);
        response.addCookie(cookie);
        return ResponseEntity.ok(new ApiResponse(true, "Logged out successfully"));
    }

    // Change Password
    @PostMapping("/change-password")
    public ResponseEntity<ApiResponse> changePassword(
            @RequestBody Map<String, String> passwords,
            @CookieValue(name = "token", required = false) String token
    ) {
        if (token == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(new ApiResponse(false, "Unauthorized"));
        }

        try {
            String username = JwtUtil.getUsername(token);
            String oldPassword = passwords.get("oldPassword");
            String newPassword = passwords.get("newPassword");

            boolean changed = authService.changePassword(username, oldPassword, newPassword);

            if (changed) {
                return ResponseEntity.ok(new ApiResponse(true, "Password updated successfully"));
            } else {
                return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                        .body(new ApiResponse(false, "Old password is incorrect"));
            }
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(new ApiResponse(false, "Something went wrong"));
        }
    }

    // Current user
    @GetMapping("/me")
    public ResponseEntity<?> getCurrentUser(@CookieValue(name = "token", required = false) String token) {
        if (token != null) {
            try {
                String username = JwtUtil.getUsername(token);
                String role = JwtUtil.getRole(token);
                return ResponseEntity.ok(Map.of("username", username, "role", role));
            } catch (Exception e) {
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Invalid token");
            }
        }
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("No token");
    }

    @GetMapping("/users")
    public ResponseEntity<?> getAllUsers(
            @CookieValue(name = "token", required = false) String token,
            @RequestParam(defaultValue = "0") int page,   // পেজ নাম্বার
            @RequestParam(defaultValue = "5") int size    // প্রতি পেজে কতটি ইউজার
    ) {
        if (token == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Unauthorized");
        }

        try {
            String username = JwtUtil.getUsername(token);
            String role = JwtUtil.getRole(token);

            if (!"admin".equalsIgnoreCase(role)) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN).body("Access denied");
            }

            Pageable pageable = PageRequest.of(page, size);

            // pagewise user show
            Page<User> userPage = userRepository.findByUsernameNot(username, pageable);

            Map<String, Object> response = Map.of(
                    "users", userPage.getContent(),
                    "currentPage", userPage.getNumber() + 1,
                    "totalPages", userPage.getTotalPages(),
                    "totalUsers", userPage.getTotalElements()
            );

            return ResponseEntity.ok(response);
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("Something went wrong");
        }
    }

    // Update User (Admin only)
    @PutMapping("/users/{id}")
    public ResponseEntity<ApiResponse> updateUser(
            @PathVariable Long id,
            @RequestBody Map<String, String> updates,
            @CookieValue(name = "token", required = false) String token
    ) {
        if (token == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(new ApiResponse(false, "Unauthorized"));
        }

        try {
            String role = JwtUtil.getRole(token);

            if (!"admin".equalsIgnoreCase(role)) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN)
                        .body(new ApiResponse(false, "Access denied"));
            }

            User user = userRepository.findById(id).orElse(null);
            if (user == null) {
                return ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(new ApiResponse(false, "User not found"));
            }

            // Update allowed fields
            if (updates.containsKey("username")) {
                user.setUsername(updates.get("username"));
            }
            if (updates.containsKey("role")) {
                user.setRole(updates.get("role"));
            }

            userRepository.save(user);

            return ResponseEntity.ok(new ApiResponse(true, "User updated successfully"));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(new ApiResponse(false, "Something went wrong"));
        }
    }


    // Delete User (Admin only)
    @DeleteMapping("/users/{id}")
    public ResponseEntity<ApiResponse> deleteUser(
            @PathVariable Long id,
            @CookieValue(name = "token", required = false) String token
    ) {
        if (token == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(new ApiResponse(false, "Unauthorized"));
        }

        try {
            String role = JwtUtil.getRole(token);

            if (!"admin".equalsIgnoreCase(role)) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN)
                        .body(new ApiResponse(false, "Access denied"));
            }

            if (!userRepository.existsById(id)) {
                return ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(new ApiResponse(false, "User not found"));
            }

            userRepository.deleteById(id);

            return ResponseEntity.ok(new ApiResponse(true, "User deleted successfully"));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(new ApiResponse(false, "Something went wrong"));
        }
    }


}
