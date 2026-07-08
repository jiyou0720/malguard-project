package com.malguard.dto.auth;

import lombok.*;

@Data @Builder
public class AuthResponse {
    private String token;
    private String email;
    private String username;
}
