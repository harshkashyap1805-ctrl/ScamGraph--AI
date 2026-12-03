package com.scamgraph.auth.service;

import com.scamgraph.auth.dto.LoginRequest;
import com.scamgraph.auth.dto.LoginResponse;
import com.scamgraph.auth.dto.RegisterRequest;
import com.scamgraph.auth.dto.UserResponse;

/**
 * Authentication service — implemented in Step 3.
 */
public interface AuthService {
    UserResponse  register(RegisterRequest request);
    LoginResponse login(LoginRequest request);
}
