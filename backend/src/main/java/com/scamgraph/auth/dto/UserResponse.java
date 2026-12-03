package com.scamgraph.auth.dto;

import com.scamgraph.auth.model.AppUser.Role;
import java.time.LocalDateTime;

public record UserResponse(Long id, String email, String name, Role role, LocalDateTime createdAt) {}
