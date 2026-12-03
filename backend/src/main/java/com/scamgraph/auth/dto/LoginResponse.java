package com.scamgraph.auth.dto;

public record LoginResponse(String token, long expiresIn, String role) {}
