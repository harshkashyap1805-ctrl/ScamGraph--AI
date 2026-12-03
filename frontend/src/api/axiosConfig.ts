/**
 * axiosConfig.ts — Axios HTTP client configuration
 *
 * This file creates a configured Axios instance that:
 * 1. Sets the base URL to our Spring Boot backend
 * 2. Automatically adds the JWT token to every request
 * 3. Handles 401 (token expired) by logging out the user
 *
 * We export this 'api' instance instead of using axios directly.
 * That way all API calls share the same configuration.
 *
 * Usage:
 *   import api from '../api/axiosConfig';
 *   const response = await api.get('/api/dashboard/stats');
 */

import axios from 'axios';

// Create a custom Axios instance
const api = axios.create({
  // In production, replace with your actual backend URL
  baseURL: 'http://localhost:8080',
  timeout: 15000, // 15 second timeout
  headers: {
    'Content-Type': 'application/json',
  },
});

// ── REQUEST INTERCEPTOR ───────────────────────────────────────────
// Runs before every request
// Adds JWT token to Authorization header automatically
api.interceptors.request.use(
  (config) => {
    // Read token from localStorage (where AuthContext stores it)
    const token = localStorage.getItem('scamgraph_token');
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// ── RESPONSE INTERCEPTOR ─────────────────────────────────────────
// Runs after every response
// Handles authentication errors (token expired)
api.interceptors.response.use(
  (response) => response, // success — just return the response
  (error) => {
    if (error.response?.status === 401) {
      // Token expired or invalid — clear storage and redirect to login
      localStorage.removeItem('scamgraph_token');
      localStorage.removeItem('scamgraph_user');
      window.location.href = '/login';
    }
    return Promise.reject(error);
  }
);

export default api;
