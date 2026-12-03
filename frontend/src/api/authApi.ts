import api from './axiosConfig';
import { LoginRequest, RegisterRequest, AuthUser } from '../types/auth.types';

/**
 * authApi.ts — API calls for authentication
 *
 * These functions call our Spring Boot Auth endpoints.
 */

export const authApi = {

  /**
   * POST /api/auth/login
   * @returns AuthUser with JWT token
   */
  login: async (data: LoginRequest): Promise<AuthUser> => {
    const response = await api.post('/api/auth/login', data);
    // Backend returns: { token, tokenType, userId, username, email, role, expiresIn }
    return {
      userId: response.data.userId,
      username: response.data.username,
      email: response.data.email,
      role: response.data.role,
      token: response.data.token,
      expiresIn: response.data.expiresIn,
    };
  },

  /**
   * POST /api/auth/register
   */
  register: async (data: RegisterRequest): Promise<AuthUser> => {
    const response = await api.post('/api/auth/register', data);
    return {
      userId: response.data.userId,
      username: response.data.username,
      email: response.data.email,
      role: response.data.role,
      token: response.data.token,
      expiresIn: response.data.expiresIn,
    };
  },

  /**
   * GET /api/auth/me
   */
  getProfile: async () => {
    const response = await api.get('/api/auth/me');
    return response.data;
  },
};
