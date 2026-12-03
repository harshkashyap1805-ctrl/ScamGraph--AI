/**
 * auth.types.ts — TypeScript type definitions for authentication
 *
 * WHY TYPESCRIPT TYPES?
 * TypeScript catches bugs at compile time instead of runtime.
 * Example: if the API response has "token" but you write "accessToken",
 * TypeScript gives you a red error immediately instead of failing silently.
 */

export interface AuthUser {
  userId: number;
  username: string;
  email: string;
  role: 'USER' | 'ADMIN';
  token: string;
  expiresIn: number;
}

export interface LoginRequest {
  email: string;
  password: string;
}

export interface RegisterRequest {
  username: string;
  email: string;
  password: string;
}

export interface AuthContextType {
  user: AuthUser | null;
  login: (data: LoginRequest) => Promise<void>;
  register: (data: RegisterRequest) => Promise<void>;
  logout: () => void;
  isAuthenticated: boolean;
  isAdmin: boolean;
  loading: boolean;
}
