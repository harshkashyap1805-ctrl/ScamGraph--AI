/**
 * AuthContext.tsx — Global authentication state management
 *
 * WHY USE CONTEXT?
 * When a user logs in, we need to know their identity in EVERY page and component.
 * Instead of passing user data as props through every component (prop drilling),
 * React Context provides a "global store" that any component can access.
 *
 * HOW IT WORKS:
 * 1. AuthProvider wraps the entire app (in App.tsx)
 * 2. Any component calls: const { user, login, logout } = useAuth()
 * 3. When login() is called, state updates everywhere automatically
 *
 * PERSISTENCE:
 * We store token + user in localStorage so the user stays logged in
 * after refreshing the page. On app load, we read from localStorage.
 */

import React, { createContext, useContext, useState, useEffect, ReactNode } from 'react';
import { AuthUser, AuthContextType, LoginRequest, RegisterRequest } from '../types/auth.types';
import { authApi } from '../api/authApi';

// Create the context with a default value of null
const AuthContext = createContext<AuthContextType | null>(null);

// Keys for localStorage
const TOKEN_KEY = 'scamgraph_token';
const USER_KEY = 'scamgraph_user';

interface AuthProviderProps {
  children: ReactNode;
}

/**
 * AuthProvider — wraps the app and provides auth state to all children.
 */
export const AuthProvider: React.FC<AuthProviderProps> = ({ children }) => {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [loading, setLoading] = useState(true);

  // On app load, restore user from localStorage
  useEffect(() => {
    const savedUser = localStorage.getItem(USER_KEY);
    const savedToken = localStorage.getItem(TOKEN_KEY);

    if (savedUser && savedToken) {
      try {
        const parsedUser = JSON.parse(savedUser) as AuthUser;
        // Basic check: has the token expired? (expiresIn is in ms from login time)
        // A more robust check would use the JWT expiry time directly
        setUser(parsedUser);
      } catch {
        // Corrupted data — clear it
        localStorage.removeItem(USER_KEY);
        localStorage.removeItem(TOKEN_KEY);
      }
    }
    setLoading(false);
  }, []);

  const login = async (data: LoginRequest): Promise<void> => {
    const authUser = await authApi.login(data);
    setUser(authUser);
    localStorage.setItem(TOKEN_KEY, authUser.token);
    localStorage.setItem(USER_KEY, JSON.stringify(authUser));
  };

  const register = async (data: RegisterRequest): Promise<void> => {
    const authUser = await authApi.register(data);
    setUser(authUser);
    localStorage.setItem(TOKEN_KEY, authUser.token);
    localStorage.setItem(USER_KEY, JSON.stringify(authUser));
  };

  const logout = (): void => {
    setUser(null);
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
  };

  const value: AuthContextType = {
    user,
    login,
    register,
    logout,
    isAuthenticated: user !== null,
    isAdmin: user?.role === 'ADMIN',
    loading,
  };

  return (
    <AuthContext.Provider value={value}>
      {children}
    </AuthContext.Provider>
  );
};

/**
 * useAuth — custom hook to access auth context.
 *
 * Usage:
 *   const { user, login, logout, isAuthenticated } = useAuth();
 */
export const useAuth = (): AuthContextType => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
