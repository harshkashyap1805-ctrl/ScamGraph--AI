/**
 * ProtectedRoute.tsx — Prevents unauthenticated users from accessing pages.
 *
 * Usage:
 *   <Route element={<ProtectedRoute><Layout /></ProtectedRoute>}>
 *     <Route path="/dashboard" element={<DashboardPage />} />
 *   </Route>
 *
 * If the user is not logged in, they are redirected to /login.
 * The 'replace' prop replaces the current history entry so the user
 * can't click "back" to get to the protected page.
 */

import React from 'react';
import { Navigate } from 'react-router-dom';
import { useAuth } from '../../context/AuthContext';

interface ProtectedRouteProps {
  children: React.ReactNode;
}

const ProtectedRoute: React.FC<ProtectedRouteProps> = ({ children }) => {
  const { isAuthenticated, loading } = useAuth();

  // Show loading while we check localStorage (brief flash)
  if (loading) {
    return (
      <div style={{
        display: 'flex', alignItems: 'center', justifyContent: 'center',
        height: '100vh', background: '#0d1117', color: '#58a6ff'
      }}>
        <div>Loading ScamGraph AI...</div>
      </div>
    );
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" replace />;
  }

  return <>{children}</>;
};

export default ProtectedRoute;
