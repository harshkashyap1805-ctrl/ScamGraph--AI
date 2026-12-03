/**
 * App.tsx — Application root with routing configuration.
 *
 * React Router 6 handles navigation between pages.
 * Routes are defined here — URL paths map to page components.
 *
 * <BrowserRouter> — uses HTML5 history API for clean URLs (/dashboard not /#/dashboard)
 * <Routes>        — renders the first route that matches the URL
 * <Route>         — maps a URL path to a component
 * <Navigate>      — redirects to another URL
 *
 * ProtectedRoute — a wrapper that checks if the user is logged in.
 * If not logged in, redirects to /login.
 */

import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider } from './context/AuthContext';

// Pages
import LandingPage from './pages/LandingPage';
import LoginPage from './pages/LoginPage';
import RegisterPage from './pages/RegisterPage';
import DashboardPage from './pages/DashboardPage';
import MessageAnalyzerPage from './pages/MessageAnalyzerPage';
import UrlScannerPage from './pages/UrlScannerPage';
import FraudGraphPage from './pages/FraudGraphPage';
import CommunityReportsPage from './pages/CommunityReportsPage';

// Components
import ProtectedRoute from './components/common/ProtectedRoute';
import Layout from './components/layout/Layout';

function App() {
  return (
    <BrowserRouter>
      {/* AuthProvider wraps everything — provides useAuth() hook everywhere */}
      <AuthProvider>
        <Routes>
          {/* Public pages — no login required */}
          <Route path="/" element={<LandingPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />

          {/* Protected pages — require login */}
          {/* Layout wraps all protected pages with the sidebar + navbar */}
          <Route element={<ProtectedRoute><Layout /></ProtectedRoute>}>
            <Route path="/dashboard" element={<DashboardPage />} />
            <Route path="/analyze" element={<MessageAnalyzerPage />} />
            <Route path="/scan-url" element={<UrlScannerPage />} />
            <Route path="/graph" element={<FraudGraphPage />} />
            <Route path="/reports" element={<CommunityReportsPage />} />
          </Route>

          {/* Catch-all: redirect unknown URLs to home */}
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  );
}

export default App;
