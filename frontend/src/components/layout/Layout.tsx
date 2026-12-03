/**
 * Layout.tsx — The main app shell with sidebar navigation.
 *
 * <Outlet /> is a React Router 6 component that renders the current
 * child route's page inside this layout.
 *
 * Example: when at /dashboard, the Layout renders with
 * DashboardPage in place of <Outlet />.
 */

import React, { useState } from 'react';
import { Outlet } from 'react-router-dom';
import Sidebar from './Sidebar';
import Navbar from './Navbar';

const Layout: React.FC = () => {
  const [sidebarOpen, setSidebarOpen] = useState(true);

  return (
    <div style={{ display: 'flex', height: '100vh', background: '#0d1117', overflow: 'hidden' }}>
      {/* Sidebar */}
      <Sidebar isOpen={sidebarOpen} />

      {/* Main content area */}
      <div style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
        <Navbar onToggleSidebar={() => setSidebarOpen(!sidebarOpen)} />
        <main style={{
          flex: 1,
          overflowY: 'auto',
          padding: '24px',
          background: '#0d1117'
        }}>
          {/* The current page renders here */}
          <Outlet />
        </main>
      </div>
    </div>
  );
};

export default Layout;
