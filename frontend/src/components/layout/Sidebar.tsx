import React from 'react';
import { NavLink } from 'react-router-dom';
import { useAuth } from '../../context/AuthContext';

interface SidebarProps { isOpen: boolean; }

const navItems = [
  { path: '/dashboard',  label: 'Dashboard',        icon: '▦' },
  { path: '/analyze',    label: 'AI Analyzer',       icon: '◎' },
  { path: '/scan-url',   label: 'URL Scanner',       icon: '⚐' },
  { path: '/graph',      label: 'Fraud Graph',       icon: '◈' },
  { path: '/reports',    label: 'Community Reports', icon: '◷' },
];

const Sidebar: React.FC<SidebarProps> = ({ isOpen }) => {
  const { user } = useAuth();

  if (!isOpen) return null;

  return (
    <aside style={{
      width: 240,
      background: '#161b22',
      borderRight: '1px solid #21262d',
      display: 'flex',
      flexDirection: 'column',
      flexShrink: 0
    }}>
      {/* Logo */}
      <div style={{ padding: '20px 16px', borderBottom: '1px solid #21262d' }}>
        <div style={{ color: '#58a6ff', fontWeight: 700, fontSize: 16 }}>⬡ ScamGraph AI</div>
        <div style={{ color: '#8b949e', fontSize: 11, marginTop: 2 }}>Fraud Intelligence System</div>
      </div>

      {/* Nav items */}
      <nav style={{ flex: 1, padding: '12px 8px' }}>
        {navItems.map(item => (
          <NavLink
            key={item.path}
            to={item.path}
            style={({ isActive }) => ({
              display: 'flex',
              alignItems: 'center',
              gap: 10,
              padding: '10px 12px',
              borderRadius: 6,
              marginBottom: 2,
              textDecoration: 'none',
              color: isActive ? '#58a6ff' : '#8b949e',
              background: isActive ? 'rgba(88,166,255,0.1)' : 'transparent',
              fontSize: 13,
              fontWeight: isActive ? 600 : 400,
              transition: 'all 0.15s',
            })}
          >
            <span style={{ fontSize: 16 }}>{item.icon}</span>
            {item.label}
          </NavLink>
        ))}
      </nav>

      {/* User info at bottom */}
      <div style={{ padding: '12px 16px', borderTop: '1px solid #21262d' }}>
        <div style={{ color: '#cdd9e5', fontSize: 12, fontWeight: 600 }}>{user?.username}</div>
        <div style={{ color: '#8b949e', fontSize: 11 }}>{user?.role}</div>
      </div>
    </aside>
  );
};

export default Sidebar;
