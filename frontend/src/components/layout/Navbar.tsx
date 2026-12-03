import React from 'react';
import { useAuth } from '../../context/AuthContext';
import { useNavigate } from 'react-router-dom';

interface NavbarProps { onToggleSidebar: () => void; }

const Navbar: React.FC<NavbarProps> = ({ onToggleSidebar }) => {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  return (
    <header style={{
      height: 56,
      background: '#161b22',
      borderBottom: '1px solid #21262d',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'space-between',
      padding: '0 20px',
      flexShrink: 0
    }}>
      <button
        onClick={onToggleSidebar}
        style={{ background: 'none', border: 'none', color: '#8b949e', cursor: 'pointer', fontSize: 18 }}
      >☰</button>

      <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
        <span style={{ color: '#8b949e', fontSize: 12 }}>
          Logged in as <strong style={{ color: '#cdd9e5' }}>{user?.username}</strong>
        </span>
        <button
          onClick={handleLogout}
          style={{
            background: 'none', border: '1px solid #21262d', color: '#8b949e',
            borderRadius: 6, padding: '5px 12px', cursor: 'pointer', fontSize: 12,
            transition: 'all 0.15s'
          }}
        >Logout</button>
      </div>
    </header>
  );
};

export default Navbar;
