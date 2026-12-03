import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

/**
 * LoginPage — user authentication form at /login
 */
const LoginPage: React.FC = () => {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const { login } = useAuth();
  const navigate = useNavigate();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    try {
      await login({ email, password });
      navigate('/dashboard');
    } catch (err: unknown) {
      const axiosError = err as { response?: { data?: { message?: string } } };
      setError(axiosError.response?.data?.message || 'Invalid email or password');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{
      minHeight: '100vh', background: '#0d1117', display: 'flex',
      alignItems: 'center', justifyContent: 'center', padding: 20
    }}>
      <div style={{
        background: '#161b22', border: '1px solid #21262d', borderRadius: 8,
        padding: '40px 32px', width: '100%', maxWidth: 400
      }}>
        <div style={{ textAlign: 'center', marginBottom: 28 }}>
          <div style={{ fontSize: 32, marginBottom: 8 }}>⬡</div>
          <h1 style={{ fontSize: 20, fontWeight: 700, color: '#58a6ff' }}>ScamGraph AI</h1>
          <p style={{ color: '#8b949e', fontSize: 13 }}>Sign in to your account</p>
        </div>

        <form onSubmit={handleSubmit}>
          <div style={{ marginBottom: 16 }}>
            <label style={{ display: 'block', color: '#8b949e', fontSize: 12, marginBottom: 6 }}>
              Email Address
            </label>
            <input
              type="email" value={email} onChange={e => setEmail(e.target.value)}
              required placeholder="user@example.com"
              className="input-dark"
            />
          </div>

          <div style={{ marginBottom: 20 }}>
            <label style={{ display: 'block', color: '#8b949e', fontSize: 12, marginBottom: 6 }}>
              Password
            </label>
            <input
              type="password" value={password} onChange={e => setPassword(e.target.value)}
              required placeholder="Enter your password"
              className="input-dark"
            />
          </div>

          {error && (
            <div style={{
              background: 'rgba(255,68,68,0.1)', border: '1px solid rgba(255,68,68,0.3)',
              borderRadius: 6, padding: '10px 12px', color: '#ff7b72', fontSize: 13, marginBottom: 16
            }}>{error}</div>
          )}

          <button type="submit" disabled={loading} className="btn-primary" style={{ width: '100%' }}>
            {loading ? 'Signing in...' : 'Sign In'}
          </button>
        </form>

        <p style={{ textAlign: 'center', color: '#8b949e', fontSize: 13, marginTop: 20 }}>
          Don't have an account?{' '}
          <Link to="/register" style={{ color: '#58a6ff', textDecoration: 'none' }}>Register</Link>
        </p>

        <p style={{ textAlign: 'center', color: '#484f58', fontSize: 11, marginTop: 16 }}>
          Demo: admin@scamgraph.local / Admin@123
        </p>
      </div>
    </div>
  );
};

export default LoginPage;
