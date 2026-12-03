import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

const RegisterPage: React.FC = () => {
  const [form, setForm] = useState({ username: '', email: '', password: '', confirm: '' });
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const { register } = useAuth();
  const navigate = useNavigate();

  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm(prev => ({ ...prev, [e.target.name]: e.target.value }));

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');

    if (form.password !== form.confirm) {
      setError('Passwords do not match');
      return;
    }
    if (form.password.length < 8) {
      setError('Password must be at least 8 characters');
      return;
    }

    setLoading(true);
    try {
      await register({ username: form.username, email: form.email, password: form.password });
      navigate('/dashboard');
    } catch (err: unknown) {
      const axiosError = err as { response?: { data?: { message?: string } } };
      setError(axiosError.response?.data?.message || 'Registration failed');
    } finally {
      setLoading(false);
    }
  };

  const field = (name: keyof typeof form, label: string, type = 'text', placeholder = '') => (
    <div style={{ marginBottom: 16 }}>
      <label style={{ display: 'block', color: '#8b949e', fontSize: 12, marginBottom: 6 }}>{label}</label>
      <input
        type={type} name={name} value={form[name]}
        onChange={handleChange} required placeholder={placeholder}
        className="input-dark"
      />
    </div>
  );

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
          <h1 style={{ fontSize: 20, fontWeight: 700, color: '#58a6ff' }}>Create Account</h1>
          <p style={{ color: '#8b949e', fontSize: 13 }}>Join ScamGraph AI</p>
        </div>

        <form onSubmit={handleSubmit}>
          {field('username', 'Username', 'text', 'john_doe')}
          {field('email', 'Email Address', 'email', 'john@example.com')}
          {field('password', 'Password', 'password', 'Min 8 characters')}
          {field('confirm', 'Confirm Password', 'password', 'Repeat password')}

          {error && (
            <div style={{
              background: 'rgba(255,68,68,0.1)', border: '1px solid rgba(255,68,68,0.3)',
              borderRadius: 6, padding: '10px 12px', color: '#ff7b72', fontSize: 13, marginBottom: 16
            }}>{error}</div>
          )}

          <button type="submit" disabled={loading} className="btn-primary" style={{ width: '100%' }}>
            {loading ? 'Creating account...' : 'Create Account'}
          </button>
        </form>

        <p style={{ textAlign: 'center', color: '#8b949e', fontSize: 13, marginTop: 20 }}>
          Already have an account?{' '}
          <Link to="/login" style={{ color: '#58a6ff', textDecoration: 'none' }}>Sign in</Link>
        </p>
      </div>
    </div>
  );
};

export default RegisterPage;
