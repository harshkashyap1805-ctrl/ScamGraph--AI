import React from 'react';
import { Link } from 'react-router-dom';

/**
 * LandingPage — the public homepage at /.
 * No login required. Shows the product pitch and a call-to-action.
 */
const LandingPage: React.FC = () => {
  return (
    <div style={{
      minHeight: '100vh', background: '#0d1117', color: '#e6edf3',
      display: 'flex', flexDirection: 'column', alignItems: 'center',
      justifyContent: 'center', padding: '40px 20px', textAlign: 'center'
    }}>
      <div style={{ marginBottom: 24, fontSize: 48 }}>⬡</div>
      <h1 style={{ fontSize: 42, fontWeight: 700, color: '#58a6ff', marginBottom: 12 }}>
        ScamGraph AI
      </h1>
      <p style={{ fontSize: 18, color: '#8b949e', maxWidth: 600, marginBottom: 8 }}>
        AI-Powered Cyber Fraud Detection & Intelligence Mapping System
      </p>
      <p style={{ fontSize: 14, color: '#484f58', maxWidth: 600, marginBottom: 40 }}>
        Detect digital scams, analyze suspicious messages and URLs, and discover
        hidden connections between fraud incidents using intelligent graph analysis.
      </p>

      {/* Feature cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 16, maxWidth: 800, marginBottom: 40 }}>
        {[
          { icon: '◎', title: 'AI Message Analyzer', desc: 'NLP-based scam detection with risk scoring' },
          { icon: '⚐', title: 'URL Scanner', desc: 'Phishing URL detection without visiting the URL' },
          { icon: '◈', title: 'Fraud Graph', desc: 'Discover connections between fraud incidents' },
        ].map(f => (
          <div key={f.title} style={{
            background: '#161b22', border: '1px solid #21262d', borderRadius: 8,
            padding: '20px 16px'
          }}>
            <div style={{ fontSize: 24, marginBottom: 8 }}>{f.icon}</div>
            <div style={{ fontWeight: 600, marginBottom: 4, color: '#cdd9e5' }}>{f.title}</div>
            <div style={{ fontSize: 12, color: '#8b949e' }}>{f.desc}</div>
          </div>
        ))}
      </div>

      <div style={{ display: 'flex', gap: 12 }}>
        <Link to="/register" style={{
          background: '#58a6ff', color: '#0d1117', borderRadius: 6,
          padding: '12px 28px', textDecoration: 'none', fontWeight: 600, fontSize: 14
        }}>
          Get Started Free
        </Link>
        <Link to="/login" style={{
          background: 'transparent', color: '#e6edf3', border: '1px solid #21262d',
          borderRadius: 6, padding: '12px 28px', textDecoration: 'none', fontSize: 14
        }}>
          Login
        </Link>
      </div>

      <p style={{ marginTop: 40, color: '#484f58', fontSize: 11 }}>
        Academic Portfolio Project · Final Year B.Tech CSE
      </p>
    </div>
  );
};

export default LandingPage;
