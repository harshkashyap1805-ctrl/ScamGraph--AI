import React, { useState } from 'react';
import { analysisApi } from '../api/analysisApi';
import { UrlScanResponse } from '../types/report.types';

const SAMPLE_URLS = [
  'http://192.168.1.1/hdfc-verify/login.php',
  'http://fakehdfcbank.ml/secure/account-verify',
  'http://bit.ly/urgent-sbi-kyc',
  'https://www.hdfcbank.com/netbanking',
];

const UrlScannerPage: React.FC = () => {
  const [url, setUrl] = useState('');
  const [result, setResult] = useState<UrlScanResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleScan = async () => {
    if (!url.trim()) return;
    setError('');
    setLoading(true);
    setResult(null);
    try {
      const res = await analysisApi.scanUrl(url);
      setResult(res);
    } catch (err: unknown) {
      const e = err as { response?: { data?: { message?: string } } };
      setError(e.response?.data?.message || 'URL scan failed');
    } finally {
      setLoading(false);
    }
  };

  const getRiskColor = (level: string) => ({
    LOW: '#3fb950', MEDIUM: '#e3b341', HIGH: '#f78166', CRITICAL: '#ff4444'
  }[level] || '#8b949e');

  return (
    <div>
      <h2 style={{ color: '#cdd9e5', marginBottom: 4 }}>URL Security Scanner</h2>
      <p style={{ color: '#8b949e', fontSize: 13, marginBottom: 8 }}>
        Analyze URLs for phishing indicators. The URL is <strong style={{ color: '#3fb950' }}>NEVER visited</strong> — only the URL structure is analyzed.
      </p>
      <div style={{ background: 'rgba(63,185,80,0.05)', border: '1px solid rgba(63,185,80,0.2)', borderRadius: 6, padding: '8px 12px', color: '#3fb950', fontSize: 12, marginBottom: 20 }}>
        🛡 Security Guarantee: This scanner analyzes URL strings only. No HTTP requests are made to submitted URLs.
      </div>

      <div style={{ background: '#161b22', border: '1px solid #21262d', borderRadius: 8, padding: 20, marginBottom: 20 }}>
        <div style={{ display: 'flex', gap: 10 }}>
          <input
            type="text" value={url} onChange={e => setUrl(e.target.value)}
            placeholder="Enter URL to scan (e.g., http://suspicious-site.ml/login)"
            className="input-dark"
            onKeyDown={e => e.key === 'Enter' && handleScan()}
          />
          <button onClick={handleScan} disabled={!url.trim() || loading} className="btn-primary" style={{ whiteSpace: 'nowrap' }}>
            {loading ? '⏳ Scanning...' : '⚐ Scan URL'}
          </button>
        </div>

        <div style={{ marginTop: 12 }}>
          <span style={{ color: '#484f58', fontSize: 11 }}>Try these samples: </span>
          {SAMPLE_URLS.map((s, i) => (
            <button key={i} onClick={() => setUrl(s)} style={{ background: 'none', border: 'none', color: '#58a6ff', cursor: 'pointer', fontSize: 11, marginRight: 8 }}>
              Sample {i + 1}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div style={{ background: 'rgba(255,68,68,0.1)', border: '1px solid rgba(255,68,68,0.3)', borderRadius: 8, padding: '12px 16px', color: '#ff7b72', fontSize: 13, marginBottom: 20 }}>
          {error}
        </div>
      )}

      {result && (
        <div>
          <div style={{ background: '#161b22', border: '1px solid #21262d', borderRadius: 8, padding: 24, marginBottom: 16 }}>
            <div style={{ fontFamily: 'monospace', fontSize: 12, color: '#39d0d8', marginBottom: 16, wordBreak: 'break-all' }}>
              {result.url}
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 24 }}>
              <div style={{ textAlign: 'center' }}>
                <div style={{ fontSize: 42, fontWeight: 700, color: getRiskColor(result.riskLevel) }}>
                  {result.riskScore.toFixed(0)}
                </div>
                <div style={{ color: '#8b949e', fontSize: 11 }}>Risk Score</div>
              </div>
              <div>
                <span style={{ padding: '4px 12px', borderRadius: 20, fontWeight: 700, fontSize: 14, color: getRiskColor(result.riskLevel), background: 'rgba(255,255,255,0.05)' }}>
                  {result.riskLevel} RISK
                </span>
                <div style={{ color: '#8b949e', fontSize: 13, marginTop: 6 }}>
                  ML: {result.mlPrediction} ({(result.mlConfidence * 100).toFixed(0)}% confidence)
                </div>
                {result.domain && <div style={{ color: '#8b949e', fontSize: 12, marginTop: 2 }}>Domain: <span style={{ color: '#cdd9e5' }}>{result.domain}</span></div>}
              </div>
            </div>
          </div>

          {result.riskReasons?.length > 0 && (
            <div style={{ background: '#161b22', border: '1px solid #21262d', borderRadius: 8, padding: 20, marginBottom: 16 }}>
              <h3 style={{ color: '#cdd9e5', fontSize: 14, marginBottom: 12 }}>📋 Risk Factors Detected</h3>
              <ul style={{ listStyle: 'none', paddingLeft: 0 }}>
                {result.riskReasons.map((r: string, i: number) => (
                  <li key={i} style={{ padding: '6px 0', borderBottom: '1px solid #21262d', color: '#8b949e', fontSize: 13, display: 'flex', gap: 8 }}>
                    <span style={{ color: '#f78166' }}>→</span> {r}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {result.urlFeatures && Object.keys(result.urlFeatures).length > 0 && (
            <div style={{ background: '#161b22', border: '1px solid #21262d', borderRadius: 8, padding: 20, marginBottom: 16 }}>
              <h3 style={{ color: '#cdd9e5', fontSize: 14, marginBottom: 12 }}>🔧 URL Feature Analysis</h3>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))', gap: 8 }}>
                {Object.entries(result.urlFeatures).map(([k, v]) => (
                  <div key={k} style={{ display: 'flex', justifyContent: 'space-between', padding: '5px 10px', background: '#0d1117', borderRadius: 4 }}>
                    <span style={{ color: '#8b949e', fontSize: 11 }}>{k.replace(/_/g, ' ')}</span>
                    <span style={{ color: Boolean(v) && v !== 0 ? '#f78166' : '#3fb950', fontSize: 11, fontWeight: 600 }}>
                      {String(v)}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div style={{ background: 'rgba(88,166,255,0.05)', border: '1px solid rgba(88,166,255,0.2)', borderRadius: 6, padding: '10px 14px', color: '#8b949e', fontSize: 12 }}>
            ⓘ {result.disclaimer}
          </div>
        </div>
      )}
    </div>
  );
};

export default UrlScannerPage;
