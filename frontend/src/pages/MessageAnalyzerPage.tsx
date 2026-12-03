import React, { useState } from 'react';
import { analysisApi } from '../api/analysisApi';
import { AnalysisResponse } from '../types/report.types';

/**
 * MessageAnalyzerPage — AI-powered scam message analysis at /analyze
 */
const SAMPLE_SCAM = `URGENT: Your HDFC Bank account will be BLOCKED in 2 hours due to incomplete KYC!
Click here IMMEDIATELY to verify: http://hdfcbank-kyc-urgent.ml/verify?ref=12345
Share your OTP: 847291 to confirm your identity.
Your account will be deactivated if you don't act NOW!
Call us: +919876543210`;

const MessageAnalyzerPage: React.FC = () => {
  const [content, setContent] = useState('');
  const [reportType, setReportType] = useState('SMS');
  const [result, setResult] = useState<AnalysisResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleAnalyze = async () => {
    if (!content.trim()) return;
    setError('');
    setLoading(true);
    setResult(null);
    try {
      const res = await analysisApi.analyzeMessage(content, reportType);
      setResult(res);
    } catch (err: unknown) {
      const e = err as { response?: { data?: { message?: string } } };
      setError(e.response?.data?.message || 'Analysis failed. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const getRiskColor = (level: string) => ({
    LOW: '#3fb950', MEDIUM: '#e3b341', HIGH: '#f78166', CRITICAL: '#ff4444'
  }[level] || '#8b949e');

  return (
    <div>
      <h2 style={{ color: '#cdd9e5', marginBottom: 4 }}>AI Message Analyzer</h2>
      <p style={{ color: '#8b949e', fontSize: 13, marginBottom: 24 }}>
        Paste any suspicious SMS, WhatsApp message, or email text below for AI-powered analysis.
      </p>

      {/* Input Section */}
      <div style={{ background: '#161b22', border: '1px solid #21262d', borderRadius: 8, padding: 20, marginBottom: 20 }}>
        <div style={{ display: 'flex', gap: 12, marginBottom: 12, alignItems: 'center' }}>
          <label style={{ color: '#8b949e', fontSize: 12 }}>Message Type:</label>
          <select
            value={reportType}
            onChange={e => setReportType(e.target.value)}
            style={{ background: '#0d1117', border: '1px solid #21262d', color: '#cdd9e5', borderRadius: 6, padding: '6px 12px', fontSize: 13 }}
          >
            {['SMS', 'EMAIL', 'WHATSAPP', 'OTHER'].map(t => <option key={t} value={t}>{t}</option>)}
          </select>
          <button
            onClick={() => setContent(SAMPLE_SCAM)}
            style={{ background: 'none', border: '1px solid #21262d', color: '#8b949e', borderRadius: 6, padding: '6px 12px', cursor: 'pointer', fontSize: 12 }}
          >
            Load Demo Message
          </button>
        </div>

        <textarea
          value={content}
          onChange={e => setContent(e.target.value)}
          placeholder="Paste suspicious message here..."
          rows={8}
          style={{
            width: '100%', background: '#0d1117', border: '1px solid #21262d',
            color: '#cdd9e5', borderRadius: 6, padding: '12px 14px',
            fontSize: 13, fontFamily: 'monospace', resize: 'vertical',
            lineHeight: 1.5
          }}
        />

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 12 }}>
          <span style={{ color: '#484f58', fontSize: 11 }}>{content.length} characters</span>
          <div style={{ display: 'flex', gap: 8 }}>
            <button onClick={() => { setContent(''); setResult(null); }} className="btn-secondary">Clear</button>
            <button onClick={handleAnalyze} disabled={!content.trim() || loading} className="btn-primary">
              {loading ? '⏳ Analyzing...' : '◎ Analyze Message'}
            </button>
          </div>
        </div>
      </div>

      {error && (
        <div style={{ background: 'rgba(255,68,68,0.1)', border: '1px solid rgba(255,68,68,0.3)', borderRadius: 8, padding: '12px 16px', color: '#ff7b72', fontSize: 13, marginBottom: 20 }}>
          {error}
        </div>
      )}

      {/* Results */}
      {result && (
        <div>
          {/* Risk Score Header */}
          <div style={{ background: '#161b22', border: '1px solid #21262d', borderRadius: 8, padding: 24, marginBottom: 16, display: 'flex', alignItems: 'center', gap: 24 }}>
            <div style={{ textAlign: 'center' }}>
              <div style={{ fontSize: 48, fontWeight: 700, color: getRiskColor(result.riskLevel) }}>
                {result.riskScore.toFixed(0)}
              </div>
              <div style={{ color: '#8b949e', fontSize: 11, textTransform: 'uppercase', letterSpacing: 1 }}>Risk Score / 100</div>
            </div>
            <div style={{ flex: 1 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
                <span style={{
                  padding: '4px 12px', borderRadius: 20, fontWeight: 700, fontSize: 14,
                  background: `rgba(${result.riskLevel === 'CRITICAL' ? '255,68,68' : result.riskLevel === 'HIGH' ? '247,129,102' : result.riskLevel === 'MEDIUM' ? '227,179,65' : '63,185,80'},0.15)`,
                  color: getRiskColor(result.riskLevel)
                }}>
                  {result.riskLevel} RISK
                </span>
                <span style={{ color: '#8b949e', fontSize: 13 }}>
                  ML: {result.mlPrediction} ({(result.mlConfidence * 100).toFixed(0)}% confidence)
                </span>
              </div>
              {/* Risk bar */}
              <div style={{ background: '#21262d', borderRadius: 4, height: 8, overflow: 'hidden' }}>
                <div style={{ height: '100%', width: `${result.riskScore}%`, background: getRiskColor(result.riskLevel), borderRadius: 4, transition: 'width 0.5s ease' }} />
              </div>
            </div>
          </div>

          {/* Detected Patterns */}
          {result.detectedPatterns?.length > 0 && (
            <div style={{ background: '#161b22', border: '1px solid #21262d', borderRadius: 8, padding: 20, marginBottom: 16 }}>
              <h3 style={{ color: '#cdd9e5', fontSize: 14, marginBottom: 12 }}>⚠ Detected Patterns</h3>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                {result.detectedPatterns.map((p: unknown, i) => (
                  <span key={i} style={{ padding: '4px 10px', background: 'rgba(247,129,102,0.1)', border: '1px solid rgba(247,129,102,0.3)', borderRadius: 20, color: '#f78166', fontSize: 12 }}>
                    {String(p)}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Risk Reasons */}
          {result.riskReasons?.length > 0 && (
            <div style={{ background: '#161b22', border: '1px solid #21262d', borderRadius: 8, padding: 20, marginBottom: 16 }}>
              <h3 style={{ color: '#cdd9e5', fontSize: 14, marginBottom: 12 }}>📋 Why This Score?</h3>
              <ul style={{ paddingLeft: 0, listStyle: 'none' }}>
                {result.riskReasons.map((reason: string, i: number) => (
                  <li key={i} style={{ display: 'flex', alignItems: 'flex-start', gap: 8, padding: '6px 0', borderBottom: '1px solid #21262d', color: '#8b949e', fontSize: 13 }}>
                    <span style={{ color: '#f78166', marginTop: 1 }}>→</span>
                    {reason}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Extracted Indicators */}
          {result.indicators?.length > 0 && (
            <div style={{ background: '#161b22', border: '1px solid #21262d', borderRadius: 8, padding: 20, marginBottom: 16 }}>
              <h3 style={{ color: '#cdd9e5', fontSize: 14, marginBottom: 12 }}>🔍 Extracted Indicators (Used for Fraud Graph)</h3>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                {result.indicators.map((ind, i) => (
                  <div key={i} style={{ display: 'flex', gap: 10, padding: '6px 10px', background: '#0d1117', borderRadius: 4 }}>
                    <span style={{ color: '#39d0d8', fontSize: 11, fontWeight: 600, minWidth: 70 }}>{ind.type}</span>
                    <span style={{ color: '#8b949e', fontSize: 12, fontFamily: 'monospace' }}>{ind.value}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Disclaimer */}
          <div style={{ background: 'rgba(88,166,255,0.05)', border: '1px solid rgba(88,166,255,0.2)', borderRadius: 6, padding: '10px 14px', color: '#8b949e', fontSize: 12 }}>
            ⓘ {result.disclaimer}
          </div>

          <div style={{ marginTop: 12, color: '#484f58', fontSize: 11 }}>
            Report ID: #{result.reportId} | Analyzed: {result.analyzedAt?.substring(0, 16).replace('T', ' ')}
          </div>
        </div>
      )}
    </div>
  );
};

export default MessageAnalyzerPage;
