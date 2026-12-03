import React, { useState, useEffect } from 'react';
import { dashboardApi } from '../api/graphApi';
import { DashboardStats } from '../types/report.types';
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip,
  LineChart, Line, PieChart, Pie, Cell, ResponsiveContainer, Legend
} from 'recharts';

/**
 * DashboardPage — the main analytics dashboard at /dashboard
 *
 * Shows:
 * - Stats cards (total reports, risk counts)
 * - Threat timeline chart (reports per day)
 * - Risk distribution pie chart
 * - Top domains bar chart
 * - Recent reports table
 */
const COLORS = { LOW: '#3fb950', MEDIUM: '#e3b341', HIGH: '#f78166', CRITICAL: '#ff4444' };

const StatCard: React.FC<{ label: string; value: number | string; color?: string }> = ({ label, value, color }) => (
  <div style={{
    background: '#161b22', border: '1px solid #21262d', borderRadius: 8, padding: '20px 16px'
  }}>
    <div style={{ color: '#8b949e', fontSize: 11, textTransform: 'uppercase', letterSpacing: 1, marginBottom: 8 }}>
      {label}
    </div>
    <div style={{ fontSize: 28, fontWeight: 700, color: color || '#58a6ff' }}>{value}</div>
  </div>
);

const DashboardPage: React.FC = () => {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [timeline, setTimeline] = useState<{ date: string; count: number }[]>([]);
  const [topDomains, setTopDomains] = useState<{ domain: string; reportCount: number }[]>([]);
  const [recent, setRecent] = useState<unknown[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchAll = async () => {
      try {
        const [s, t, d, r] = await Promise.all([
          dashboardApi.getStats(),
          dashboardApi.getTimeline(),
          dashboardApi.getTopDomains(),
          dashboardApi.getRecent(),
        ]);
        setStats(s);
        setTimeline(t);
        setTopDomains(d);
        setRecent(r);
      } catch (err) {
        console.error('Dashboard load error:', err);
      } finally {
        setLoading(false);
      }
    };
    fetchAll();
  }, []);

  if (loading) {
    return (
      <div style={{ textAlign: 'center', paddingTop: 80, color: '#8b949e' }}>
        Loading dashboard...
      </div>
    );
  }

  const riskPieData = [
    { name: 'Low', value: stats?.lowRisk || 0 },
    { name: 'Medium', value: stats?.mediumRisk || 0 },
    { name: 'High', value: stats?.highRisk || 0 },
    { name: 'Critical', value: stats?.criticalRisk || 0 },
  ].filter(d => d.value > 0);

  return (
    <div>
      <h2 style={{ color: '#cdd9e5', marginBottom: 4 }}>Security Intelligence Dashboard</h2>
      <p style={{ color: '#8b949e', fontSize: 13, marginBottom: 24 }}>
        Real-time fraud detection analytics and threat intelligence
      </p>

      {/* Stats Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: 16, marginBottom: 24 }}>
        <StatCard label="Total Reports" value={stats?.totalReports || 0} />
        <StatCard label="Confirmed Suspicious" value={stats?.confirmedSuspiciousCount || 0} color="#f78166" />
        <StatCard label="Pending Review" value={stats?.pendingCount || 0} color="#e3b341" />
        <StatCard label="Critical Risk" value={stats?.criticalRisk || 0} color="#ff4444" />
      </div>

      {/* Charts Row */}
      <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 16, marginBottom: 24 }}>
        {/* Timeline */}
        <div style={{ background: '#161b22', border: '1px solid #21262d', borderRadius: 8, padding: 20 }}>
          <h3 style={{ color: '#cdd9e5', fontSize: 14, marginBottom: 16 }}>Threat Activity (Last 30 Days)</h3>
          <ResponsiveContainer width="100%" height={200}>
            <LineChart data={timeline}>
              <CartesianGrid strokeDasharray="3 3" stroke="#21262d" />
              <XAxis dataKey="date" tick={{ fill: '#8b949e', fontSize: 11 }} />
              <YAxis tick={{ fill: '#8b949e', fontSize: 11 }} />
              <Tooltip contentStyle={{ background: '#161b22', border: '1px solid #21262d', color: '#cdd9e5' }} />
              <Line type="monotone" dataKey="count" stroke="#58a6ff" strokeWidth={2} dot={false} />
            </LineChart>
          </ResponsiveContainer>
        </div>

        {/* Risk Pie */}
        <div style={{ background: '#161b22', border: '1px solid #21262d', borderRadius: 8, padding: 20 }}>
          <h3 style={{ color: '#cdd9e5', fontSize: 14, marginBottom: 16 }}>Risk Distribution</h3>
          {riskPieData.length > 0 ? (
            <ResponsiveContainer width="100%" height={200}>
              <PieChart>
                <Pie data={riskPieData} cx="50%" cy="50%" outerRadius={70} dataKey="value" label={({ name }) => name}>
                  {riskPieData.map((entry) => (
                    <Cell key={entry.name} fill={COLORS[entry.name as keyof typeof COLORS] || '#8b949e'} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ background: '#161b22', border: '1px solid #21262d' }} />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <div style={{ textAlign: 'center', paddingTop: 60, color: '#8b949e', fontSize: 13 }}>
              No risk data yet
            </div>
          )}
        </div>
      </div>

      {/* Top Domains */}
      {topDomains.length > 0 && (
        <div style={{ background: '#161b22', border: '1px solid #21262d', borderRadius: 8, padding: 20, marginBottom: 24 }}>
          <h3 style={{ color: '#cdd9e5', fontSize: 14, marginBottom: 16 }}>Most Reported Domains</h3>
          <ResponsiveContainer width="100%" height={160}>
            <BarChart data={topDomains} layout="vertical">
              <CartesianGrid strokeDasharray="3 3" stroke="#21262d" />
              <XAxis type="number" tick={{ fill: '#8b949e', fontSize: 11 }} />
              <YAxis dataKey="domain" type="category" tick={{ fill: '#8b949e', fontSize: 11 }} width={160} />
              <Tooltip contentStyle={{ background: '#161b22', border: '1px solid #21262d', color: '#cdd9e5' }} />
              <Bar dataKey="reportCount" fill="#58a6ff" radius={[0, 4, 4, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

      {/* Recent Reports */}
      <div style={{ background: '#161b22', border: '1px solid #21262d', borderRadius: 8, padding: 20 }}>
        <h3 style={{ color: '#cdd9e5', fontSize: 14, marginBottom: 16 }}>Recent Reports</h3>
        {recent.length === 0 ? (
          <p style={{ color: '#8b949e', fontSize: 13 }}>No reports yet. Submit one using the AI Analyzer!</p>
        ) : (
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
            <thead>
              <tr>
                {['ID', 'Type', 'Risk Score', 'Risk Level', 'Status', 'Submitted'].map(h => (
                  <th key={h} style={{ padding: '8px 12px', textAlign: 'left', color: '#8b949e', borderBottom: '1px solid #21262d', fontWeight: 600, fontSize: 11 }}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {(recent as Array<Record<string, unknown>>).map((r) => (
                <tr key={String(r.id)}>
                  <td style={{ padding: '8px 12px', color: '#58a6ff', borderBottom: '1px solid #21262d' }}>#{String(r.id)}</td>
                  <td style={{ padding: '8px 12px', color: '#cdd9e5', borderBottom: '1px solid #21262d' }}>{String(r.type)}</td>
                  <td style={{ padding: '8px 12px', color: '#cdd9e5', borderBottom: '1px solid #21262d' }}>{Number(r.riskScore).toFixed(1)}</td>
                  <td style={{ padding: '8px 12px', borderBottom: '1px solid #21262d' }}>
                    <span style={{ padding: '2px 8px', borderRadius: 12, fontSize: 11, fontWeight: 600,
                      background: r.riskLevel === 'CRITICAL' ? 'rgba(255,68,68,0.15)' : r.riskLevel === 'HIGH' ? 'rgba(247,129,102,0.15)' : 'rgba(88,166,255,0.15)',
                      color: r.riskLevel === 'CRITICAL' ? '#ff4444' : r.riskLevel === 'HIGH' ? '#f78166' : '#58a6ff' }}>
                      {String(r.riskLevel)}
                    </span>
                  </td>
                  <td style={{ padding: '8px 12px', color: '#8b949e', borderBottom: '1px solid #21262d' }}>{String(r.status)}</td>
                  <td style={{ padding: '8px 12px', color: '#8b949e', borderBottom: '1px solid #21262d', fontSize: 11 }}>
                    {String(r.createdAt).substring(0, 16).replace('T', ' ')}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};

export default DashboardPage;
