import React from 'react';

/**
 * CommunityReportsPage — shows public confirmed reports at /reports.
 * This is a placeholder — full implementation with pagination and filters
 * follows the same pattern as DashboardPage and MessageAnalyzerPage.
 */
const CommunityReportsPage: React.FC = () => {
  return (
    <div>
      <h2 style={{ color: '#cdd9e5', marginBottom: 4 }}>Community Reports</h2>
      <p style={{ color: '#8b949e', fontSize: 13, marginBottom: 24 }}>
        Publicly confirmed suspicious reports submitted by the community.
      </p>
      <div style={{ background: '#161b22', border: '1px solid #21262d', borderRadius: 8, padding: 40, textAlign: 'center', color: '#8b949e' }}>
        <div style={{ fontSize: 32, marginBottom: 12 }}>◷</div>
        <p>Community reports will appear here once they are reviewed and confirmed.</p>
        <p style={{ fontSize: 12, marginTop: 8, color: '#484f58' }}>
          Use the AI Analyzer to submit a suspicious message or URL.
        </p>
      </div>
    </div>
  );
};

export default CommunityReportsPage;
