export interface ScamReport {
  id: number;
  type: string;
  riskScore: number;
  riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | 'UNKNOWN';
  status: string;
  createdAt: string;
}

export interface AnalysisResponse {
  reportId: number;
  riskScore: number;
  riskLevel: string;
  mlPrediction: string;
  mlConfidence: number;
  detectedPatterns: string[];
  riskReasons: string[];
  indicators: { type: string; value: string }[];
  disclaimer: string;
  analyzedAt: string;
}

export interface UrlScanResponse {
  reportId: number;
  url: string;
  domain: string;
  riskScore: number;
  riskLevel: string;
  mlPrediction: string;
  mlConfidence: number;
  urlFeatures: Record<string, unknown>;
  riskReasons: string[];
  disclaimer: string;
}

export interface DashboardStats {
  totalReports: number;
  pendingCount?: number;
  analyzedCount?: number;
  confirmedSuspiciousCount?: number;
  criticalRisk?: number;
  highRisk?: number;
  mediumRisk?: number;
  lowRisk?: number;
}
