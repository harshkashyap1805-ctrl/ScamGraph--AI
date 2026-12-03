export interface GraphNode {
  data: {
    id: string;
    type: 'incident' | 'domain' | 'phone' | 'email' | 'url' | 'ip';
    label: string;
    riskScore?: number;
    riskLevel?: string;
    reportType?: string;
    status?: string;
    createdAt?: string;
    fullValue?: string;
  };
}

export interface GraphEdge {
  data: {
    id: string;
    source: string;
    target: string;
    relationship: string;
    strength: number;
    strengthLabel: 'WEAK' | 'MODERATE' | 'STRONG';
  };
}

export interface GraphData {
  nodes: GraphNode[];
  edges: GraphEdge[];
  totalNodes: number;
  totalEdges: number;
}

export interface ThreatCluster {
  id: number;
  name: string;
  primaryIndicator: string;
  reportCount: number;
  maxRiskScore: number;
}
