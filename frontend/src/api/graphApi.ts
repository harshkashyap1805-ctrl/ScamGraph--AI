import api from './axiosConfig';
import { GraphData, ThreatCluster } from '../types/graph.types';
import { DashboardStats } from '../types/report.types';

export const graphApi = {
  getGraphData: async (minStrength = 30): Promise<GraphData> => {
    const response = await api.get(`/api/graph/data?minStrength=${minStrength}`);
    return response.data;
  },

  getClusters: async (): Promise<ThreatCluster[]> => {
    const response = await api.get('/api/graph/clusters');
    return response.data;
  },

  getNodeDetail: async (reportId: number) => {
    const response = await api.get(`/api/graph/node/${reportId}`);
    return response.data;
  },
};

export const dashboardApi = {
  getStats: async (): Promise<DashboardStats> => {
    const response = await api.get('/api/dashboard/stats');
    return response.data;
  },

  getTimeline: async () => {
    const response = await api.get('/api/dashboard/timeline');
    return response.data;
  },

  getTopDomains: async (limit = 10) => {
    const response = await api.get(`/api/dashboard/top-domains?limit=${limit}`);
    return response.data;
  },

  getRecent: async () => {
    const response = await api.get('/api/dashboard/recent');
    return response.data;
  },
};
