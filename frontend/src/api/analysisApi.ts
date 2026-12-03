import api from './axiosConfig';
import { AnalysisResponse, UrlScanResponse } from '../types/report.types';

export const analysisApi = {

  analyzeMessage: async (content: string, reportType = 'SMS'): Promise<AnalysisResponse> => {
    const response = await api.post('/api/analyze/message', { content, reportType });
    return response.data;
  },

  scanUrl: async (url: string): Promise<UrlScanResponse> => {
    const response = await api.post('/api/analyze/url', { url });
    return response.data;
  },
};
