import { apiGet, apiPost } from '../lib/api';
import type { ThreatAnalysis, ThreatAnalysisRequest, ThreatAnalysisHistory } from '../types/threat';

export const threatService = {
  async analyze(request: ThreatAnalysisRequest): Promise<ThreatAnalysis> {
    return apiPost<ThreatAnalysis>('/threats/analyze', request);
  },

  async getHistory(page = 1, pageSize = 20): Promise<ThreatAnalysisHistory> {
    return apiGet<ThreatAnalysisHistory>('/threats/', { page, page_size: pageSize });
  },

  async getAnalysis(id: string): Promise<ThreatAnalysis> {
    return apiGet<ThreatAnalysis>(`/threats/${id}`);
  },
};
