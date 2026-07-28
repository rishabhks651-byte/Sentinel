import { apiGet, apiPost } from '../lib/api';
import type { AIAnalysis } from '../types/ai';

export const aiService = {
  async runAIAnalysis(threatAnalysisId: string): Promise<AIAnalysis> {
    return apiPost<AIAnalysis>(`/threats/${threatAnalysisId}/ai`);
  },

  async getAIAnalysis(threatAnalysisId: string): Promise<AIAnalysis> {
    return apiGet<AIAnalysis>(`/threats/${threatAnalysisId}/ai`);
  },
};
