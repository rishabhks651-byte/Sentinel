import { apiGet, apiPost } from '../lib/api';
import type { SavedReport, ReportList, ReportGenerateRequest } from '../types/report';

export const reportService = {
  async generate(analysisId: string, request?: ReportGenerateRequest): Promise<SavedReport> {
    return apiPost<SavedReport>(`/reports/from-analysis/${analysisId}`, request || {});
  },

  async get(reportId: string): Promise<SavedReport> {
    return apiGet<SavedReport>(`/reports/${reportId}`);
  },

  async listByAnalysis(analysisId: string): Promise<ReportList> {
    return apiGet<ReportList>(`/reports/by-analysis/${analysisId}`);
  },

  getPdfUrl(reportId: string): string {
    return `/api/v1/reports/${reportId}/pdf`;
  },

  getJsonUrl(reportId: string): string {
    return `/api/v1/reports/${reportId}/json`;
  },
};
