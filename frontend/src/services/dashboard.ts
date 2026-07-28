import { apiGet } from '../lib/api';
import type { DashboardMetrics, DashboardTrends } from '../types/dashboard';

export const dashboardService = {
  async getMetrics(): Promise<DashboardMetrics> {
    return apiGet<DashboardMetrics>('/dashboard/metrics');
  },

  async getTrends(days?: number): Promise<DashboardTrends> {
    return apiGet<DashboardTrends>('/dashboard/trends', { days });
  },
};
