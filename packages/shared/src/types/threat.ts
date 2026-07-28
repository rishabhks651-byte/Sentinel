export type ThreatType = 'url' | 'domain' | 'ip' | 'file' | 'email' | 'hash';

export type ThreatSeverity = 'safe' | 'suspicious' | 'malicious' | 'unknown';

export type AnalysisStatus = 'pending' | 'in_progress' | 'completed' | 'failed';

export interface ThreatAnalysisRequest {
  type: ThreatType;
  value: string;
}

export interface ThreatIndicator {
  type: string;
  value: string;
  severity: ThreatSeverity;
  description: string;
  source: string;
  reference: string | null;
}

export interface ThreatAnalysisResult {
  id: string;
  userId: string;
  type: ThreatType;
  value: string;
  status: AnalysisStatus;
  severity: ThreatSeverity;
  score: number;
  indicators: ThreatIndicator[];
  summary: string;
  aiExplanation: string | null;
  vtReport: VirusTotalReport | null;
  urlScanReport: UrlScanIoReport | null;
  createdAt: string;
  completedAt: string | null;
}

export interface VirusTotalReport {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  total: number;
  permalink: string;
}

export interface UrlScanIoReport {
  malicious: boolean;
  totalVotes: number;
  maliciousVotes: number;
  country: string | null;
  asn: string | null;
  categories: string[];
  screenshot: string | null;
  pageDomain: string;
}

export interface ThreatAnalysisHistory {
  analyses: ThreatAnalysisResult[];
  total: number;
  page: number;
  pageSize: number;
}
