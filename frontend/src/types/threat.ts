export interface ProviderResult {
  source: string
  status: 'success' | 'error' | 'unavailable'
  data: Record<string, unknown>
  error?: string | null
}

export interface ThreatAnalysis {
  id: string
  input_type: 'url' | 'domain' | 'ip' | 'hash'
  input_value: string
  normalized_input?: string | null
  risk_score: number | null
  risk_level: string | null
  confidence?: string | null
  analysis_status: string
  summary: string | null
  evidence?: Record<string, unknown> | null
  provider_results?: Record<string, ProviderResult> | null
  sources_checked?: string[] | null
  is_completed: boolean
  error_message: string | null
  duration_ms?: number | null
  analyzed_at: string | null
  created_at: string
}

export interface ThreatAnalysisRequest {
  input_type: 'url' | 'domain' | 'ip' | 'hash'
  input_value: string
}

export interface ThreatAnalysisHistory {
  items: ThreatAnalysis[]
  total: number
  page: number
  page_size: number
}

export interface RiskIndicator {
  type: string
  severity: 'low' | 'medium' | 'high'
  description: string
  detail?: string
}
