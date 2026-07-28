export interface AIAnalysis {
  id: string
  threat_analysis_id: string
  provider: string
  model: string
  prompt_version: string
  schema_version: string
  status: string
  summary: string | null
  risk_explanation: string | null
  key_findings: string[] | null
  uncertainties: string[] | null
  recommended_actions: string[] | null
  evidence_references: string[] | null
  confidence_explanation: string | null
  token_usage: Record<string, number> | null
  duration_ms: number | null
  error_message: string | null
  error_category: string | null
  created_at: string
}
