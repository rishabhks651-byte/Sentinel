export interface SavedReport {
  id: string
  analysis_id: string
  version: number
  evidence_hash: string
  generated_at: string
  report_data?: Record<string, unknown> | null
}

export interface ReportList {
  items: SavedReport[]
  total: number
}

export interface ReportGenerateRequest {
  include_ai?: boolean
}
