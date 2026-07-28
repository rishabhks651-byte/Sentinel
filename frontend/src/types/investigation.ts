export interface Investigation {
  id: string
  user_id: string
  title: string
  description: string | null
  status: 'open' | 'monitoring' | 'resolved' | 'archived'
  priority: 'low' | 'medium' | 'high' | 'critical'
  tags: string[] | null
  created_at: string
  updated_at: string
  last_activity_at: string
  notes?: InvestigationNote[]
  analyses?: InvestigationAnalysis[]
}

export interface InvestigationCreate {
  title: string
  description?: string | null
  status?: string
  priority?: string
  tags?: string[] | null
}

export interface InvestigationUpdate {
  title?: string
  description?: string | null
  status?: string
  priority?: string
  tags?: string[] | null
}

export interface InvestigationNote {
  id: string
  investigation_id: string
  author_id: string
  content: string
  created_at: string
  updated_at: string
}

export interface InvestigationNoteCreate {
  content: string
}

export interface InvestigationAnalysis {
  investigation_id: string
  analysis_id: string
  added_at: string
  label: string | null
}

export interface InvestigationAnalysisAdd {
  analysis_id: string
  label?: string | null
}

export interface InvestigationList {
  items: Investigation[]
  total: number
  page: number
  page_size: number
}

export interface TagAdd {
  tag: string
}
