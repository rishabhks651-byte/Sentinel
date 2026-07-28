export interface DashboardMetrics {
  total_analyses: number
  analyses_today: number
  analyses_this_week: number
  threats_detected: number
  high_risk_count: number
  medium_risk_count: number
  low_risk_count: number
  ai_analyses_count: number
  ai_usage_today: number
  investigations_count: number
  open_investigations: number
  unread_notifications: number
  analyses_remaining: number
  daily_limit: number
  subscription_tier: string
  provider_health?: Record<string, unknown> | null
}

export interface TrendPoint {
  date: string
  count: number
}

export interface RiskDistribution {
  level: string
  count: number
  percentage: number
}

export interface TypeDistribution {
  input_type: string
  count: number
}

export interface DashboardTrends {
  analyses_per_day: TrendPoint[]
  threats_per_day: TrendPoint[]
  risk_distribution: RiskDistribution[]
  type_distribution: TypeDistribution[]
}
