export interface SubscriptionPlan {
  id: string
  name: string
  slug: string
  description: string | null
  price_cents: number
  currency: string
  interval: string
  trial_days: number
  is_active: boolean
  sort_order: number
  features: Record<string, boolean | number | string> | null
}

export interface Subscription {
  id: string
  user_id: string
  plan: SubscriptionPlan
  status: string
  current_period_start: string | null
  current_period_end: string | null
  trial_end: string | null
  canceled_at: string | null
  ended_at: string | null
  is_active: boolean
  created_at: string
}

export interface FeatureGate {
  feature_key: string
  is_available: boolean
  plan_required: string | null
  current_plan: string | null
}

export interface PaymentRecord {
  id: string
  plan_slug: string
  plan_name: string
  amount_cents: number
  currency: string
  utr: string
  payment_method: string | null
  status: 'pending' | 'under_review' | 'verified' | 'rejected' | 'expired' | 'cancelled'
  rejection_reason: string | null
  submitted_at: string
  verified_at: string | null
  expires_at: string | null
}

export interface SubmitUTRPayload {
  plan_slug: string
  utr: string
  payment_method?: string
}

export interface PaymentStatus {
  id: string
  status: string
  plan_slug: string
  amount_cents: number
  currency: string
  utr: string
  submitted_at: string
  verified_at: string | null
  rejection_reason: string | null
}
