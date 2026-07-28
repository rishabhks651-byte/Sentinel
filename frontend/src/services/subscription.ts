import { api } from './api'
import type { FeatureGate, Subscription, SubscriptionPlan } from '@/types/subscription'

export async function getPlans(): Promise<SubscriptionPlan[]> {
  const response = await api.get<SubscriptionPlan[]>('/subscriptions/plans')
  return response.data
}

export async function getCurrentSubscription(): Promise<Subscription> {
  const response = await api.get<Subscription>('/subscriptions/current')
  return response.data
}

export async function checkFeature(featureKey: string): Promise<FeatureGate> {
  const response = await api.get<FeatureGate>(`/subscriptions/features/${featureKey}`)
  return response.data
}

export async function createCheckoutSession(
  planSlug: string,
  successUrl: string,
  cancelUrl: string
): Promise<{ url: string; session_id: string }> {
  const response = await api.post('/subscriptions/create-checkout', {
    plan_slug: planSlug,
    success_url: successUrl,
    cancel_url: cancelUrl,
  })
  return response.data
}

export async function createPortalSession(
  returnUrl: string
): Promise<{ url: string }> {
  const response = await api.post('/subscriptions/create-portal', {
    return_url: returnUrl,
  })
  return response.data
}
