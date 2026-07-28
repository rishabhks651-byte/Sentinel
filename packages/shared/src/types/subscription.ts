export type PlanId = 'free' | 'pro' | 'enterprise';
export type SubscriptionStatus = 'active' | 'canceled' | 'past_due' | 'trialing' | 'expired' | 'incomplete';
export type BillingInterval = 'month' | 'year';

export interface Plan {
  id: PlanId;
  name: string;
  description: string;
  price: number;
  currency: string;
  interval: BillingInterval;
  features: FeatureEntitlement[];
  isPublic: boolean;
  stripePriceId: string | null;
}

export interface FeatureEntitlement {
  featureId: string;
  name: string;
  description: string;
  enabled: boolean;
  limits: Record<string, number | boolean | string>;
}

export interface Subscription {
  id: string;
  userId: string;
  planId: PlanId;
  status: SubscriptionStatus;
  currentPeriodStart: string;
  currentPeriodEnd: string;
  cancelAtPeriodEnd: boolean;
  trialEnd: string | null;
  stripeSubscriptionId: string | null;
  stripeCustomerId: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface CreateCheckoutSessionRequest {
  priceId: string;
  successUrl: string;
  cancelUrl: string;
}

export interface CreateCheckoutSessionResponse {
  url: string;
  sessionId: string;
}

export interface CreatePortalSessionResponse {
  url: string;
}

export interface WebhookEvent {
  id: string;
  type: string;
  data: Record<string, unknown>;
}

export interface FeatureCheck {
  featureId: string;
  allowed: boolean;
  limits: Record<string, number | boolean | string>;
}

export const FEATURES = {
  THREAT_ANALYSIS: 'threat:analysis',
  THREAT_HISTORY: 'threat:history',
  API_ACCESS: 'api:access',
  PRIORITY_SUPPORT: 'support:priority',
  TEAM_MEMBERS: 'team:members',
  ADVANCED_REPORTS: 'reports:advanced',
  CUSTOM_RULES: 'rules:custom',
  WEBHOOKS: 'integrations:webhooks',
} as const;

export type FeatureId = (typeof FEATURES)[keyof typeof FEATURES];
