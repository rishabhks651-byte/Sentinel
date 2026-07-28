import type { Plan, FeatureEntitlement } from '../types/subscription.js';
import { FEATURES } from '../types/subscription.js';

const freeFeatures: FeatureEntitlement[] = [
  { featureId: FEATURES.THREAT_ANALYSIS, name: 'Threat Analysis', description: 'Analyze URLs, domains, IPs, and files', enabled: true, limits: { daily: 10 } },
  { featureId: FEATURES.THREAT_HISTORY, name: 'Threat History', description: 'View your 7-day analysis history', enabled: true, limits: { retentionDays: 7 } },
  { featureId: FEATURES.API_ACCESS, name: 'API Access', description: 'REST API access', enabled: false, limits: {} },
  { featureId: FEATURES.PRIORITY_SUPPORT, name: 'Priority Support', description: 'Priority customer support', enabled: false, limits: {} },
  { featureId: FEATURES.TEAM_MEMBERS, name: 'Team Members', description: 'Additional team members', enabled: false, limits: { max: 0 } },
];

const proFeatures: FeatureEntitlement[] = [
  { featureId: FEATURES.THREAT_ANALYSIS, name: 'Threat Analysis', description: 'Unlimited threat analysis', enabled: true, limits: { daily: 1000 } },
  { featureId: FEATURES.THREAT_HISTORY, name: 'Threat History', description: '90-day analysis history', enabled: true, limits: { retentionDays: 90 } },
  { featureId: FEATURES.API_ACCESS, name: 'API Access', description: 'REST API access with rate limits', enabled: true, limits: { rateLimit: 1000 } },
  { featureId: FEATURES.PRIORITY_SUPPORT, name: 'Priority Support', description: 'Priority customer support', enabled: true, limits: {} },
  { featureId: FEATURES.TEAM_MEMBERS, name: 'Team Members', description: 'Up to 5 team members', enabled: true, limits: { max: 5 } },
  { featureId: FEATURES.ADVANCED_REPORTS, name: 'Advanced Reports', description: 'Detailed analysis reports', enabled: true, limits: {} },
];

const enterpriseFeatures: FeatureEntitlement[] = [
  { featureId: FEATURES.THREAT_ANALYSIS, name: 'Threat Analysis', description: 'Unlimited threat analysis', enabled: true, limits: { daily: -1 } },
  { featureId: FEATURES.THREAT_HISTORY, name: 'Threat History', description: 'Unlimited history', enabled: true, limits: { retentionDays: 365 } },
  { featureId: FEATURES.API_ACCESS, name: 'API Access', description: 'Unlimited API access', enabled: true, limits: { rateLimit: 10000 } },
  { featureId: FEATURES.PRIORITY_SUPPORT, name: 'Priority Support', description: '24/7 priority support', enabled: true, limits: {} },
  { featureId: FEATURES.TEAM_MEMBERS, name: 'Team Members', description: 'Unlimited team members', enabled: true, limits: { max: -1 } },
  { featureId: FEATURES.ADVANCED_REPORTS, name: 'Advanced Reports', description: 'Custom advanced reports', enabled: true, limits: {} },
  { featureId: FEATURES.CUSTOM_RULES, name: 'Custom Rules', description: 'Custom analysis rules', enabled: true, limits: {} },
  { featureId: FEATURES.WEBHOOKS, name: 'Webhooks', description: 'Webhook integrations', enabled: true, limits: {} },
];

export const PLANS: Plan[] = [
  {
    id: 'free',
    name: 'Free',
    description: 'Basic threat analysis for personal use',
    price: 0,
    currency: 'USD',
    interval: 'month',
    features: freeFeatures,
    isPublic: true,
    stripePriceId: null,
  },
  {
    id: 'pro',
    name: 'Pro',
    description: 'Advanced threat intelligence for professionals',
    price: 1999,
    currency: 'USD',
    interval: 'month',
    features: proFeatures,
    isPublic: true,
    stripePriceId: null,
  },
  {
    id: 'enterprise',
    name: 'Enterprise',
    description: 'Full-featured platform for organizations',
    price: 9999,
    currency: 'USD',
    interval: 'month',
    features: enterpriseFeatures,
    isPublic: true,
    stripePriceId: null,
  },
];

export const PLAN_MAP = new Map(PLANS.map((p) => [p.id, p]));
