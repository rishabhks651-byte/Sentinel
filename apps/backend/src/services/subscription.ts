import { eq } from 'drizzle-orm';
import { getConfig } from '@sentinel/config';
import { getDb } from '../db/index.js';
import { subscriptions } from '../db/schema.js';
import { PLAN_MAP } from '@sentinel/shared';
import { createModuleLogger } from '../utils/logger.js';
import { NotFoundError } from '../utils/errors.js';
import type { Subscription, FeatureCheck, PlanId, FeatureId } from '@sentinel/shared';

const log = createModuleLogger('subscription-service');

export async function getUserSubscription(userId: string): Promise<Subscription> {
  const db = getDb();
  const [sub] = await db.select().from(subscriptions).where(eq(subscriptions.userId, userId)).limit(1);
  if (!sub) {
    // Create a free subscription if none exists
    await db.insert(subscriptions).values({ userId, planId: 'free', status: 'active' });
    return {
      id: '',
      userId,
      planId: 'free',
      status: 'active',
      currentPeriodStart: new Date().toISOString(),
      currentPeriodEnd: new Date(Date.now() + 365 * 86400000).toISOString(),
      cancelAtPeriodEnd: false,
      trialEnd: null,
      stripeSubscriptionId: null,
      stripeCustomerId: null,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
  }

  const plan = PLAN_MAP.get(sub.planId as PlanId);
  return {
    id: sub.id,
    userId: sub.userId,
    planId: sub.planId as PlanId,
    status: sub.status as Subscription['status'],
    currentPeriodStart: sub.currentPeriodStart.toISOString(),
    currentPeriodEnd: sub.currentPeriodEnd?.toISOString() ?? '',
    cancelAtPeriodEnd: sub.cancelAtPeriodEnd,
    trialEnd: sub.trialEnd?.toISOString() ?? null,
    stripeSubscriptionId: sub.stripeSubscriptionId,
    stripeCustomerId: sub.stripeCustomerId,
    createdAt: sub.createdAt.toISOString(),
    updatedAt: sub.updatedAt.toISOString(),
  };
}

export async function checkFeatureAccess(userId: string, featureId: FeatureId): Promise<FeatureCheck> {
  const sub = await getUserSubscription(userId);
  const plan = PLAN_MAP.get(sub.planId);
  if (!plan) {
    return { featureId, allowed: false, limits: {} };
  }

  const feature = plan.features.find((f) => f.featureId === featureId);
  if (!feature) {
    return { featureId, allowed: false, limits: {} };
  }

  return {
    featureId,
    allowed: feature.enabled,
    limits: feature.limits,
  };
}

export async function requireFeatureAccess(userId: string, featureId: FeatureId): Promise<void> {
  const access = await checkFeatureAccess(userId, featureId);
  if (!access.allowed) {
    const plan = PLAN_MAP.get(access.featureId as PlanId);
    throw new NotFoundError(`Feature not available on your current plan. Upgrade to ${plan?.name ?? 'a higher tier'} to access this feature.`);
  }
}

export async function updateSubscriptionPlan(userId: string, planId: PlanId): Promise<void> {
  const db = getDb();
  const plan = PLAN_MAP.get(planId);
  if (!plan) throw new NotFoundError('Invalid plan');

  const now = new Date();
  const periodEnd = planId === 'free'
    ? new Date(now.getTime() + 365 * 86400000)
    : new Date(now.getTime() + 30 * 86400000);

  await db.update(subscriptions).set({
    planId,
    currentPeriodStart: now,
    currentPeriodEnd: periodEnd,
    updatedAt: now,
  }).where(eq(subscriptions.userId, userId));

  log.info('Subscription plan updated', { userId, planId });
}

export function createStripeCheckoutSession(userId: string, priceId: string, successUrl: string, cancelUrl: string): { url: string; sessionId: string } {
  const config = getConfig();
  if (!config.stripe.secretKey) {
    log.warn('Stripe not configured - cannot create checkout session');
    throw new NotFoundError('Payment processing is not configured. Please set STRIPE_SECRET_KEY environment variable.');
  }

  // Stripe integration boundary - implementation requires Stripe SDK initialization
  // This will be fully implemented when Stripe credentials are available
  log.info('Stripe checkout session requested', { userId, priceId });
  throw new NotFoundError('Stripe integration requires STRIPE_SECRET_KEY to be configured. See .env.example for required variables.');
}

export async function handleStripeWebhook(body: unknown, signature: string): Promise<void> {
  const config = getConfig();
  if (!config.stripe.webhookSecret) {
    log.warn('Stripe webhook secret not configured');
    return;
  }

  // Stripe webhook integration boundary
  // Will be fully implemented when Stripe credentials are available
  log.info('Stripe webhook received (processing not configured)', { signature: signature.slice(0, 8) });
}
