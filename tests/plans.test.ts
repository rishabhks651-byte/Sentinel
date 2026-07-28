import { describe, it, expect } from 'vitest';
import { PLANS, PLAN_MAP } from '../packages/shared/src/constants/plans';
import { FEATURES } from '../packages/shared/src/types/subscription';

describe('Subscription Plans', () => {
  it('has exactly three plans', () => {
    expect(PLANS).toHaveLength(3);
  });

  it('has a free plan with price 0', () => {
    const free = PLANS.find((p) => p.id === 'free');
    expect(free).toBeDefined();
    expect(free!.price).toBe(0);
  });

  it('pro plan has expected features', () => {
    const pro = PLAN_MAP.get('pro');
    expect(pro).toBeDefined();
    const analysis = pro!.features.find((f) => f.featureId === FEATURES.THREAT_ANALYSIS);
    expect(analysis).toBeDefined();
    expect(analysis!.enabled).toBe(true);
    expect(analysis!.limits.daily).toBe(1000);
  });

  it('free plan has limited daily analysis', () => {
    const free = PLAN_MAP.get('free');
    const analysis = free!.features.find((f) => f.featureId === FEATURES.THREAT_ANALYSIS);
    expect(analysis!.limits.daily).toBe(10);
  });

  it('enterprise plan has all features enabled', () => {
    const enterprise = PLAN_MAP.get('enterprise');
    const allEnabled = enterprise!.features.every((f) => f.enabled);
    expect(allEnabled).toBe(true);
  });

  it('free plan does not have API access', () => {
    const free = PLAN_MAP.get('free');
    const api = free!.features.find((f) => f.featureId === FEATURES.API_ACCESS);
    expect(api!.enabled).toBe(false);
  });

  it('pro plan has team member limit of 5', () => {
    const pro = PLAN_MAP.get('pro');
    const team = pro!.features.find((f) => f.featureId === FEATURES.TEAM_MEMBERS);
    expect(team!.limits.max).toBe(5);
  });

  it('all plans are public', () => {
    const allPublic = PLANS.every((p) => p.isPublic);
    expect(allPublic).toBe(true);
  });
});
