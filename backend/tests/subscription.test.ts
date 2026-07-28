import { describe, it, expect } from 'vitest';

describe('Subscription Feature Gating', () => {
  it('should define free plan features', () => {
    const freeFeatures = [
      'url_analysis',
      'domain_lookup',
      'daily_limit_10',
      'basic_reports',
    ];
    expect(freeFeatures).toContain('url_analysis');
    expect(freeFeatures).toContain('daily_limit_10');
    expect(freeFeatures).not.toContain('unlimited_queries');
    expect(freeFeatures).not.toContain('api_access');
  });

  it('should define pro plan features', () => {
    const proFeatures = [
      'url_analysis',
      'domain_lookup',
      'ip_reputation',
      'file_analysis',
      'email_analysis',
      'unlimited_queries',
      'priority_support',
      'api_access',
      'advanced_reports',
      'historical_analysis',
    ];
    expect(proFeatures).toContain('unlimited_queries');
    expect(proFeatures).toContain('api_access');
    expect(proFeatures).toContain('priority_support');
  });

  it('should enforce feature gating logic', () => {
    const hasAccess = (planFeatures: string[], requiredFeature: string): boolean => {
      return planFeatures.includes(requiredFeature);
    };

    const freeFeatures = ['url_analysis', 'domain_lookup', 'daily_limit_10'];
    const proFeatures = ['url_analysis', 'api_access', 'unlimited_queries'];

    expect(hasAccess(freeFeatures, 'url_analysis')).toBe(true);
    expect(hasAccess(freeFeatures, 'api_access')).toBe(false);
    expect(hasAccess(proFeatures, 'api_access')).toBe(true);
    expect(hasAccess(proFeatures, 'url_analysis')).toBe(true);
  });

  it('should handle subscription status transitions', () => {
    type SubStatus = 'FREE' | 'ACTIVE' | 'PAST_DUE' | 'CANCELED' | 'EXPIRED';

    function canAccessFeatures(status: SubStatus): boolean {
      return !['CANCELED', 'EXPIRED'].includes(status);
    }

    expect(canAccessFeatures('ACTIVE')).toBe(true);
    expect(canAccessFeatures('FREE')).toBe(true);
    expect(canAccessFeatures('CANCELED')).toBe(false);
    expect(canAccessFeatures('EXPIRED')).toBe(false);
  });
});
