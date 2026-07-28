import React, { useEffect, useState } from 'react';
import { Card, CardContent } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { PageLoading } from '../components/ui/LoadingSpinner';
import { Alert } from '../components/ui/Alert';
import { api } from '../lib/api';
import { getCurrentUser } from '../lib/auth';
import type { AuthUser } from '../lib/auth';
import type { Plan, Subscription } from '@sentinel/shared';

export function SubscriptionPage() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [plans, setPlans] = useState<Plan[]>([]);
  const [subscription, setSubscription] = useState<Subscription | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    loadData();
  }, []);

  const loadData = async () => {
    try {
      const [userData, plansData, subData] = await Promise.all([
        getCurrentUser(),
        api.get<{ plans: Plan[] }>('/subscription/plans'),
        api.get<{ subscription: Subscription }>('/subscription/current'),
      ]);
      setUser(userData);
      setPlans(plansData.plans);
      setSubscription(subData.subscription);
    } catch {
      setError('Failed to load subscription data');
    } finally {
      setLoading(false);
    }
  };

  if (loading) return <PageLoading />;

  return (
    <div className="space-y-8 animate-fade-in">
      <div>
        <h1 className="text-3xl font-bold text-white">Subscription</h1>
        <p className="text-slate-400 mt-1">Manage your plan and billing</p>
      </div>

      {error && <Alert variant="error">{error}</Alert>}

      {subscription && (
        <Card>
          <CardContent className="flex items-center justify-between py-4">
            <div>
              <p className="text-sm text-slate-400">Current Plan</p>
              <div className="flex items-center gap-2 mt-1">
                <span className="text-2xl font-bold text-white capitalize">{subscription.planId}</span>
                <Badge variant={subscription.status === 'active' ? 'success' : 'warning'}>{subscription.status}</Badge>
              </div>
            </div>
            {subscription.planId === 'free' && (
              <p className="text-sm text-slate-500">Upgrade to unlock premium features</p>
            )}
          </CardContent>
        </Card>
      )}

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        {plans.map((plan) => {
          const isCurrentPlan = subscription?.planId === plan.id;
          const price = plan.price === 0 ? 'Free' : `$${(plan.price / 100).toFixed(2)}`;

          return (
            <Card key={plan.id} gradient={plan.id === 'pro'} className={`relative ${isCurrentPlan ? 'ring-2 ring-sentinel-500' : ''}`}>
              {plan.id === 'pro' && (
                <div className="absolute -top-3 left-1/2 -translate-x-1/2">
                  <Badge variant="premium">Most Popular</Badge>
                </div>
              )}
              <CardContent className="pt-6">
                <div className="text-center mb-6">
                  <h3 className="text-lg font-semibold text-white capitalize">{plan.name}</h3>
                  <p className="text-slate-400 text-sm mt-1">{plan.description}</p>
                  <div className="mt-4">
                    <span className="text-4xl font-bold text-white">{price}</span>
                    {plan.price > 0 && <span className="text-slate-400 text-sm ml-1">/{plan.interval}</span>}
                  </div>
                </div>

                <ul className="space-y-3 mb-6">
                  {plan.features.map((feature) => (
                    <li key={feature.featureId} className="flex items-start gap-2 text-sm">
                      <span className={`flex-shrink-0 mt-0.5 ${feature.enabled ? 'text-green-400' : 'text-slate-600'}`}>
                        {feature.enabled ? '✓' : '○'}
                      </span>
                      <span className={feature.enabled ? 'text-slate-300' : 'text-slate-600'}>
                        {feature.name}
                        {feature.enabled && feature.limits.daily && (
                          <span className="text-slate-500 ml-1">({feature.limits.daily === -1 ? 'unlimited' : `${feature.limits.daily}/day`})</span>
                        )}
                      </span>
                    </li>
                  ))}
                </ul>

                {isCurrentPlan ? (
                  <Button variant="secondary" fullWidth disabled>Current Plan</Button>
                ) : plan.price === 0 ? (
                  <Button variant="secondary" fullWidth disabled>Free Plan</Button>
                ) : (
                  <Button fullWidth disabled={!import.meta.env.VITE_STRIPE_ENABLED}>
                    {import.meta.env.VITE_STRIPE_ENABLED ? 'Upgrade' : 'Coming Soon'}
                  </Button>
                )}
              </CardContent>
            </Card>
          );
        })}
      </div>

      <Card>
        <CardContent className="py-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-slate-300 font-medium">Need enterprise features?</p>
              <p className="text-xs text-slate-500 mt-0.5">Contact us for custom pricing and dedicated support.</p>
            </div>
            <Button variant="outline" disabled>Contact Sales</Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
