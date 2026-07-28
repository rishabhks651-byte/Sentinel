import React, { useEffect, useState } from 'react';
import { Card, CardContent } from '../components/ui/Card';
import { Badge } from '../components/ui/Badge';
import { PageLoading } from '../components/ui/LoadingSpinner';
import { getCurrentUser } from '../lib/auth';
import type { AuthUser } from '../lib/auth';

export function DashboardPage() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getCurrentUser()
      .then(setUser)
      .catch(() => setUser(null))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <PageLoading />;

  return (
    <div className="space-y-8 animate-fade-in">
      <div>
        <h1 className="text-3xl font-bold text-white">Dashboard</h1>
        <p className="text-slate-400 mt-1">Welcome back{user ? `, ${user.displayName}` : ''}</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card className="p-6">
          <p className="text-sm text-slate-400 mb-1">Subscription</p>
          <div className="flex items-center gap-2">
            <Badge variant={user?.subscriptionTier === 'free' ? 'default' : 'premium'}>
              {user?.subscriptionTier === 'free' ? 'Free' : user?.subscriptionTier === 'pro' ? 'Pro' : 'Enterprise'}
            </Badge>
          </div>
        </Card>

        <Card className="p-6">
          <p className="text-sm text-slate-400 mb-1">Security Status</p>
          <div className="flex items-center gap-2">
            <span className={`inline-block w-2 h-2 rounded-full ${user?.mfaEnabled ? 'bg-green-400 shadow-sm shadow-green-400/50' : 'bg-yellow-400 shadow-sm shadow-yellow-400/50'}`} />
            <span className="text-sm font-medium text-slate-200">{user?.mfaEnabled ? 'MFA Enabled' : 'MFA Not Configured'}</span>
          </div>
        </Card>

        <Card className="p-6">
          <p className="text-sm text-slate-400 mb-1">Account Status</p>
          <div className="flex items-center gap-2">
            <span className={`inline-block w-2 h-2 rounded-full ${user?.emailVerified ? 'bg-green-400' : 'bg-yellow-400'}`} />
            <span className="text-sm font-medium text-slate-200">{user?.emailVerified ? 'Verified' : 'Unverified'}</span>
          </div>
        </Card>

        <Card className="p-6">
          <p className="text-sm text-slate-400 mb-1">Role</p>
          <Badge variant="info">{user?.role ?? 'user'}</Badge>
        </Card>
      </div>

      <Card>
        <CardContent className="py-12">
          <div className="text-center">
            <div className="w-16 h-16 mx-auto mb-4 rounded-xl bg-sentinel-500/10 flex items-center justify-center">
              <svg className="w-8 h-8 text-sentinel-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
              </svg>
            </div>
            <h2 className="text-xl font-semibold text-slate-200 mb-2">Threat Analysis</h2>
            <p className="text-slate-500 max-w-md mx-auto">
              Analyze URLs, domains, IP addresses, and files for security threats.
              Enter a value in the analysis input to get started.
            </p>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
