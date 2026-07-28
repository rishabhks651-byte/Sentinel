import { Settings } from 'lucide-react';
import { Card } from '../components/ui/Card';
import { Badge } from '../components/ui/Badge';
import { useAuth } from '../hooks/useAuth';

export function SettingsPage() {
  const { user } = useAuth();

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-bold text-white">Settings</h1>
        <p className="text-surface-400 mt-1">Manage your account</p>
      </div>

      <Card padding="lg">
        <div className="flex items-center gap-4 mb-6">
          <div className="w-10 h-10 rounded-xl bg-brand-600/20 flex items-center justify-center">
            <Settings className="w-5 h-5 text-brand-400" />
          </div>
          <div>
            <h2 className="text-lg font-semibold text-white">Profile</h2>
            <p className="text-surface-400 text-sm">{user?.email}</p>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label className="text-xs text-surface-500 uppercase tracking-wider">Name</label>
            <p className="text-surface-200 mt-1">{user?.display_name || 'Not set'}</p>
          </div>
          <div>
            <label className="text-xs text-surface-500 uppercase tracking-wider">Email Verified</label>
            <p className="mt-1">
              <Badge variant={user?.is_verified ? 'success' : 'warning'}>
                {user?.is_verified ? 'Verified' : 'Unverified'}
              </Badge>
            </p>
          </div>
          <div>
            <label className="text-xs text-surface-500 uppercase tracking-wider">Role</label>
            <p className="mt-1">
              <Badge variant={user?.is_admin ? 'info' : 'default'}>
                {user?.is_admin ? 'Admin' : 'User'}
              </Badge>
            </p>
          </div>
        </div>
      </Card>
    </div>
  );
}
