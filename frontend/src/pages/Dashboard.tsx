import { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { Shield, Search, Activity, AlertTriangle, ArrowRight, Loader2, FileText, Bell, FolderOpen } from 'lucide-react';
import { Card } from '../components/ui/Card';
import { Badge } from '../components/ui/Badge';
import { Button } from '../components/ui/Button';
import { useAuth } from '../hooks/useAuth';
import { threatService } from '../services/threat';
import { dashboardService } from '../services/dashboard';


export function DashboardPage() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [recentAnalyses, setRecentAnalyses] = useState<any[]>([]);
  const [metrics, setMetrics] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    loadData();
  }, []);

  async function loadData() {
    try {
      const [historyData, metricsData] = await Promise.all([
        threatService.getHistory(1, 5),
        dashboardService.getMetrics(),
      ]);
      setRecentAnalyses(historyData.items);
      setMetrics(metricsData);
    } catch {
      setError('Failed to load dashboard data');
    } finally {
      setLoading(false);
    }
  }

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <div className="flex items-center gap-3">
          <Loader2 className="w-6 h-6 animate-spin text-brand-400" />
          <span className="text-surface-400">Loading dashboard...</span>
        </div>
      </div>
    );
  }

  const stats = metrics ? [
    { label: 'Analyses Today', value: String(metrics.analyses_today), icon: Search, color: 'text-brand-400', sub: `${metrics.analyses_remaining} remaining` },
    { label: 'Threats Detected', value: String(metrics.threats_detected), icon: AlertTriangle, color: 'text-warning-400', sub: `${metrics.high_risk_count} high risk` },
    { label: 'Total Analyses', value: String(metrics.total_analyses), icon: Activity, color: 'text-info-400', sub: `${metrics.ai_analyses_count} AI analyzed` },
    { label: 'Account', value: metrics.subscription_tier.charAt(0).toUpperCase() + metrics.subscription_tier.slice(1), icon: Shield, color: 'text-success-400', sub: `${metrics.analyses_remaining}/${metrics.daily_limit} daily` },
  ] : [];

  return (
    <div className="space-y-8">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Dashboard</h1>
          <p className="text-surface-400 mt-1">
            Welcome back, {user?.display_name || user?.email}
          </p>
        </div>
        <div className="flex items-center gap-3">
          {metrics && metrics.unread_notifications > 0 && (
            <button
              onClick={() => navigate('/dashboard')}
              className="relative p-2 rounded-lg text-surface-400 hover:text-surface-200 hover:bg-surface-800"
            >
              <Bell className="w-5 h-5" />
              <span className="absolute -top-0.5 -right-0.5 w-4 h-4 rounded-full bg-danger-500 text-white text-[9px] flex items-center justify-center font-bold">
                {metrics.unread_notifications > 9 ? '9+' : metrics.unread_notifications}
              </span>
            </button>
          )}
          <Badge variant="success">All Systems Nominal</Badge>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-lg bg-warning-500/10 border border-warning-500/20 text-warning-300 text-sm">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {stats.map((stat) => (
          <Card key={stat.label} padding="md">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-surface-400">{stat.label}</p>
                <p className="text-2xl font-bold text-white mt-1">{stat.value}</p>
                {stat.sub && <p className="text-xs text-surface-500 mt-0.5">{stat.sub}</p>}
              </div>
              <stat.icon className={`w-8 h-8 ${stat.color} opacity-50`} />
            </div>
          </Card>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Card padding="md">
          <h2 className="text-lg font-semibold text-white mb-4">Quick Actions</h2>
          <div className="space-y-3">
            <Button variant="primary" fullWidth onClick={() => navigate('/analyze')}>
              <Search className="w-4 h-4" />
              New Analysis
              <ArrowRight className="w-4 h-4" />
            </Button>
            <Button variant="secondary" fullWidth onClick={() => navigate('/investigations')}>
              <FolderOpen className="w-4 h-4" />
              Investigations
              {metrics && metrics.open_investigations > 0 && (
                <Badge variant="warning">{metrics.open_investigations} open</Badge>
              )}
            </Button>
            <Button variant="secondary" fullWidth onClick={() => navigate('/history')}>
              <FileText className="w-4 h-4" />
              View History
            </Button>
          </div>
        </Card>

        <Card padding="md" className="lg:col-span-2">
          <h2 className="text-lg font-semibold text-white mb-4">Recent Activity</h2>
          {recentAnalyses.length === 0 ? (
            <div className="flex items-center justify-center h-24 text-surface-500 text-sm">
              No recent activity. Start analyzing threats to see your history.
            </div>
          ) : (
            <div className="space-y-2">
              {recentAnalyses.map((a: any) => (
                <div
                  key={a.id}
                  onClick={() => navigate(`/analyze/${a.id}`)}
                  className="flex items-center justify-between p-3 rounded-lg bg-surface-900/50 border border-surface-800 hover:border-surface-600 cursor-pointer transition-colors"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <div className={`w-2 h-2 rounded-full flex-shrink-0 ${
                      a.risk_level === 'high' ? 'bg-danger-500' :
                      a.risk_level === 'medium' ? 'bg-warning-500' :
                      a.risk_level === 'low' ? 'bg-info-500' : 'bg-success-500'
                    }`} />
                    <span className="text-sm text-surface-300 truncate">
                      {a.input_value.length > 30 ? a.input_value.slice(0, 30) + '...' : a.input_value}
                    </span>
                  </div>
                  <span className="text-xs text-surface-500 ml-2">
                    {a.risk_level?.toUpperCase() || 'PENDING'}
                  </span>
                </div>
              ))}
              <button
                onClick={() => navigate('/history')}
                className="w-full text-center text-sm text-brand-400 hover:text-brand-300 pt-2"
              >
                View all history
              </button>
            </div>
          )}
        </Card>
      </div>

      {metrics && (metrics.investigations_count > 0 || metrics.provider_health) && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {metrics.investigations_count > 0 && (
            <Card padding="md">
              <h2 className="text-lg font-semibold text-white mb-4">Investigations</h2>
              <div className="space-y-2">
                <div className="flex justify-between text-sm">
                  <span className="text-surface-400">Total</span>
                  <span className="text-white font-medium">{metrics.investigations_count}</span>
                </div>
                <div className="flex justify-between text-sm">
                  <span className="text-surface-400">Open</span>
                  <span className="text-warning-400 font-medium">{metrics.open_investigations}</span>
                </div>
                <div className="flex justify-between text-sm">
                  <span className="text-surface-400">Resolved</span>
                  <span className="text-success-400 font-medium">{metrics.investigations_count - metrics.open_investigations}</span>
                </div>
              </div>
            </Card>
          )}
        </div>
      )}
    </div>
  );
}
