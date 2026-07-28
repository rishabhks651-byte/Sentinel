import { Outlet, Navigate } from 'react-router-dom';
import { Sidebar } from './Sidebar';
import { useAuth } from '../../hooks/useAuth';
import { PageLoading } from '../ui/Loading';

export function DashboardLayout() {
  const { isAuthenticated, isLoading, requiresMfa } = useAuth();

  if (isLoading) {
    return <PageLoading />;
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" replace />;
  }

  if (requiresMfa) {
    return <Navigate to="/mfa/verify" replace />;
  }

  return (
    <div className="min-h-screen bg-surface-950">
      <Sidebar />
      <main className="ml-64 min-h-screen">
        <div className="p-8 max-w-7xl mx-auto">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
