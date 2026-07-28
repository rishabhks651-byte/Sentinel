import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { DashboardLayout } from './components/layout/DashboardLayout';
import { LoginPage } from './pages/Login';
import { RegisterPage } from './pages/Register';
import { DashboardPage } from './pages/Dashboard';
import { MFAPage } from './pages/MFA';
import { MFAVerifyPage } from './pages/MFAVerify';
import { SettingsPage } from './pages/Settings';
import { PaymentsPage } from './pages/Payments';
import { AdminPaymentsPage } from './pages/AdminPayments';
import { AnalyzePage } from './pages/Analyze';
import { HistoryPage } from './pages/History';
import { InvestigationsPage } from './pages/Investigations';
import { PageLoading } from './components/ui/Loading';
import { useAuthStore } from './hooks/useAuth';
import { useEffect } from 'react';
import { getAccessToken } from './lib/api';

function AuthGate({ children }: { children: React.ReactNode }) {
  const { isLoading, refreshProfile } = useAuthStore();

  useEffect(() => {
    if (getAccessToken()) {
      refreshProfile();
    } else {
      useAuthStore.setState({ isLoading: false });
    }
  }, [refreshProfile]);

  if (isLoading) {
    return <PageLoading />;
  }

  return <>{children}</>;
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthGate>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route path="/mfa/verify" element={<MFAVerifyPage />} />
          <Route element={<DashboardLayout />}>
            <Route path="/dashboard" element={<DashboardPage />} />
            <Route path="/mfa" element={<MFAPage />} />
            <Route path="/settings" element={<SettingsPage />} />
            <Route path="/subscription" element={<PaymentsPage />} />
            <Route path="/admin/payments" element={<AdminPaymentsPage />} />
            <Route path="/analyze" element={<AnalyzePage />} />
            <Route path="/analyze/:id" element={<AnalyzePage />} />
            <Route path="/history" element={<HistoryPage />} />
            <Route path="/investigations" element={<InvestigationsPage />} />
          </Route>
          <Route path="/" element={<Navigate to="/dashboard" replace />} />
          <Route path="*" element={
            <div className="min-h-screen flex items-center justify-center text-surface-400">
              Page not found
            </div>
          } />
        </Routes>
      </AuthGate>
    </BrowserRouter>
  );
}
