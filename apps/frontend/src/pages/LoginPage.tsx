import React, { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { Button } from '../components/ui/Button';
import { Input } from '../components/ui/Input';
import { Alert } from '../components/ui/Alert';
import { Card, CardContent } from '../components/ui/Card';
import { login, verifyMFA } from '../lib/auth';

export function LoginPage() {
  const navigate = useNavigate();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [mfaCode, setMfaCode] = useState('');
  const [mfaSession, setMfaSession] = useState<{ userId: string; email: string; role: string } | null>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    try {
      const result = await login(email, password);
      if (result.requiresMFA && result.mfaSessionId) {
        setMfaSession({ userId: result.user.id, email: result.user.email, role: result.user.role });
      } else {
        navigate('/dashboard');
      }
    } catch (err: unknown) {
      const axiosError = err as { response?: { data?: { error?: { message?: string } } } };
      setError(axiosError?.response?.data?.error?.message ?? 'Login failed. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const handleMFAVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mfaSession) return;
    setError('');
    setLoading(true);

    try {
      await verifyMFA(mfaSession.userId, mfaCode, mfaSession.email, mfaSession.role);
      navigate('/dashboard');
    } catch (err: unknown) {
      const axiosError = err as { response?: { data?: { error?: { message?: string } } } };
      setError(axiosError?.response?.data?.error?.message ?? 'Invalid verification code.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-slate-950 px-4">
      <div className="w-full max-w-md space-y-8">
        <div className="text-center">
          <div className="flex items-center justify-center gap-2 mb-2">
            <div className="w-10 h-10 rounded-lg bg-sentinel-600 flex items-center justify-center">
              <svg className="w-6 h-6 text-white" viewBox="0 0 24 24" fill="currentColor">
                <path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z" />
              </svg>
            </div>
            <span className="text-2xl font-bold text-white">Sentinel</span>
          </div>
          <p className="text-slate-400 text-sm">AI-powered cybersecurity platform</p>
        </div>

        <Card className="w-full">
          <CardContent className="pt-6">
            {error && <Alert variant="error" className="mb-4">{error}</Alert>}

            {mfaSession ? (
              <form onSubmit={handleMFAVerify} className="space-y-4">
                <div className="text-center mb-4">
                  <p className="text-slate-300 font-medium">Two-Factor Authentication</p>
                  <p className="text-slate-500 text-sm mt-1">Enter the code from your authenticator app</p>
                </div>
                <Input
                  label="Authentication Code"
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  placeholder="000000"
                  maxLength={6}
                  autoFocus
                />
                <Button type="submit" fullWidth loading={loading}>
                  Verify
                </Button>
              </form>
            ) : (
              <form onSubmit={handleLogin} className="space-y-4">
                <Input
                  label="Email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@example.com"
                  required
                  autoComplete="email"
                  autoFocus
                />
                <Input
                  label="Password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  required
                  autoComplete="current-password"
                />
                <div className="flex items-center justify-end">
                  <Link to="/forgot-password" className="text-sm text-sentinel-400 hover:text-sentinel-300 transition-colors">
                    Forgot password?
                  </Link>
                </div>
                <Button type="submit" fullWidth loading={loading}>
                  Sign In
                </Button>
              </form>
            )}

            <p className="mt-6 text-center text-sm text-slate-500">
              Don't have an account?{' '}
              <Link to="/register" className="text-sentinel-400 hover:text-sentinel-300 transition-colors font-medium">
                Create one
              </Link>
            </p>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
