import { useState, FormEvent } from 'react';
import { Navigate } from 'react-router-dom';
import { Shield, Key } from 'lucide-react';
import { Button } from '../components/ui/Button';
import { Input } from '../components/ui/Input';
import { Alert } from '../components/ui/Alert';
import { Card } from '../components/ui/Card';
import { useAuth } from '../hooks/useAuth';

export function MFAVerifyPage() {
  const { requiresMfa, isAuthenticated, verifyMfa } = useAuth();
  const [token, setToken] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  if (!isAuthenticated) {
    return <Navigate to="/login" replace />;
  }

  if (!requiresMfa) {
    return <Navigate to="/dashboard" replace />;
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError('');
    setSubmitting(true);

    const verified = await verifyMfa(token);
    if (!verified) {
      setError('Invalid verification code. Please try again.');
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen bg-surface-950 flex items-center justify-center p-4">
      <div className="w-full max-w-md">
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center w-14 h-14 rounded-2xl bg-brand-600 mb-4">
            <Shield className="w-8 h-8 text-white" />
          </div>
          <h1 className="text-2xl font-bold text-white">Two-Factor Authentication</h1>
          <p className="text-surface-400 mt-1">
            Enter the code from your authenticator app
          </p>
        </div>

        <Card padding="lg">
          {error && (
            <div className="mb-4">
              <Alert variant="error">{error}</Alert>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-6">
            <div className="text-center">
              <div className="w-16 h-16 rounded-full bg-brand-600/20 flex items-center justify-center mx-auto mb-4">
                <Key className="w-8 h-8 text-brand-400" />
              </div>
              <Input
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="000000"
                maxLength={6}
                className="text-center text-2xl tracking-widest font-mono"
                autoFocus
              />
            </div>
            <Button type="submit" fullWidth isLoading={submitting}>
              Verify
            </Button>
          </form>
        </Card>
      </div>
    </div>
  );
}
