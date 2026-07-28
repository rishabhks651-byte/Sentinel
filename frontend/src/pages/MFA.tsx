import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Key, Shield, Download, CheckCircle2 } from 'lucide-react';
import { Button } from '../components/ui/Button';
import { Input } from '../components/ui/Input';
import { Alert } from '../components/ui/Alert';
import { Card } from '../components/ui/Card';
import { Badge } from '../components/ui/Badge';
import { mfaService } from '../services/authService';
import { useAuth } from '../hooks/useAuth';
import { getErrorMessage } from '../lib/api';

type MFAPhase = 'idle' | 'setup' | 'verify' | 'complete';

export function MFAPage() {
  const { refreshProfile } = useAuth();
  const navigate = useNavigate();
  const [phase, setPhase] = useState<MFAPhase>('idle');
  const [setupData, setSetupData] = useState<{
    secret: string;
    qr_code: string;
    uri: string;
  } | null>(null);
  const [token, setToken] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [mfaEnabled, setMfaEnabled] = useState(false);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [password, setPassword] = useState('');
  const [showDisableConfirm, setShowDisableConfirm] = useState(false);

  async function loadStatus() {
    try {
      const status = await mfaService.status();
      setMfaEnabled(status.is_enabled);
    } catch {
      setMfaEnabled(false);
    }
  }

  useState(() => { loadStatus(); });

  async function handleSetup() {
    setError('');
    setSubmitting(true);
    try {
      const data = await mfaService.setup();
      setSetupData(data);
      setPhase('setup');
    } catch (err: any) {
      setError(getErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleVerify() {
    setError('');
    setSubmitting(true);
    try {
      await mfaService.enable(token);
      setPhase('complete');
      setMfaEnabled(true);
      await refreshProfile();
    } catch (err: any) {
      setError(getErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleDisable() {
    setError('');
    setSubmitting(true);
    try {
      await mfaService.disable(password, token);
      setMfaEnabled(false);
      setPhase('idle');
      setShowDisableConfirm(false);
      setPassword('');
      setToken('');
      await refreshProfile();
    } catch (err: any) {
      setError(getErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleGenerateRecoveryCodes() {
    setError('');
    setSubmitting(true);
    try {
      const result = await mfaService.generateRecoveryCodes();
      setRecoveryCodes(result.codes);
    } catch (err: any) {
      setError(getErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  function downloadRecoveryCodes() {
    const blob = new Blob(
      [`Sentinel MFA Recovery Codes\nGenerated: ${new Date().toISOString()}\n\n${recoveryCodes.join('\n')}\n\nKeep these safe! Each code can only be used once.`],
      { type: 'text/plain' }
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinel-recovery-codes-${new Date().toISOString().split('T')[0]}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-8">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Settings</h1>
          <p className="text-surface-400 mt-1">Manage multi-factor authentication</p>
        </div>
        <Badge variant={mfaEnabled ? 'success' : 'warning'}>
          {mfaEnabled ? 'MFA Enabled' : 'MFA Disabled'}
        </Badge>
      </div>

      <Card padding="lg">
        <div className="flex items-start gap-4 mb-6">
          <div className="w-10 h-10 rounded-xl bg-brand-600/20 flex items-center justify-center flex-shrink-0">
            <Key className="w-5 h-5 text-brand-400" />
          </div>
          <div>
            <h2 className="text-lg font-semibold text-white">
              Multi-Factor Authentication
            </h2>
            <p className="text-surface-400 text-sm mt-1">
              Add an extra layer of security to your account using a TOTP authenticator app.
            </p>
          </div>
        </div>

        {error && (
          <div className="mb-4">
            <Alert variant="error">{error}</Alert>
          </div>
        )}

        {phase === 'idle' && !mfaEnabled && (
          <Button onClick={handleSetup} isLoading={submitting}>
            Enable MFA
          </Button>
        )}

        {mfaEnabled && phase === 'idle' && (
          <div className="space-y-4">
            <Alert
              variant="success"
              title="MFA is active"
            >Your account is protected with multi-factor authentication.</Alert>
            {!showDisableConfirm ? (
              <>
                <Button onClick={handleGenerateRecoveryCodes} variant="secondary" isLoading={submitting}>
                  Generate Recovery Codes
                </Button>
                <Button variant="danger" onClick={() => setShowDisableConfirm(true)}>
                  Disable MFA
                </Button>
              </>
            ) : (
              <div className="space-y-3 border border-surface-700 rounded-xl p-4 bg-surface-900">
                <p className="text-sm text-surface-300">
                  To disable MFA, enter your password and current TOTP code:
                </p>
                <Input
                  label="Password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                />
                <Input
                  label="TOTP Code"
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  placeholder="000000"
                  maxLength={6}
                  className="max-w-[140px] text-center tracking-widest font-mono"
                />
                <div className="flex gap-3">
                  <Button variant="danger" onClick={handleDisable} isLoading={submitting}>
                    Confirm Disable
                  </Button>
                  <Button variant="secondary" onClick={() => { setShowDisableConfirm(false); setPassword(''); setToken(''); }}>
                    Cancel
                  </Button>
                </div>
              </div>
            )}
            {recoveryCodes.length > 0 && (
              <div className="glass-panel rounded-xl p-6 border border-warning-500/20">
                <div className="flex items-center gap-2 mb-3">
                  <Shield className="w-5 h-5 text-warning-400" />
                  <h3 className="text-sm font-semibold text-warning-300">Recovery Codes</h3>
                </div>
                <p className="text-sm text-surface-400 mb-3">
                  Save these recovery codes in a secure place. Each code can only be used once.
                </p>
                <div className="grid grid-cols-2 gap-2 mb-4">
                  {recoveryCodes.map((code, i) => (
                    <code key={i} className="text-sm font-mono text-surface-300 bg-surface-800 px-3 py-1.5 rounded-lg">
                      {code}
                    </code>
                  ))}
                </div>
                <Button variant="secondary" size="sm" onClick={downloadRecoveryCodes}>
                  <Download className="w-4 h-4 mr-1" />
                  Download Codes
                </Button>
              </div>
            )}
          </div>
        )}

        {phase === 'setup' && setupData && (
          <div className="space-y-6">
            <div className="glass-panel rounded-xl p-6 text-center">
              <p className="text-sm text-surface-400 mb-3">
                Scan this QR code with your authenticator app (Google Authenticator, Authy, etc.)
              </p>
              <img
                src={`data:image/png;base64,${setupData.qr_code}`}
                alt="MFA QR Code"
                className="mx-auto w-48 h-48"
              />
              <p className="text-xs text-surface-500 mt-3 font-mono break-all">
                Or enter key manually: {setupData.secret}
              </p>
            </div>

            <div>
              <label className="block text-sm font-medium text-surface-300 mb-1.5">
                Verify by entering a code from your authenticator app
              </label>
              <div className="flex gap-3">
                <Input
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  placeholder="000000"
                  maxLength={6}
                  className="max-w-[140px] text-center text-lg tracking-widest font-mono"
                />
                <Button onClick={handleVerify} isLoading={submitting}>
                  Verify & Enable
                </Button>
              </div>
            </div>
          </div>
        )}

        {phase === 'complete' && (
          <div className="text-center py-8">
            <div className="w-16 h-16 rounded-full bg-success-500/20 flex items-center justify-center mx-auto mb-4">
              <CheckCircle2 className="w-8 h-8 text-success-400" />
            </div>
            <h3 className="text-lg font-semibold text-white mb-2">
              MFA Enabled Successfully
            </h3>
            <p className="text-surface-400 text-sm mb-6">
              Your account is now protected with multi-factor authentication.
            </p>
            <Button onClick={() => navigate('/dashboard')}>
              Go to Dashboard
            </Button>
          </div>
        )}
      </Card>
    </div>
  );
}
