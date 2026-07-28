import React, { useState } from 'react';
import { Card, CardContent, CardHeader } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Input } from '../components/ui/Input';
import { Alert } from '../components/ui/Alert';
import { Modal } from '../components/ui/Modal';
import { Badge } from '../components/ui/Badge';
import { PageLoading } from '../components/ui/LoadingSpinner';
import { setupMFA, enableMFA, disableMFA, getCurrentUser, logout } from '../lib/auth';
import { api } from '../lib/api';
import type { AuthUser } from '../lib/auth';
import { useEffect } from 'react';

interface Session {
  id: string;
  deviceName: string | null;
  ipAddress: string | null;
  lastActiveAt: string;
  createdAt: string;
  isCurrent: boolean;
}

export function SecurityPage() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [sessions, setSessions] = useState<Session[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  // MFA State
  const [mfaModal, setMfaModal] = useState(false);
  const [mfaStep, setMfaStep] = useState<'password' | 'setup' | 'verify'>('password');
  const [mfaPassword, setMfaPassword] = useState('');
  const [mfaSecret, setMfaSecret] = useState('');
  const [mfaQrUrl, setMfaQrUrl] = useState('');
  const [mfaRecoveryCodes, setMfaRecoveryCodes] = useState<string[]>([]);
  const [mfaCode, setMfaCode] = useState('');

  // Disable MFA State
  const [disableMfaModal, setDisableMfaModal] = useState(false);
  const [disablePassword, setDisablePassword] = useState('');
  const [disableCode, setDisableCode] = useState('');

  // Password Change State
  const [pwModal, setPwModal] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');

  useEffect(() => {
    loadData();
  }, []);

  const loadData = async () => {
    try {
      const [userData, sessionsData] = await Promise.all([
        getCurrentUser(),
        api.get<{ sessions: Session[] }>('/auth/sessions'),
      ]);
      setUser(userData);
      setSessions(sessionsData.sessions);
    } catch {
      setError('Failed to load security data');
    } finally {
      setLoading(false);
    }
  };

  const handleSetupMFA = async () => {
    setError('');
    try {
      const result = await setupMFA(mfaPassword);
      setMfaSecret(result.secret);
      setMfaQrUrl(result.qrCodeUrl);
      setMfaRecoveryCodes(result.recoveryCodes);
      setMfaStep('verify');
    } catch (err: unknown) {
      const axiosError = err as { response?: { data?: { error?: { message?: string } } } };
      setError(axiosError?.response?.data?.error?.message ?? 'Failed to setup MFA');
    }
  };

  const handleEnableMFA = async () => {
    setError('');
    try {
      await enableMFA(mfaCode);
      setMfaModal(false);
      setMfaStep('password');
      setMfaCode('');
      setMfaPassword('');
      const userData = await getCurrentUser();
      setUser(userData);
    } catch (err: unknown) {
      const axiosError = err as { response?: { data?: { error?: { message?: string } } } };
      setError(axiosError?.response?.data?.error?.message ?? 'Failed to enable MFA');
    }
  };

  const handleDisableMFA = async () => {
    setError('');
    try {
      await disableMFA(disablePassword, disableCode);
      setDisableMfaModal(false);
      setDisablePassword('');
      setDisableCode('');
      const userData = await getCurrentUser();
      setUser(userData);
    } catch (err: unknown) {
      const axiosError = err as { response?: { data?: { error?: { message?: string } } } };
      setError(axiosError?.response?.data?.error?.message ?? 'Failed to disable MFA');
    }
  };

  const handleChangePassword = async () => {
    setError('');
    if (newPassword !== confirmNewPassword) {
      setError('Passwords do not match');
      return;
    }
    try {
      await api.post('/auth/change-password', { currentPassword, newPassword });
      setPwModal(false);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmNewPassword('');
    } catch (err: unknown) {
      const axiosError = err as { response?: { data?: { error?: { message?: string } } } };
      setError(axiosError?.response?.data?.error?.message ?? 'Failed to change password');
    }
  };

  const handleRevokeSession = async (sessionId: string) => {
    try {
      await api.post(`/auth/sessions/${sessionId}/revoke`);
      setSessions((prev) => prev.filter((s) => s.id !== sessionId));
    } catch {
      setError('Failed to revoke session');
    }
  };

  const handleLogoutAll = async () => {
    try {
      await logout();
      window.location.href = '/login';
    } catch {
      setError('Failed to logout');
    }
  };

  if (loading) return <PageLoading />;

  return (
    <div className="space-y-8 animate-fade-in">
      <div>
        <h1 className="text-3xl font-bold text-white">Security Settings</h1>
        <p className="text-slate-400 mt-1">Manage your account security and authentication</p>
      </div>

      {error && <Alert variant="error" dismissible onDismiss={() => setError('')}>{error}</Alert>}

      <Card>
        <CardHeader>
          <h2 className="text-lg font-semibold text-slate-100">Multi-Factor Authentication</h2>
          <Badge variant={user?.mfaEnabled ? 'success' : 'warning'}>
            {user?.mfaEnabled ? 'Enabled' : 'Not Configured'}
          </Badge>
        </CardHeader>
        <CardContent>
          <p className="text-slate-400 text-sm mb-4">
            Add an extra layer of security to your account by requiring a one-time code from your authenticator app.
          </p>
          {user?.mfaEnabled ? (
            <Button variant="danger" onClick={() => setDisableMfaModal(true)}>Disable MFA</Button>
          ) : (
            <Button onClick={() => { setMfaModal(true); setMfaStep('password'); }}>Set Up MFA</Button>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <h2 className="text-lg font-semibold text-slate-100">Password</h2>
        </CardHeader>
        <CardContent>
          <p className="text-slate-400 text-sm mb-4">
            Update your password. You'll need to enter your current password.
          </p>
          <Button variant="secondary" onClick={() => setPwModal(true)}>Change Password</Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <h2 className="text-lg font-semibold text-slate-100">Active Sessions</h2>
          <span className="text-sm text-slate-400">{sessions.length} session{sessions.length !== 1 ? 's' : ''}</span>
        </CardHeader>
        <CardContent>
          <div className="space-y-3">
            {sessions.map((session) => (
              <div key={session.id} className="flex items-center justify-between p-3 rounded-lg bg-slate-900/50 border border-slate-800">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-medium text-slate-200">{session.deviceName ?? 'Unknown Device'}</span>
                    {session.isCurrent && <Badge variant="info">Current</Badge>}
                  </div>
                  <p className="text-xs text-slate-500 mt-0.5">
                    IP: {session.ipAddress ?? 'Unknown'} · Last active: {new Date(session.lastActiveAt).toLocaleString()}
                  </p>
                </div>
                {!session.isCurrent && (
                  <Button variant="ghost" size="sm" onClick={() => handleRevokeSession(session.id)}>
                    Revoke
                  </Button>
                )}
              </div>
            ))}
          </div>
          {sessions.length > 1 && (
            <Button variant="danger" size="sm" className="mt-4" onClick={handleLogoutAll}>
              Logout All Devices
            </Button>
          )}
        </CardContent>
      </Card>

      {/* MFA Setup Modal */}
      <Modal open={mfaModal} onClose={() => setMfaModal(false)} title="Set Up Two-Factor Authentication">
        {mfaStep === 'password' && (
          <div className="space-y-4">
            <p className="text-slate-400 text-sm">Confirm your password to begin MFA setup.</p>
            <Input label="Current Password" type="password" value={mfaPassword} onChange={(e) => setMfaPassword(e.target.value)} />
            <Button onClick={handleSetupMFA} fullWidth>Continue</Button>
          </div>
        )}
        {mfaStep === 'setup' && (
          <div className="space-y-4">
            <p className="text-slate-400 text-sm">Scan this QR code with your authenticator app (e.g., Google Authenticator, Authy).</p>
            <div className="flex justify-center p-4 bg-white rounded-lg">
              <img src={mfaQrUrl} alt="MFA QR Code" className="w-48 h-48" />
            </div>
            <div>
              <p className="text-xs text-slate-500 mb-1">Or enter this key manually:</p>
              <code className="block p-2 rounded bg-slate-900 text-sm font-mono text-slate-300 break-all">{mfaSecret}</code>
            </div>
            <div className="p-3 rounded-lg bg-yellow-500/10 border border-yellow-500/20">
              <p className="text-xs text-yellow-300 font-medium mb-1">Save these recovery codes</p>
              <p className="text-xs text-yellow-400/70 mb-2">Each code can only be used once. Store them somewhere safe.</p>
              <div className="grid grid-cols-2 gap-1">
                {mfaRecoveryCodes.map((code, i) => (
                  <code key={i} className="text-xs font-mono text-yellow-200">{code}</code>
                ))}
              </div>
            </div>
            <Input label="Verification Code" value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} placeholder="000000" maxLength={6} />
            <Button onClick={handleEnableMFA} fullWidth>Enable MFA</Button>
          </div>
        )}
        {mfaStep === 'verify' && (
          <div className="space-y-4">
            <p className="text-slate-400 text-sm">Enter the 6-digit code from your authenticator app to verify setup.</p>
            <Input label="Verification Code" value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} placeholder="000000" maxLength={6} />
            <Button onClick={handleEnableMFA} fullWidth>Verify & Enable</Button>
          </div>
        )}
      </Modal>

      {/* Disable MFA Modal */}
      <Modal open={disableMfaModal} onClose={() => setDisableMfaModal(false)} title="Disable Two-Factor Authentication">
        <div className="space-y-4">
          <Alert variant="warning">Disabling MFA will reduce your account security. We recommend keeping it enabled.</Alert>
          <Input label="Current Password" type="password" value={disablePassword} onChange={(e) => setDisablePassword(e.target.value)} />
          <Input label="Authentication Code" value={disableCode} onChange={(e) => setDisableCode(e.target.value)} placeholder="000000" maxLength={6} />
          <Button variant="danger" onClick={handleDisableMFA} fullWidth>Disable MFA</Button>
        </div>
      </Modal>

      {/* Change Password Modal */}
      <Modal open={pwModal} onClose={() => setPwModal(false)} title="Change Password">
        <div className="space-y-4">
          <Input label="Current Password" type="password" value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} />
          <Input label="New Password" type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} minLength={12} helperText="Minimum 12 characters" />
          <Input label="Confirm New Password" type="password" value={confirmNewPassword} onChange={(e) => setConfirmNewPassword(e.target.value)} />
          <Button onClick={handleChangePassword} fullWidth>Update Password</Button>
        </div>
      </Modal>
    </div>
  );
}
