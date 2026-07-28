import { useState, useEffect } from 'react';
import { CheckCircle2, XCircle, Clock, Eye } from 'lucide-react';
import { Card } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { Alert } from '../components/ui/Alert';
import { getErrorMessage, apiGet, apiPost } from '../lib/api';
import { useAuthStore } from '../store/authStore';

interface PendingPayment {
  id: string;
  plan_slug: string;
  plan_name: string;
  amount_cents: number;
  currency: string;
  utr: string;
  payment_method: string | null;
  status: string;
  rejection_reason: string | null;
  submitted_at: string;
  expires_at: string | null;
}

export function AdminPaymentsPage() {
  const { user } = useAuthStore();
  const [payments, setPayments] = useState<PendingPayment[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [actionLoading, setActionLoading] = useState<string | null>(null);
  const [rejectReasons, setRejectReasons] = useState<Record<string, string>>({});
  const [verificationNotes, setVerificationNotes] = useState<Record<string, string>>({});
  const [expandedId, setExpandedId] = useState<string | null>(null);

  useEffect(() => {
    loadPendingPayments();
  }, []);

  async function loadPendingPayments() {
    setLoading(true);
    try {
      const data = await apiGet<{ payments: PendingPayment[]; total: number }>('/admin/payments/pending');
      setPayments(data.payments);
    } catch (err: unknown) {
      setError(getErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }

  async function handleVerify(paymentId: string) {
    setActionLoading(paymentId);
    setError('');
    setSuccess('');
    try {
      const notes = verificationNotes[paymentId];
      await apiPost(`/admin/payments/${paymentId}/verify`, { notes });
      setSuccess('Payment verified successfully. Subscription activated.');
      setPayments((prev) => prev.filter((p) => p.id !== paymentId));
    } catch (err: unknown) {
      setError(getErrorMessage(err));
    } finally {
      setActionLoading(null);
    }
  }

  async function handleReject(paymentId: string) {
    const reason = rejectReasons[paymentId];
    if (!reason?.trim()) return;

    setActionLoading(paymentId);
    setError('');
    setSuccess('');
    try {
      await apiPost(`/admin/payments/${paymentId}/reject`, { reason: reason.trim() });
      setSuccess('Payment rejected.');
      setPayments((prev) => prev.filter((p) => p.id !== paymentId));
    } catch (err: unknown) {
      setError(getErrorMessage(err));
    } finally {
      setActionLoading(null);
    }
  }

  if (!user?.is_admin) {
    return (
      <div className="flex items-center justify-center min-h-[60vh] text-surface-400">
        <p>Admin access required</p>
      </div>
    );
  }

  return (
    <div className="space-y-8">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Payment Verification</h1>
          <p className="text-surface-400 mt-1">Review and verify UTR-based payments</p>
        </div>
        <Button variant="secondary" onClick={loadPendingPayments} disabled={loading}>
          Refresh
        </Button>
      </div>

      {error && (
        <Alert variant="error">{error}</Alert>
      )}
      {success && (
        <Alert variant="success">{success}</Alert>
      )}

      {loading ? (
        <p className="text-surface-400">Loading pending payments...</p>
      ) : payments.length === 0 ? (
        <Card padding="lg">
          <div className="flex flex-col items-center justify-center py-12 text-surface-500">
            <CheckCircle2 className="w-12 h-12 mb-4 text-success-400" />
            <p className="text-lg font-medium">No pending payments</p>
            <p className="text-sm">All payments have been processed</p>
          </div>
        </Card>
      ) : (
        <div className="space-y-4">
          {payments.map((payment) => (
            <Card key={payment.id} padding="lg">
              <div className="flex items-start justify-between mb-4">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-xl bg-amber-600/20 flex items-center justify-center">
                    <Clock className="w-5 h-5 text-amber-400" />
                  </div>
                  <div>
                    <h3 className="text-lg font-semibold text-white">{payment.plan_name}</h3>
                    <p className="text-sm text-surface-400">
                      Submitted {new Date(payment.submitted_at).toLocaleString()}
                    </p>
                  </div>
                </div>
                <Badge variant="warning">Pending Review</Badge>
              </div>

              <div className="grid grid-cols-2 gap-4 mb-4 p-4 bg-surface-900 rounded-lg">
                <div>
                  <p className="text-xs text-surface-500 uppercase">UTR</p>
                  <p className="text-sm font-mono text-surface-200">{payment.utr}</p>
                </div>
                <div>
                  <p className="text-xs text-surface-500 uppercase">Amount</p>
                  <p className="text-sm font-medium text-surface-200">
                    ${(payment.amount_cents / 100).toFixed(2)} {payment.currency.toUpperCase()}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-surface-500 uppercase">Method</p>
                  <p className="text-sm text-surface-200">{payment.payment_method || 'Not specified'}</p>
                </div>
                <div>
                  <p className="text-xs text-surface-500 uppercase">Expires</p>
                  <p className="text-sm text-surface-200">
                    {payment.expires_at ? new Date(payment.expires_at).toLocaleDateString() : 'N/A'}
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-3">
                <Button
                  variant="primary"
                  onClick={() => handleVerify(payment.id)}
                  disabled={actionLoading === payment.id}
                >
                  {actionLoading === payment.id ? 'Processing...' : 'Verify & Activate'}
                </Button>
                <button
                  onClick={() => setExpandedId(expandedId === payment.id ? null : payment.id)}
                  className="flex items-center gap-1 text-sm text-surface-400 hover:text-surface-200"
                >
                  <Eye className="w-4 h-4" />
                  {expandedId === payment.id ? 'Hide' : 'Notes'}
                </button>
              </div>

              {expandedId === payment.id && (
                <div className="mt-4 space-y-3 pt-4 border-t border-surface-700">
                  <div>
                    <label className="block text-sm font-medium text-surface-300 mb-1">
                      Verification Notes (optional)
                    </label>
                    <textarea
                      value={verificationNotes[payment.id] || ''}
                      onChange={(e) =>
                        setVerificationNotes((prev) => ({ ...prev, [payment.id]: e.target.value }))
                      }
                      placeholder="Add notes about verification..."
                      className="w-full px-3 py-2 rounded-lg bg-surface-900 border border-surface-700 text-surface-200 placeholder-surface-500 focus:outline-none focus:ring-2 focus:ring-brand-500"
                      rows={2}
                    />
                  </div>
                  <div>
                    <label className="block text-sm font-medium text-surface-300 mb-1">
                      Rejection Reason (required to reject)
                    </label>
                    <div className="flex gap-2">
                      <input
                        type="text"
                        value={rejectReasons[payment.id] || ''}
                        onChange={(e) =>
                          setRejectReasons((prev) => ({ ...prev, [payment.id]: e.target.value }))
                        }
                        placeholder="Enter reason for rejection..."
                        className="flex-1 px-3 py-2 rounded-lg bg-surface-900 border border-surface-700 text-surface-200 placeholder-surface-500 focus:outline-none focus:ring-2 focus:ring-danger-500"
                      />
                      <Button
                        variant="secondary"
                        onClick={() => handleReject(payment.id)}
                        disabled={actionLoading === payment.id || !rejectReasons[payment.id]?.trim()}
                      >
                        <XCircle className="w-4 h-4 mr-1" />
                        Reject
                      </Button>
                    </div>
                  </div>
                </div>
              )}
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
