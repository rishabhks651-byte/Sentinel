import { useState, useEffect } from 'react';
import { CreditCard, CheckCircle2, Clock, Send, ArrowLeft } from 'lucide-react';
import { Card } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { Alert } from '../components/ui/Alert';
import { subscriptionService } from '../services/authService';
import { getErrorMessage } from '../lib/api';

const STATUS_BADGE: Record<string, { variant: 'warning' | 'info' | 'success' | 'danger'; label: string }> = {
  pending: { variant: 'warning', label: 'Pending' },
  under_review: { variant: 'info', label: 'Under Review' },
  verified: { variant: 'success', label: 'Verified' },
  rejected: { variant: 'danger', label: 'Rejected' },
  expired: { variant: 'danger', label: 'Expired' },
  cancelled: { variant: 'danger', label: 'Cancelled' },
};

export function PaymentsPage() {
  const [plans, setPlans] = useState<any[]>([]);
  const [subscription, setSubscription] = useState<any>(null);
  const [payments, setPayments] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [showUTRForm, setShowUTRForm] = useState(false);
  const [selectedPlan, setSelectedPlan] = useState<string | null>(null);
  const [utr, setUtr] = useState('');
  const [paymentMethod, setPaymentMethod] = useState('bank_transfer');
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    loadData();
  }, []);

  async function loadData() {
    setLoading(true);
    try {
      const [plansData, subData, paymentsData] = await Promise.all([
        subscriptionService.getPlans(),
        subscriptionService.getSubscription(),
        subscriptionService.getPaymentHistory(),
      ]);
      setPlans(plansData);
      setSubscription(subData);
      setPayments(paymentsData.payments);
    } catch {
      setError('Failed to load subscription data');
    } finally {
      setLoading(false);
    }
  }

  async function handleSubmitUTR() {
    if (!selectedPlan || !utr.trim()) return;
    setSubmitting(true);
    setError('');
    setSuccess('');
    try {
      await subscriptionService.submitUTR(selectedPlan, utr.trim(), paymentMethod);
      setSuccess('UTR submitted successfully. An admin will verify your payment.');
      setUtr('');
      setShowUTRForm(false);
      await loadData();
    } catch (err: unknown) {
      setError(getErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  const currentPlanSlug = subscription?.plan?.slug || 'free';

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-bold text-white">Subscription</h1>
        <p className="text-surface-400 mt-1">Manage your plan and view payment history</p>
      </div>

      {error && (
        <Alert variant="error">{error}</Alert>
      )}
      {success && (
        <Alert variant="success">{success}</Alert>
      )}

      {subscription && (
        <Card padding="lg">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-4">
              <div className="w-10 h-10 rounded-xl bg-brand-600/20 flex items-center justify-center">
                <CreditCard className="w-5 h-5 text-brand-400" />
              </div>
              <div>
                <h2 className="text-lg font-semibold text-white">Current Plan</h2>
                <p className="text-surface-400 text-sm">
                  {subscription.plan.name}
                </p>
              </div>
            </div>
            <Badge variant={subscription.is_active ? 'success' : 'danger'}>
              {subscription.is_active ? 'Active' : 'Inactive'}
            </Badge>
          </div>
          {subscription.current_period_end && (
            <p className="text-sm text-surface-500">
              Renews: {new Date(subscription.current_period_end).toLocaleDateString()}
            </p>
          )}
        </Card>
      )}

      {!showUTRForm ? (
        <Card padding="lg">
          <div className="flex items-center gap-4 mb-6">
            <div className="w-10 h-10 rounded-xl bg-brand-600/20 flex items-center justify-center">
              <CreditCard className="w-5 h-5 text-brand-400" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-white">Available Plans</h2>
              <p className="text-surface-400 text-sm">Choose a plan and submit payment via bank transfer</p>
            </div>
          </div>

          {loading ? (
            <p className="text-surface-400 text-sm">Loading plans...</p>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {plans.map((plan) => {
                const isCurrent = plan.slug === currentPlanSlug;
                return (
                  <div
                    key={plan.id}
                    className={`rounded-xl border p-6 ${
                      isCurrent
                        ? 'border-brand-500/50 bg-brand-500/5'
                        : 'border-surface-800 bg-surface-900'
                    }`}
                  >
                    <div className="flex items-center justify-between mb-3">
                      <h3 className="text-lg font-semibold text-white">{plan.name}</h3>
                      {isCurrent && <Badge variant="success">Current</Badge>}
                    </div>
                    <div className="mb-4">
                      <span className="text-3xl font-bold text-white">
                        ${(plan.price_cents / 100).toFixed(2)}
                      </span>
                      {plan.interval && (
                        <span className="text-surface-400 text-sm">/{plan.interval}</span>
                      )}
                    </div>
                    <p className="text-surface-400 text-sm mb-4">{plan.description}</p>
                    <ul className="space-y-2 mb-6">
                      {plan.features && Object.entries(plan.features)
                        .filter(([_, v]) => v === true || typeof v === 'number')
                        .map(([key, val]) => (
                          <li key={key} className="flex items-center gap-2 text-sm text-surface-300">
                            <CheckCircle2 className="w-4 h-4 text-success-400 flex-shrink-0" />
                            {key.replace(/_/g, ' ').replace(/\b\w/g, (l: string) => l.toUpperCase())}
                            {typeof val === 'number' && <span className="text-surface-500">({val})</span>}
                          </li>
                        ))}
                    </ul>
                    {!isCurrent && plan.price_cents > 0 && (
                      <Button
                        fullWidth
                        variant="primary"
                        onClick={() => {
                          setSelectedPlan(plan.slug);
                          setShowUTRForm(true);
                        }}
                      >
                        Upgrade - ${(plan.price_cents / 100).toFixed(2)}
                      </Button>
                    )}
                    {!isCurrent && plan.price_cents === 0 && (
                      <Button fullWidth variant="secondary" disabled>
                        Current Plan
                      </Button>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </Card>
      ) : (
        <Card padding="lg">
          <div className="flex items-center gap-4 mb-6">
            <button onClick={() => setShowUTRForm(false)} className="p-1 rounded-lg text-surface-400 hover:text-surface-200 hover:bg-surface-800">
              <ArrowLeft className="w-5 h-5" />
            </button>
            <div className="w-10 h-10 rounded-xl bg-brand-600/20 flex items-center justify-center">
              <Send className="w-5 h-5 text-brand-400" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-white">Submit Payment</h2>
              <p className="text-surface-400 text-sm">
                Bank transfer to: Sentinel Inc. | Account: xxxxxxxx | IFSC: XXXXXX
              </p>
            </div>
          </div>

          <div className="space-y-4 max-w-md">
            <div>
              <label className="block text-sm font-medium text-surface-300 mb-1">UTR Number</label>
              <input
                type="text"
                value={utr}
                onChange={(e) => setUtr(e.target.value)}
                placeholder="Enter UTR from your bank transfer"
                className="w-full px-3 py-2 rounded-lg bg-surface-900 border border-surface-700 text-surface-200 placeholder-surface-500 focus:outline-none focus:ring-2 focus:ring-brand-500 focus:border-transparent"
              />
            </div>
            <div>
              <label className="block text-sm font-medium text-surface-300 mb-1">Payment Method</label>
              <select
                value={paymentMethod}
                onChange={(e) => setPaymentMethod(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-surface-900 border border-surface-700 text-surface-200 focus:outline-none focus:ring-2 focus:ring-brand-500 focus:border-transparent"
              >
                <option value="bank_transfer">Bank Transfer</option>
                <option value="upi">UPI</option>
                <option value="other">Other</option>
              </select>
            </div>
            <Button
              fullWidth
              variant="primary"
              onClick={handleSubmitUTR}
              disabled={submitting || !utr.trim()}
            >
              {submitting ? 'Submitting...' : 'Submit UTR for Verification'}
            </Button>
          </div>
        </Card>
      )}

      <Card padding="lg">
        <div className="flex items-center gap-4 mb-6">
          <div className="w-10 h-10 rounded-xl bg-brand-600/20 flex items-center justify-center">
            <Clock className="w-5 h-5 text-brand-400" />
          </div>
          <div>
            <h2 className="text-lg font-semibold text-white">Payment History</h2>
            <p className="text-surface-400 text-sm">Track your payment verification status</p>
          </div>
        </div>

        {payments.length === 0 ? (
          <p className="text-surface-500 text-sm">No payments yet</p>
        ) : (
          <div className="space-y-3">
            {payments.map((payment) => {
              const badge = STATUS_BADGE[payment.status] || { variant: 'warning' as const, label: payment.status };
              return (
                <div key={payment.id} className="flex items-center justify-between p-4 rounded-lg bg-surface-900 border border-surface-800">
                  <div className="flex items-center gap-4">
                    <div>
                      <p className="text-sm font-medium text-surface-200">{payment.plan_name}</p>
                      <p className="text-xs text-surface-500">UTR: {payment.utr}</p>
                      <p className="text-xs text-surface-500">
                        {new Date(payment.submitted_at).toLocaleString()}
                      </p>
                      {payment.rejection_reason && (
                        <p className="text-xs text-danger-400 mt-1">Reason: {payment.rejection_reason}</p>
                      )}
                    </div>
                  </div>
                  <div className="text-right">
                    <p className="text-sm font-medium text-surface-200">${(payment.amount_cents / 100).toFixed(2)}</p>
                    <Badge variant={badge.variant}>{badge.label}</Badge>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Card>
    </div>
  );
}
