import { apiGet, apiPost } from '../lib/api';

export const authService = {
  login: (email: string, password: string) =>
    apiPost<{
      access_token: string;
      refresh_token: string;
      token_type: string;
      expires_in: number;
      requires_mfa?: boolean;
      mfa_session_id?: string;
    }>('/auth/login', { email, password }),

  register: (email: string, password: string, display_name?: string) =>
    apiPost<{
      id: string;
      email: string;
      display_name: string;
      message: string;
    }>('/auth/register', { email, password, display_name }),

  refresh: (refresh_token: string) =>
    apiPost<{
      access_token: string;
      refresh_token: string;
      token_type: string;
      expires_in: number;
    }>('/auth/refresh', { refresh_token }),

  getProfile: () =>
    apiGet<{
      id: string;
      email: string;
      display_name: string;
      is_active: boolean;
      is_verified: boolean;
      is_admin: boolean;
      created_at: string;
    }>('/auth/me'),
};

export const mfaService = {
  setup: () =>
    apiGet<{
      secret: string;
      qr_code: string;
      uri: string;
    }>('/mfa/setup'),

  enable: (totp_code: string) =>
    apiPost<{ message: string }>('/mfa/enable', { totp_code }),

  verify: (totp_code: string) =>
    apiPost<{ valid: boolean; message: string }>('/mfa/verify', { totp_code }),

  verifySession: (mfa_session_id: string, code: string) =>
    apiPost<{
      access_token: string;
      refresh_token: string;
      token_type: string;
      expires_in: number;
    }>('/auth/mfa/verify', { mfa_session_id, code }),

  recovery: (mfa_session_id: string, recovery_code: string) =>
    apiPost<{
      access_token: string;
      refresh_token: string;
      token_type: string;
      expires_in: number;
    }>('/auth/mfa/recovery', { mfa_session_id, recovery_code }),

  disable: (password: string, totp_code: string) =>
    apiPost<{ message: string }>('/mfa/disable', { password, totp_code }),

  status: () =>
    apiGet<{
      is_enabled: boolean;
      verified_at: string | null;
      recovery_codes_remaining: number;
    }>('/mfa/status'),

  generateRecoveryCodes: () =>
    apiPost<{
      codes: string[];
      generated_at: string;
    }>('/mfa/recovery-codes'),
};

export const subscriptionService = {
  getPlans: () =>
    apiGet<Array<{
      id: string;
      name: string;
      slug: string;
      description: string | null;
      price_cents: number;
      currency: string;
      interval: string | null;
      trial_days: number;
      is_active: boolean;
      sort_order: number;
      features: Record<string, boolean | number | string> | null;
    }>>('/subscriptions/plans'),

  getSubscription: () =>
    apiGet<{
      id: string;
      user_id: string;
      plan: any;
      status: string;
      current_period_start: string | null;
      current_period_end: string | null;
      is_active: boolean;
    } | null>('/subscriptions/current'),

  checkFeature: (feature: string) =>
    apiGet<{ feature_key: string; is_available: boolean; current_plan?: string }>(`/subscriptions/features/${feature}`),

  submitUTR: (plan_slug: string, utr: string, payment_method?: string) =>
    apiPost<{
      id: string;
      status: string;
      plan_slug: string;
      amount_cents: number;
      currency: string;
      utr: string;
      submitted_at: string;
    }>('/payments/submit-utr', { plan_slug, utr, payment_method }),

  getPaymentHistory: () =>
    apiGet<{
      payments: Array<{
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
        verified_at: string | null;
        expires_at: string | null;
      }>;
      total: number;
    }>('/payments/history'),
};
