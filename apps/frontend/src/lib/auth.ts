import { api } from './api';

export interface AuthUser {
  id: string;
  email: string;
  displayName: string;
  role: string;
  emailVerified: boolean;
  mfaEnabled: boolean;
  mfaMethod: string | null;
  subscriptionTier: string;
  createdAt: string;
  updatedAt: string;
}

export interface LoginResult {
  user: AuthUser;
  tokens: {
    accessToken: string;
    refreshToken: string;
    expiresAt: number;
  };
  requiresMFA: boolean;
  mfaSessionId?: string;
}

export async function login(email: string, password: string): Promise<LoginResult> {
  const result = await api.post<LoginResult>('/auth/login', { email, password });
  if (!result.requiresMFA && result.tokens) {
    api.setTokens(result.tokens.accessToken, result.tokens.refreshToken, result.tokens.expiresAt);
  }
  return result;
}

export async function register(email: string, password: string, displayName: string): Promise<LoginResult> {
  const result = await api.post<LoginResult>('/auth/register', { email, password, displayName });
  if (result.tokens) {
    api.setTokens(result.tokens.accessToken, result.tokens.refreshToken, result.tokens.expiresAt);
  }
  return result;
}

export async function verifyMFA(userId: string, code: string, email: string, role: string): Promise<{ accessToken: string }> {
  const result = await api.post<{ accessToken: string }>('/mfa/verify', { userId, code, email, role });
  localStorage.setItem('accessToken', result.accessToken);
  return result;
}

export async function getCurrentUser(): Promise<AuthUser> {
  const result = await api.get<{ user: AuthUser }>('/auth/me');
  return result.user;
}

export async function logout(sessionId?: string): Promise<void> {
  try {
    await api.post('/auth/logout', { sessionId });
  } catch {
    // Ignore logout errors
  }
  api.clearAuth();
}

export async function setupMFA(password: string): Promise<{ secret: string; qrCodeUrl: string; recoveryCodes: string[] }> {
  return api.post<{ secret: string; qrCodeUrl: string; recoveryCodes: string[] }>('/mfa/setup', { password });
}

export async function enableMFA(code: string): Promise<void> {
  await api.post('/mfa/enable', { code });
}

export async function disableMFA(password: string, code: string): Promise<void> {
  await api.post('/mfa/disable', { password, code });
}
