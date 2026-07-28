import { api } from './api'
import type {
  AuthTokens,
  LoginRequest,
  LoginResponse,
  MFAStatus,
  RegisterRequest,
  Session,
  User,
} from '@/types/auth'

export async function login(data: LoginRequest): Promise<LoginResponse> {
  const response = await api.post<LoginResponse>('/auth/login', data)
  return response.data
}

export async function register(data: RegisterRequest): Promise<{ id: string; email: string; display_name: string; message: string }> {
  const response = await api.post('/auth/register', data)
  return response.data
}

export async function refreshToken(refresh_token: string): Promise<AuthTokens> {
  const response = await api.post<AuthTokens>('/auth/refresh', { refresh_token })
  return response.data
}

export async function getMe(): Promise<User> {
  const response = await api.get<User>('/auth/me')
  return response.data
}

export async function logout(): Promise<void> {
  await api.post('/auth/logout')
}

export async function getSessions(): Promise<Session[]> {
  const response = await api.get<Session[]>('/auth/sessions')
  return response.data
}

export async function revokeSession(sessionId: string): Promise<void> {
  await api.post(`/auth/sessions/${sessionId}/revoke`)
}

export async function getMFAStatus(): Promise<MFAStatus> {
  const response = await api.get<MFAStatus>('/mfa/status')
  return response.data
}

export async function setupMFA(): Promise<{ secret: string; qr_code_svg: string; uri: string }> {
  const response = await api.get('/mfa/setup')
  return response.data
}

export async function enableMFA(totp_code: string): Promise<void> {
  await api.post('/mfa/enable', { totp_code })
}

export async function verifyMFA(totp_code: string): Promise<{ valid: boolean }> {
  const response = await api.post('/mfa/verify', { totp_code })
  return response.data
}

export async function disableMFA(password: string, totp_code: string): Promise<void> {
  await api.post('/mfa/disable', { password, totp_code })
}

export async function generateRecoveryCodes(): Promise<{ codes: string[]; generated_at: string }> {
  const response = await api.post('/mfa/recovery-codes')
  return response.data
}

export async function verifyMFASession(sessionId: string, code: string): Promise<AuthTokens> {
  const response = await api.post<AuthTokens>('/auth/mfa/verify', {
    mfa_session_id: sessionId,
    code,
  })
  return response.data
}
