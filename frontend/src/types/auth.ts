export interface User {
  id: string
  email: string
  display_name: string
  is_active: boolean
  is_verified: boolean
  is_admin: boolean
  subscription_tier?: string
  created_at: string
}

export interface AuthTokens {
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
}

export interface LoginResponse extends AuthTokens {
  requires_mfa?: boolean
  mfa_session_id?: string
}

export interface LoginRequest {
  email: string
  password: string
}

export interface RegisterRequest {
  email: string
  password: string
  display_name: string
}

export interface MFASessionVerifyRequest {
  mfa_session_id: string
  code: string
}

export interface MFARecoveryCodeRequest {
  mfa_session_id: string
  recovery_code: string
}

export interface MFAStatus {
  is_enabled: boolean
  verified_at: string | null
  recovery_codes_remaining: number
}

export interface Session {
  id: string
  device_name: string | null
  device_type: string | null
  ip_address: string | null
  is_active: boolean
  last_used_at: string
  created_at: string
}
