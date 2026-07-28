export type UserRole = 'user' | 'admin';

export interface User {
  id: string;
  email: string;
  displayName: string;
  role: UserRole;
  emailVerified: boolean;
  mfaEnabled: boolean;
  mfaMethod: MFAMethod | null;
  subscriptionTier: SubscriptionTier;
  createdAt: string;
  updatedAt: string;
}

export type SubscriptionTier = 'free' | 'pro' | 'enterprise';

export type MFAMethod = 'totp';

export interface AuthTokens {
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
}

export interface LoginRequest {
  email: string;
  password: string;
}

export interface LoginResponse {
  user: User;
  tokens: AuthTokens;
  requiresMFA: boolean;
  mfaSessionId?: string;
}

export interface RegisterRequest {
  email: string;
  password: string;
  displayName: string;
}

export interface RegisterResponse {
  user: User;
  tokens: AuthTokens;
}

export interface VerifyEmailRequest {
  token: string;
}

export interface ForgotPasswordRequest {
  email: string;
}

export interface ResetPasswordRequest {
  token: string;
  password: string;
}

export interface RefreshTokenRequest {
  refreshToken: string;
}

export interface RefreshTokenResponse {
  accessToken: string;
  expiresAt: number;
}

export interface MFASetupRequest {
  password: string;
}

export interface MFASetupResponse {
  secret: string;
  qrCodeUrl: string;
  recoveryCodes: string[];
}

export interface MFAVerifyRequest {
  mfaSessionId: string;
  code: string;
}

export interface MFAEnableRequest {
  code: string;
}

export interface MFADisableRequest {
  password: string;
  code: string;
}

export interface Session {
  id: string;
  userId: string;
  deviceName: string | null;
  ipAddress: string | null;
  lastActiveAt: string;
  createdAt: string;
  isCurrent: boolean;
}

export interface DeviceInfo {
  userAgent?: string;
  ip?: string;
  deviceName?: string;
}
