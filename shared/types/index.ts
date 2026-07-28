export type UserRole = 'user' | 'admin';

export interface UserProfile {
  id: string;
  email: string;
  name: string | null;
  emailVerified: boolean;
  mfaEnabled: boolean;
  createdAt: string;
}

export interface AuthTokens {
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
}

export interface ApiError {
  code: string;
  message: string;
  details?: Record<string, string[]>;
}

export interface ApiResponse<T = unknown> {
  success: boolean;
  data?: T;
  error?: ApiError;
}

export interface SubscriptionInfo {
  status: string;
  plan: string;
  features: string[];
  trialEndsAt: string | null;
  currentPeriodEnd: string | null;
}

export interface MFASetup {
  secret: string;
  qrCode: string;
  recoveryCodes: string[];
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
}

export type ThreatType = 'URL' | 'DOMAIN' | 'IP_ADDRESS' | 'FILE_HASH' | 'EMAIL' | 'PHONE';
export type Severity = 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS' | 'UNKNOWN';
