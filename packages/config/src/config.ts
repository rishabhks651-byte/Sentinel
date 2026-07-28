export interface SentinelConfig {
  nodeEnv: 'development' | 'production' | 'test';
  port: number;
  host: string;

  database: {
    url: string;
  };

  auth: {
    jwtSecret: string;
    jwtRefreshSecret: string;
    jwtExpiresIn: string;
    jwtRefreshExpiresIn: string;
    passwordResetExpiresIn: string;
    emailVerificationExpiresIn: string;
  };

  mfa: {
    secretEncryptionKey: string;
  };

  rateLimiting: {
    windowMs: number;
    maxRequests: number;
    authWindowMs: number;
    authMaxRequests: number;
  };

  email: {
    host: string;
    port: number;
    user: string;
    pass: string;
    from: string;
  };

  frontend: {
    url: string;
  };

  stripe: {
    secretKey: string;
    webhookSecret: string;
    freePriceId: string;
    proMonthlyPriceId: string;
    proYearlyPriceId: string;
  };

  logging: {
    level: string;
  };

  session: {
    encryptionKey: string;
    cookieSecure: boolean;
    cookieSameSite: 'strict' | 'lax' | 'none';
  };
}

function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value;
}

function optionalEnv(name: string, defaultValue: string): string {
  return process.env[name] ?? defaultValue;
}

export function loadConfig(): SentinelConfig {
  return {
    nodeEnv: (process.env.NODE_ENV as SentinelConfig['nodeEnv']) ?? 'development',
    port: parseInt(optionalEnv('PORT', '3001'), 10),
    host: optionalEnv('HOST', '0.0.0.0'),

    database: {
      url: requireEnv('DATABASE_URL'),
    },

    auth: {
      jwtSecret: requireEnv('JWT_SECRET'),
      jwtRefreshSecret: requireEnv('JWT_REFRESH_SECRET'),
      jwtExpiresIn: optionalEnv('JWT_EXPIRES_IN', '15m'),
      jwtRefreshExpiresIn: optionalEnv('JWT_REFRESH_EXPIRES_IN', '7d'),
      passwordResetExpiresIn: optionalEnv('PASSWORD_RESET_EXPIRES_IN', '1h'),
      emailVerificationExpiresIn: optionalEnv('EMAIL_VERIFICATION_EXPIRES_IN', '24h'),
    },

    mfa: {
      secretEncryptionKey: requireEnv('MFA_SECRET_ENCRYPTION_KEY'),
    },

    rateLimiting: {
      windowMs: parseInt(optionalEnv('RATE_LIMIT_WINDOW_MS', '900000'), 10),
      maxRequests: parseInt(optionalEnv('RATE_LIMIT_MAX_REQUESTS', '100'), 10),
      authWindowMs: parseInt(optionalEnv('RATE_LIMIT_AUTH_WINDOW_MS', '900000'), 10),
      authMaxRequests: parseInt(optionalEnv('RATE_LIMIT_AUTH_MAX_REQUESTS', '10'), 10),
    },

    email: {
      host: optionalEnv('SMTP_HOST', ''),
      port: parseInt(optionalEnv('SMTP_PORT', '587'), 10),
      user: optionalEnv('SMTP_USER', ''),
      pass: optionalEnv('SMTP_PASS', ''),
      from: optionalEnv('SMTP_FROM', 'noreply@sentinel.security'),
    },

    frontend: {
      url: optionalEnv('FRONTEND_URL', 'http://localhost:5173'),
    },

    stripe: {
      secretKey: optionalEnv('STRIPE_SECRET_KEY', ''),
      webhookSecret: optionalEnv('STRIPE_WEBHOOK_SECRET', ''),
      freePriceId: optionalEnv('STRIPE_FREE_PRICE_ID', ''),
      proMonthlyPriceId: optionalEnv('STRIPE_PRO_MONTHLY_PRICE_ID', ''),
      proYearlyPriceId: optionalEnv('STRIPE_PRO_YEARLY_PRICE_ID', ''),
    },

    logging: {
      level: optionalEnv('LOG_LEVEL', 'info'),
    },

    session: {
      encryptionKey: requireEnv('SESSION_ENCRYPTION_KEY'),
      cookieSecure: optionalEnv('COOKIE_SECURE', 'true') === 'true',
      cookieSameSite: (optionalEnv('COOKIE_SAME_SITE', 'lax') as SentinelConfig['session']['cookieSameSite']),
    },
  };
}

let _config: SentinelConfig | null = null;

export function getConfig(): SentinelConfig {
  if (!_config) {
    _config = loadConfig();
  }
  return _config;
}

export function resetConfig(): void {
  _config = null;
}
