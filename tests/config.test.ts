import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { loadConfig, resetConfig } from '../packages/config/src/config';

describe('Configuration Validation', () => {
  const originalEnv = { ...process.env };

  beforeEach(() => {
    resetConfig();
    // Set required env vars
    process.env.DATABASE_URL = 'postgresql://localhost:5432/sentinel';
    process.env.JWT_SECRET = 'a'.repeat(64);
    process.env.JWT_REFRESH_SECRET = 'b'.repeat(64);
    process.env.MFA_SECRET_ENCRYPTION_KEY = '0123456789abcdef0123456789abcdef';
    process.env.SESSION_ENCRYPTION_KEY = '0123456789abcdef0123456789abcdef';
  });

  afterEach(() => {
    process.env = { ...originalEnv };
    resetConfig();
  });

  it('loads config with all required values', () => {
    const config = loadConfig();
    expect(config.port).toBe(3001);
    expect(config.nodeEnv).toBe('development');
    expect(config.auth.jwtSecret).toBe('a'.repeat(64));
    expect(config.database.url).toBe('postgresql://localhost:5432/sentinel');
  });

  it('applies custom port from environment', () => {
    process.env.PORT = '4000';
    const config = loadConfig();
    expect(config.port).toBe(4000);
  });

  it('throws when DATABASE_URL is missing', () => {
    delete process.env.DATABASE_URL;
    expect(() => loadConfig()).toThrow('Missing required environment variable: DATABASE_URL');
  });

  it('throws when JWT_SECRET is missing', () => {
    delete process.env.JWT_SECRET;
    expect(() => loadConfig()).toThrow('Missing required environment variable: JWT_SECRET');
  });

  it('throws when MFA_SECRET_ENCRYPTION_KEY is missing', () => {
    delete process.env.MFA_SECRET_ENCRYPTION_KEY;
    expect(() => loadConfig()).toThrow('Missing required environment variable: MFA_SECRET_ENCRYPTION_KEY');
  });

  it('throws when SESSION_ENCRYPTION_KEY is missing', () => {
    delete process.env.SESSION_ENCRYPTION_KEY;
    expect(() => loadConfig()).toThrow('Missing required environment variable: SESSION_ENCRYPTION_KEY');
  });

  it('uses defaults for optional values', () => {
    const config = loadConfig();
    expect(config.rateLimiting.maxRequests).toBe(100);
    expect(config.auth.jwtExpiresIn).toBe('15m');
    expect(config.logging.level).toBe('info');
  });

  it('parses boolean COOKIE_SECURE correctly', () => {
    process.env.COOKIE_SECURE = 'false';
    const config = loadConfig();
    expect(config.session.cookieSecure).toBe(false);
  });

  it('accepts stripe config as optional', () => {
    const config = loadConfig();
    expect(config.stripe.secretKey).toBe('');
    expect(config.stripe.webhookSecret).toBe('');
  });
});
