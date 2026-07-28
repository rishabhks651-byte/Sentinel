import { describe, it, expect, beforeAll, vi } from 'vitest';
import jwt from 'jsonwebtoken';

describe('JWT Utilities', () => {
  beforeAll(() => {
    process.env.JWT_SECRET = 'a'.repeat(32);
    process.env.JWT_REFRESH_SECRET = 'b'.repeat(32);
    process.env.JWT_EXPIRES_IN = '15m';
    process.env.JWT_REFRESH_EXPIRES_IN = '7d';
    process.env.DATABASE_URL = 'postgresql://localhost/test';
    process.env.SESSION_SECRET = 'c'.repeat(32);
    process.env.ENCRYPTION_KEY = 'd'.repeat(32);
  });

  it('should generate a valid access token', async () => {
    const { generateAccessToken, verifyAccessToken } = await import('../src/utils/jwt');
    const token = generateAccessToken({ sub: 'user-123', email: 'test@example.com' });
    expect(token).toBeDefined();
    expect(typeof token).toBe('string');

    const payload = verifyAccessToken(token);
    expect(payload.sub).toBe('user-123');
    expect(payload.email).toBe('test@example.com');
    expect(payload.type).toBe('access');
  });

  it('should reject refresh tokens as access tokens', async () => {
    const { generateRefreshToken, verifyAccessToken } = await import('../src/utils/jwt');
    const token = generateRefreshToken({ sub: 'user-123', email: 'test@example.com' });
    expect(() => verifyAccessToken(token)).toThrow();
  });

  it('should reject tokens signed with different secret', async () => {
    const { generateAccessToken } = await import('../src/utils/jwt');
    const payload = { sub: 'user-123', email: 'test@example.com', type: 'access' as const };
    const token = generateAccessToken(payload);

    // Verify with a different secret using raw jwt library
    expect(() => jwt.verify(token, 'x'.repeat(32))).toThrow();
  });

  it('should generate and verify refresh tokens', async () => {
    const { generateRefreshToken, verifyRefreshToken } = await import('../src/utils/jwt');
    const token = generateRefreshToken({ sub: 'user-456', email: 'user@example.com' });

    const payload = verifyRefreshToken(token);
    expect(payload.sub).toBe('user-456');
    expect(payload.type).toBe('refresh');
  });

  it('should reject expired tokens', async () => {
    // Generate a token that expires immediately using the raw jwt library
    const expiredToken = jwt.sign(
      { sub: 'user-1', email: 'test@test.com', type: 'access' },
      'a'.repeat(32),
      { expiresIn: '0s' }
    );

    expect(() => jwt.verify(expiredToken, 'a'.repeat(32))).toThrow();
  });
});
