import { describe, it, expect } from 'vitest';
import { hashPassword, verifyPassword } from '../src/utils/password';

describe('Password Hashing', () => {
  it('should hash a password', async () => {
    const hash = await hashPassword('TestPassword123');
    expect(hash).toBeDefined();
    expect(hash).not.toBe('TestPassword123');
    expect(hash.startsWith('$2a$')).toBe(true);
  });

  it('should verify a correct password', async () => {
    const password = 'MySecureP@ss1';
    const hash = await hashPassword(password);
    const valid = await verifyPassword(password, hash);
    expect(valid).toBe(true);
  });

  it('should reject an incorrect password', async () => {
    const hash = await hashPassword('CorrectPassword1');
    const valid = await verifyPassword('WrongPassword1', hash);
    expect(valid).toBe(false);
  });

  it('should produce different hashes for the same password', async () => {
    const password = 'SamePassword1';
    const hash1 = await hashPassword(password);
    const hash2 = await hashPassword(password);
    expect(hash1).not.toBe(hash2);
  });

  it('should reject empty password verification', async () => {
    const hash = await hashPassword('RealPassword1');
    const valid = await verifyPassword('', hash);
    expect(valid).toBe(false);
  });

  it('should handle very long passwords', async () => {
    const longPassword = 'A1' + 'x'.repeat(100);
    const hash = await hashPassword(longPassword);
    const valid = await verifyPassword(longPassword, hash);
    expect(valid).toBe(true);
  });
});
