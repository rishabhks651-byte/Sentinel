import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest';

describe('Encryption Utility', () => {
  beforeAll(() => {
    vi.stubEnv('DATABASE_URL', 'postgresql://localhost/test');
    vi.stubEnv('JWT_SECRET', 'a'.repeat(32));
    vi.stubEnv('JWT_REFRESH_SECRET', 'b'.repeat(32));
    vi.stubEnv('SESSION_SECRET', 'c'.repeat(32));
    vi.stubEnv('ENCRYPTION_KEY', 'a'.repeat(64));
  });

  beforeEach(async () => {
    const env = await import('../src/config/env');
    env.resetEnv();
  });

  it('should encrypt and decrypt data', async () => {
    const { encrypt, decrypt } = await import('../src/utils/encryption');
    const data = 'MySensitiveData123!';
    const encrypted = encrypt(data);
    expect(encrypted).not.toBe(data);
    expect(encrypted.includes(':')).toBe(true);

    const decrypted = decrypt(encrypted);
    expect(decrypted).toBe(data);
  });

  it('should produce different ciphertexts for same input', async () => {
    const { encrypt, decrypt } = await import('../src/utils/encryption');
    const data = 'SameData';
    const enc1 = encrypt(data);
    const enc2 = encrypt(data);
    expect(enc1).not.toBe(enc2);
    expect(decrypt(enc1)).toBe(data);
    expect(decrypt(enc2)).toBe(data);
  });

  it('should fail on corrupted ciphertext', async () => {
    const { encrypt, decrypt } = await import('../src/utils/encryption');
    const encrypted = encrypt('TestData');
    const corrupted = encrypted.substring(0, encrypted.length - 4) + 'dead';
    expect(() => decrypt(corrupted)).toThrow();
  });

  it('should handle special characters', async () => {
    const { encrypt, decrypt } = await import('../src/utils/encryption');
    const data = '!@#$%^&*()_+{}[]|\\:;"\'<>,.?/~`你好';
    const encrypted = encrypt(data);
    const decrypted = decrypt(encrypted);
    expect(decrypted).toBe(data);
  });
});
