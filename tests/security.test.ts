import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import {
  encryptField,
  decryptField,
  generateSecureToken,
  generateRecoveryCodes,
  hashRecoveryCode,
  verifyRecoveryCode,
} from '../apps/backend/src/utils/security';

const TEST_KEY = '0123456789abcdef0123456789abcdef';

describe('Field Encryption/Decryption', () => {
  it('encrypts and decrypts a value correctly', () => {
    const plaintext = 'JBSWY3DPEHPK3PXP';
    const encrypted = encryptField(plaintext, TEST_KEY);
    expect(encrypted).not.toBe(plaintext);
    expect(encrypted).toContain(':');

    const decrypted = decryptField(encrypted, TEST_KEY);
    expect(decrypted).toBe(plaintext);
  });

  it('produces different ciphertext for same plaintext (different IV)', () => {
    const plaintext = 'same-value';
    const encrypted1 = encryptField(plaintext, TEST_KEY);
    const encrypted2 = encryptField(plaintext, TEST_KEY);
    expect(encrypted1).not.toBe(encrypted2);
  });

  it('throws on invalid key length', () => {
    expect(() => encryptField('test', 'tooshort')).toThrow('Encryption key must be 32 bytes');
  });

  it('throws on tampered ciphertext', () => {
    const encrypted = encryptField('test', TEST_KEY);
    const tampered = encrypted.slice(0, -1) + '0';
    expect(() => decryptField(tampered, TEST_KEY)).toThrow();
  });

  it('throws on wrong key', () => {
    const encrypted = encryptField('test', TEST_KEY);
    const wrongKey = 'fedcba9876543210fedcba9876543210';
    expect(() => decryptField(encrypted, wrongKey)).toThrow();
  });
});

describe('Secure Token Generation', () => {
  it('generates a token of specified length', () => {
    const token = generateSecureToken(32);
    expect(token.length).toBe(64); // hex encoded, so 2x
  });

  it('generates unique tokens', () => {
    const tokens = new Set(Array.from({ length: 100 }, () => generateSecureToken()));
    expect(tokens.size).toBe(100);
  });
});

describe('Recovery Codes', () => {
  it('generates the requested number of codes', () => {
    const codes = generateRecoveryCodes(10);
    expect(codes).toHaveLength(10);
  });

  it('formats codes with dashes', () => {
    const codes = generateRecoveryCodes(1);
    expect(codes[0]).toMatch(/^[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}$/);
  });

  it('hashes and verifies recovery codes', () => {
    const codes = generateRecoveryCodes(1);
    const code = codes[0]!;
    const hash = hashRecoveryCode(code);
    expect(hash).not.toBe(code);
    expect(verifyRecoveryCode(code, hash)).toBe(true);
    expect(verifyRecoveryCode('wrong-code', hash)).toBe(false);
  });

  it('is case-insensitive when verifying', () => {
    const codes = generateRecoveryCodes(1);
    const code = codes[0]!;
    const hash = hashRecoveryCode(code);
    expect(verifyRecoveryCode(code.toLowerCase(), hash)).toBe(true);
  });
});
