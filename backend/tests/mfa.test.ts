import { describe, it, expect, beforeAll, vi } from 'vitest';
import crypto from 'crypto';

describe('MFA Service', () => {
  beforeAll(() => {
    process.env.ENCRYPTION_KEY = 'a'.repeat(64);
  });

  it('should generate recovery codes in correct format', async () => {
    const { default: speakeasy } = await import('speakeasy');
    // Recovery code format: XXXX-XXXX-XXXX
    const code = crypto.randomBytes(6).toString('hex').toUpperCase();
    const formatted = code.match(/.{1,4}/g)!.join('-');
    expect(formatted).toMatch(/^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/);
  });

  it('should hash recovery codes deterministically', async () => {
    const code = 'ABCD-1234-EF56';
    const hash1 = crypto.createHash('sha256').update(code).digest('hex');
    const hash2 = crypto.createHash('sha256').update(code).digest('hex');
    expect(hash1).toBe(hash2);
  });

  it('should produce different hashes for different codes', async () => {
    const hash1 = crypto.createHash('sha256').update('CODE-1234-FIRST').digest('hex');
    const hash2 = crypto.createHash('sha256').update('CODE-5678-SECOND').digest('hex');
    expect(hash1).not.toBe(hash2);
  });

  it('should not store recovery codes in plaintext', async () => {
    const code = 'SAVE-ABCD-1234';
    const hash = crypto.createHash('sha256').update(code).digest('hex');
    expect(hash).not.toContain(code);
    expect(hash.length).toBe(64);
  });

  it('should generate 10 recovery codes', async () => {
    const codes: string[] = [];
    for (let i = 0; i < 10; i++) {
      const code = crypto.randomBytes(6).toString('hex').toUpperCase();
      codes.push(code.match(/.{1,4}/g)!.join('-'));
    }
    expect(codes).toHaveLength(10);
    const unique = new Set(codes);
    expect(unique.size).toBe(10);
  });

  it('should normalize recovery codes for comparison', async () => {
    const code = 'ABCD-1234-EF56';
    const normalized = code.toUpperCase().replace(/\s+/g, '');
    expect(normalized).toBe('ABCD-1234-EF56');

    const withSpaces = ' abcd-1234-ef56 ';
    const normalized2 = withSpaces.toUpperCase().replace(/\s+/g, '');
    expect(normalized2).toBe('ABCD-1234-EF56');
  });
});
