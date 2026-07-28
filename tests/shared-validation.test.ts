import { describe, it, expect } from 'vitest';
import {
  validateEmail,
  validatePassword,
  validateLoginRequest,
  validateRegisterRequest,
} from '../packages/shared/src/validation/auth';

describe('Email Validation', () => {
  it('accepts valid email', () => {
    const result = validateEmail('test@example.com');
    expect(result.valid).toBe(true);
    expect(Object.keys(result.errors)).toHaveLength(0);
  });

  it('rejects empty email', () => {
    const result = validateEmail('');
    expect(result.valid).toBe(false);
    expect(result.errors.email).toBeDefined();
  });

  it('rejects invalid email format', () => {
    const result = validateEmail('not-an-email');
    expect(result.valid).toBe(false);
    expect(result.errors.email).toBeDefined();
  });

  it('rejects email without domain', () => {
    const result = validateEmail('test@');
    expect(result.valid).toBe(false);
  });
});

describe('Password Validation', () => {
  it('accepts strong password', () => {
    const result = validatePassword('ValidP@ssw0rd123!');
    expect(result.valid).toBe(true);
  });

  it('rejects short password', () => {
    const result = validatePassword('Short1@');
    expect(result.valid).toBe(false);
    expect(result.errors.password).toBeDefined();
  });

  it('rejects password without uppercase', () => {
    const result = validatePassword('lowercaseonly1@');
    expect(result.valid).toBe(false);
    expect(result.errors.password).toContain('Password must contain an uppercase letter');
  });

  it('rejects password without lowercase', () => {
    const result = validatePassword('UPPERCASE123!');
    expect(result.valid).toBe(false);
    expect(result.errors.password).toContain('Password must contain a lowercase letter');
  });

  it('rejects password without number', () => {
    const result = validatePassword('NoNumbersHere!@');
    expect(result.valid).toBe(false);
    expect(result.errors.password).toContain('Password must contain a number');
  });

  it('rejects password without special character', () => {
    const result = validatePassword('NoSpecialChars123');
    expect(result.valid).toBe(false);
    expect(result.errors.password).toContain('Password must contain a special character');
  });

  it('rejects empty password', () => {
    const result = validatePassword('');
    expect(result.valid).toBe(false);
  });
});

describe('Login Request Validation', () => {
  it('accepts valid login request', () => {
    const result = validateLoginRequest({ email: 'test@example.com', password: 'ValidP@ssw0rd123!' });
    expect(result.data).toBeDefined();
    expect(result.data!.email).toBe('test@example.com');
    expect(Object.keys(result.errors)).toHaveLength(0);
  });

  it('normalizes email to lowercase', () => {
    const result = validateLoginRequest({ email: 'Test@Example.Com', password: 'ValidP@ssw0rd123!' });
    expect(result.data!.email).toBe('test@example.com');
  });

  it('rejects login with invalid email', () => {
    const result = validateLoginRequest({ email: 'invalid', password: 'ValidP@ssw0rd123!' });
    expect(result.data).toBeUndefined();
    expect(result.errors.email).toBeDefined();
  });

  it('rejects login with weak password', () => {
    const result = validateLoginRequest({ email: 'test@example.com', password: 'weak' });
    expect(result.data).toBeUndefined();
    expect(result.errors.password).toBeDefined();
  });
});

describe('Register Request Validation', () => {
  it('accepts valid registration', () => {
    const result = validateRegisterRequest({
      email: 'test@example.com',
      password: 'ValidP@ssw0rd123!',
      displayName: 'Test User',
    });
    expect(result.data).toBeDefined();
    expect(result.data!.displayName).toBe('Test User');
  });

  it('rejects registration with HTML in display name', () => {
    const result = validateRegisterRequest({
      email: 'test@example.com',
      password: 'ValidP@ssw0rd123!',
      displayName: '<script>alert("xss")</script>',
    });
    expect(result.data).toBeUndefined();
    expect(result.errors.displayName).toBeDefined();
  });
});
