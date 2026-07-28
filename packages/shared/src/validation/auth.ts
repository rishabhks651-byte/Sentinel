import type { LoginRequest, RegisterRequest, ForgotPasswordRequest, ResetPasswordRequest } from '../types/auth.js';

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const PASSWORD_MIN_LENGTH = 12;
const PASSWORD_MAX_LENGTH = 128;
const DISPLAY_NAME_MIN_LENGTH = 2;
const DISPLAY_NAME_MAX_LENGTH = 64;

export interface ValidationResult {
  valid: boolean;
  errors: Record<string, string[]>;
}

function addError(errors: Record<string, string[]>, field: string, message: string): void {
  if (!errors[field]) errors[field] = [];
  errors[field]!.push(message);
}

export function validateEmail(email: string): ValidationResult {
  const errors: Record<string, string[]> = {};
  if (!email || typeof email !== 'string') {
    addError(errors, 'email', 'Email is required');
  } else if (!EMAIL_REGEX.test(email)) {
    addError(errors, 'email', 'Invalid email format');
  } else if (email.length > 255) {
    addError(errors, 'email', 'Email must be under 255 characters');
  }
  return { valid: Object.keys(errors).length === 0, errors };
}

export function validatePassword(password: string): ValidationResult {
  const errors: Record<string, string[]> = {};
  if (!password || typeof password !== 'string') {
    addError(errors, 'password', 'Password is required');
  } else {
    if (password.length < PASSWORD_MIN_LENGTH) {
      addError(errors, 'password', `Password must be at least ${PASSWORD_MIN_LENGTH} characters`);
    }
    if (password.length > PASSWORD_MAX_LENGTH) {
      addError(errors, 'password', `Password must be under ${PASSWORD_MAX_LENGTH} characters`);
    }
    if (!/[A-Z]/.test(password)) {
      addError(errors, 'password', 'Password must contain an uppercase letter');
    }
    if (!/[a-z]/.test(password)) {
      addError(errors, 'password', 'Password must contain a lowercase letter');
    }
    if (!/[0-9]/.test(password)) {
      addError(errors, 'password', 'Password must contain a number');
    }
    if (!/[^A-Za-z0-9]/.test(password)) {
      addError(errors, 'password', 'Password must contain a special character');
    }
  }
  return { valid: Object.keys(errors).length === 0, errors };
}

export function validateDisplayName(name: string): ValidationResult {
  const errors: Record<string, string[]> = {};
  if (!name || typeof name !== 'string') {
    addError(errors, 'displayName', 'Display name is required');
  } else {
    if (name.length < DISPLAY_NAME_MIN_LENGTH) {
      addError(errors, 'displayName', `Display name must be at least ${DISPLAY_NAME_MIN_LENGTH} characters`);
    }
    if (name.length > DISPLAY_NAME_MAX_LENGTH) {
      addError(errors, 'displayName', `Display name must be under ${DISPLAY_NAME_MAX_LENGTH} characters`);
    }
    if (/[<>&"']/.test(name)) {
      addError(errors, 'displayName', 'Display name must not contain HTML special characters');
    }
  }
  return { valid: Object.keys(errors).length === 0, errors };
}

export function validateLoginRequest(req: unknown): { data?: LoginRequest; errors: Record<string, string[]> } {
  const input = req as Record<string, unknown>;
  const emailResult = validateEmail(input?.email as string);
  const passwordResult = validatePassword(input?.password as string);
  const allErrors = { ...emailResult.errors, ...passwordResult.errors };
  if (Object.keys(allErrors).length > 0) {
    return { errors: allErrors };
  }
  return {
    data: {
      email: (input!.email as string).toLowerCase().trim(),
      password: input!.password as string,
    },
  };
}

export function validateRegisterRequest(req: unknown): { data?: RegisterRequest; errors: Record<string, string[]> } {
  const input = req as Record<string, unknown>;
  const emailResult = validateEmail(input?.email as string);
  const passwordResult = validatePassword(input?.password as string);
  const nameResult = validateDisplayName(input?.displayName as string);
  const allErrors = { ...emailResult.errors, ...passwordResult.errors, ...nameResult.errors };
  if (Object.keys(allErrors).length > 0) {
    return { errors: allErrors };
  }
  return {
    data: {
      email: (input!.email as string).toLowerCase().trim(),
      password: input!.password as string,
      displayName: (input!.displayName as string).trim(),
    },
  };
}

export function validateForgotPasswordRequest(req: unknown): { data?: ForgotPasswordRequest; errors: Record<string, string[]> } {
  const input = req as Record<string, unknown>;
  const emailResult = validateEmail(input?.email as string);
  if (!emailResult.valid) {
    return { errors: emailResult.errors };
  }
  return { data: { email: (input!.email as string).toLowerCase().trim() } };
}

export function validateResetPasswordRequest(req: unknown): { data?: ResetPasswordRequest; errors: Record<string, string[]> } {
  const input = req as Record<string, unknown>;
  const passwordResult = validatePassword(input?.password as string);
  if (!passwordResult.valid) {
    return { errors: passwordResult.errors };
  }
  if (!input?.token || typeof input.token !== 'string') {
    return { errors: { token: ['Reset token is required'] } };
  }
  return { data: { token: input.token as string, password: input.password as string } };
}
