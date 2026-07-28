import speakeasy from 'speakeasy';
import { eq, and, isNull } from 'drizzle-orm';
import bcrypt from 'bcrypt';
import { getConfig } from '@sentinel/config';
import { getDb } from '../db/index.js';
import { users, mfaRecoveryCodes } from '../db/schema.js';
import { encryptField, decryptField, generateRecoveryCodes, hashRecoveryCode } from '../utils/security.js';
import { createModuleLogger } from '../utils/logger.js';
import { AppError, UnauthorizedError, ConflictError, NotFoundError } from '../utils/errors.js';
import { logSecurityEvent } from './audit.js';
import { ErrorCodes } from '@sentinel/shared';

const log = createModuleLogger('mfa-service');

export async function setupMFA(userId: string): Promise<{ secret: string; qrCodeUrl: string; recoveryCodes: string[] }> {
  const db = getDb();
  const [user] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
  if (!user) throw new NotFoundError('User not found');
  if (user.mfaEnabled) throw new ConflictError('MFA is already enabled');

  const secret = speakeasy.generateSecret({
    name: `Sentinel:${user.email}`,
    issuer: 'Sentinel',
  });

  const config = getConfig();
  const encryptedSecret = encryptField(secret.base32!, config.mfa.secretEncryptionKey);

  await db.update(users).set({
    mfaSecretEncrypted: encryptedSecret,
    mfaMethod: 'totp',
    updatedAt: new Date(),
  }).where(eq(users.id, userId));

  const recoveryCodes = generateRecoveryCodes(8);
  for (const code of recoveryCodes) {
    const codeHash = hashRecoveryCode(code);
    await db.insert(mfaRecoveryCodes).values({ userId, codeHash });
  }

  await logSecurityEvent({ userId, eventType: 'mfa_setup_initiated', severity: 'info' });

  return {
    secret: secret.base32!,
    qrCodeUrl: secret.otpauth_url!,
    recoveryCodes,
  };
}

export async function verifyAndEnableMFA(userId: string, code: string): Promise<void> {
  const db = getDb();
  const [user] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
  if (!user) throw new NotFoundError('User not found');
  if (!user.mfaSecretEncrypted) throw new AppError(400, ErrorCodes.MFA_NOT_ENABLED, 'MFA setup not initiated');
  if (user.mfaEnabled) throw new ConflictError('MFA is already enabled');

  const config = getConfig();
  const decryptedSecret = decryptField(user.mfaSecretEncrypted, config.mfa.secretEncryptionKey);

  const verified = speakeasy.totp.verify({
    secret: decryptedSecret,
    encoding: 'base32',
    token: code,
    window: 1,
  });

  if (!verified) {
    throw new AppError(400, ErrorCodes.MFA_INVALID_CODE, 'Invalid verification code');
  }

  await db.update(users).set({
    mfaEnabled: true,
    updatedAt: new Date(),
  }).where(eq(users.id, userId));

  await logSecurityEvent({ userId, eventType: 'mfa_enabled', severity: 'info' });
}

export async function verifyMFACode(userId: string, code: string): Promise<boolean> {
  const db = getDb();
  const [user] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
  if (!user || !user.mfaEnabled || !user.mfaSecretEncrypted) return false;

  const config = getConfig();
  const decryptedSecret = decryptField(user.mfaSecretEncrypted, config.mfa.secretEncryptionKey);

  return speakeasy.totp.verify({
    secret: decryptedSecret,
    encoding: 'base32',
    token: code,
    window: 1,
  });
}

export async function verifyRecoveryCode(userId: string, code: string): Promise<boolean> {
  const db = getDb();
  const storedCodes = await db.select().from(mfaRecoveryCodes).where(
    and(eq(mfaRecoveryCodes.userId, userId), isNull(mfaRecoveryCodes.usedAt)),
  );

  const normalizedCode = code.trim().toUpperCase();
  for (const stored of storedCodes) {
    const codeHash = hashRecoveryCode(normalizedCode);
    if (stored.codeHash === codeHash) {
      await db.update(mfaRecoveryCodes).set({ usedAt: new Date() }).where(eq(mfaRecoveryCodes.id, stored.id));
      await logSecurityEvent({ userId, eventType: 'mfa_recovery_code_used', severity: 'warning' });
      return true;
    }
  }

  return false;
}

export async function disableMFA(userId: string, password: string, code: string): Promise<void> {
  const db = getDb();
  const [user] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
  if (!user) throw new NotFoundError('User not found');
  if (!user.mfaEnabled) throw new AppError(400, ErrorCodes.MFA_NOT_ENABLED, 'MFA is not enabled');

  const validPassword = await bcrypt.compare(password, user.passwordHash);
  if (!validPassword) throw new UnauthorizedError('Invalid password');

  const validCode = await verifyMFACode(userId, code);
  if (!validCode) throw new AppError(400, ErrorCodes.MFA_INVALID_CODE, 'Invalid MFA code');

  await db.update(users).set({
    mfaEnabled: false,
    mfaMethod: null,
    mfaSecretEncrypted: null,
    updatedAt: new Date(),
  }).where(eq(users.id, userId));

  await db.delete(mfaRecoveryCodes).where(eq(mfaRecoveryCodes.userId, userId));

  await logSecurityEvent({ userId, eventType: 'mfa_disabled', severity: 'warning' });
}
