import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import { v4 as uuidv4 } from 'uuid';
import { eq, and, gte, isNull } from 'drizzle-orm';
import { getConfig } from '@sentinel/config';
import { getDb } from '../db/index.js';
import { users, sessions, passwordResetTokens, emailVerificationTokens, subscriptions } from '../db/schema.js';
import { generateSecureToken } from '../utils/security.js';
import { createModuleLogger } from '../utils/logger.js';
import { UnauthorizedError, ConflictError, NotFoundError, ForbiddenError } from '../utils/errors.js';
import { logSecurityEvent, logAuditAction } from './audit.js';
import type { AuthUser } from '../middleware/auth.js';
import type { AuthTokens, User, DeviceInfo } from '@sentinel/shared';

const log = createModuleLogger('auth-service');

const SALT_ROUNDS = 12;

function toUser(row: typeof users.$inferSelect): User {
  return {
    id: row.id,
    email: row.email,
    displayName: row.displayName,
    role: row.role as User['role'],
    emailVerified: row.emailVerified,
    mfaEnabled: row.mfaEnabled,
    mfaMethod: row.mfaMethod as User['mfaMethod'],
    subscriptionTier: 'free',
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

function generateTokens(userId: string, email: string, role: string, mfaVerified: boolean): AuthTokens {
  const config = getConfig();
  const now = Math.floor(Date.now() / 1000);

  const accessToken = jwt.sign(
    { sub: userId, email, role, mfaVerified },
    config.auth.jwtSecret,
    { expiresIn: config.auth.jwtExpiresIn },
  );

  const refreshToken = generateSecureToken(64);
  const expiresAt = now + parseDuration(config.auth.jwtExpiresIn);

  return { accessToken, refreshToken, expiresAt: expiresAt * 1000 };
}

function parseDuration(duration: string): number {
  const match = duration.match(/^(\d+)([smhd])$/);
  if (!match) return 900;
  const value = parseInt(match[1]!, 10);
  switch (match[2]) {
    case 's': return value;
    case 'm': return value * 60;
    case 'h': return value * 3600;
    case 'd': return value * 86400;
    default: return value;
  }
}

async function hashRefreshToken(token: string): Promise<string> {
  return bcrypt.hash(token, 10);
}

async function verifyRefreshToken(token: string, hash: string): Promise<boolean> {
  return bcrypt.compare(token, hash);
}

async function checkAccountLocked(userId: string): Promise<boolean> {
  const db = getDb();
  const [user] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
  if (!user) return false;
  if (user.accountLocked) {
    if (user.lockUntil && user.lockUntil > new Date()) return true;
    if (user.lockUntil && user.lockUntil <= new Date()) {
      await db.update(users).set({ accountLocked: false, lockUntil: null, failedLoginAttempts: 0 }).where(eq(users.id, userId));
      return false;
    }
    return true;
  }
  return false;
}

async function incrementFailedAttempts(userId: string): Promise<void> {
  const db = getDb();
  const [user] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
  if (!user) return;

  const attempts = user.failedLoginAttempts + 1;
  const MAX_ATTEMPTS = 10;

  if (attempts >= MAX_ATTEMPTS) {
    const lockDuration = 15 * 60 * 1000;
    await db.update(users).set({
      failedLoginAttempts: attempts,
      accountLocked: true,
      lockUntil: new Date(Date.now() + lockDuration),
    }).where(eq(users.id, userId));

    await logSecurityEvent({
      userId, eventType: 'account_locked', severity: 'critical',
      metadata: { reason: 'excessive_failed_logins', attempts },
    });
  } else {
    await db.update(users).set({ failedLoginAttempts: attempts }).where(eq(users.id, userId));
  }
}

export async function registerUser(email: string, password: string, displayName: string, deviceInfo?: DeviceInfo): Promise<{ user: User; tokens: AuthTokens }> {
  const db = getDb();

  const existing = await db.select().from(users).where(eq(users.email, email)).limit(1);
  if (existing.length > 0) {
    throw new ConflictError('An account with this email already exists');
  }

  const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);
  const userId = uuidv4();

  await db.insert(users).values({
    id: userId,
    email,
    displayName,
    passwordHash,
    role: 'user',
  });

  await db.insert(subscriptions).values({
    userId,
    planId: 'free',
    status: 'active',
  });

  const tokens = generateTokens(userId, email, 'user', true);
  const refreshTokenHash = await hashRefreshToken(tokens.refreshToken);
  const config = getConfig();

  await db.insert(sessions).values({
    userId,
    refreshTokenHash,
    deviceName: deviceInfo?.deviceName ?? null,
    ipAddress: deviceInfo?.ip ?? null,
    userAgent: deviceInfo?.userAgent ?? null,
    expiresAt: new Date(Date.now() + parseDuration(config.auth.jwtRefreshExpiresIn) * 1000),
  });

  await logSecurityEvent({ userId, eventType: 'user_registered', severity: 'info', ipAddress: deviceInfo?.ip, userAgent: deviceInfo?.userAgent });
  await logAuditAction({ userId, action: 'user.registered', details: { email } });

  const user = await db.select().from(users).where(eq(users.id, userId)).limit(1);
  return { user: toUser(user[0]!), tokens };
}

export async function loginUser(email: string, password: string, deviceInfo?: DeviceInfo): Promise<{ user: User; tokens: AuthTokens; requiresMFA: boolean; mfaSessionId?: string }> {
  const db = getDb();

  const [user] = await db.select().from(users).where(eq(users.email, email)).limit(1);
  if (!user) {
    throw new UnauthorizedError('Invalid email or password');
  }

  const isLocked = await checkAccountLocked(user.id);
  if (isLocked) {
    throw new ForbiddenError('Account is temporarily locked due to multiple failed login attempts. Please try again later.');
  }

  const validPassword = await bcrypt.compare(password, user.passwordHash);
  if (!validPassword) {
    await incrementFailedAttempts(user.id);
    await logSecurityEvent({ userId: user.id, eventType: 'login_failed', severity: 'warning', ipAddress: deviceInfo?.ip, userAgent: deviceInfo?.userAgent });
    throw new UnauthorizedError('Invalid email or password');
  }

  await db.update(users).set({ failedLoginAttempts: 0 }).where(eq(users.id, user.id));

  if (user.mfaEnabled) {
    const mfaSessionId = uuidv4();
    await logSecurityEvent({ userId: user.id, eventType: 'mfa_challenge_initiated', severity: 'info', ipAddress: deviceInfo?.ip });

    return {
      user: toUser(user),
      tokens: null as unknown as AuthTokens,
      requiresMFA: true,
      mfaSessionId,
    };
  }

  const tokens = generateTokens(user.id, user.email, user.role, true);
  const refreshTokenHash = await hashRefreshToken(tokens.refreshToken);
  const config = getConfig();

  await db.insert(sessions).values({
    userId: user.id,
    refreshTokenHash,
    deviceName: deviceInfo?.deviceName ?? null,
    ipAddress: deviceInfo?.ip ?? null,
    userAgent: deviceInfo?.userAgent ?? null,
    expiresAt: new Date(Date.now() + parseDuration(config.auth.jwtRefreshExpiresIn) * 1000),
  });

  await logSecurityEvent({ userId: user.id, eventType: 'login_success', severity: 'info', ipAddress: deviceInfo?.ip, userAgent: deviceInfo?.userAgent });
  await logAuditAction({ userId: user.id, action: 'user.login', details: { mfa: false }, ipAddress: deviceInfo?.ip });

  return { user: toUser(user), tokens, requiresMFA: false };
}

export async function refreshTokens(refreshToken: string): Promise<AuthTokens> {
  const db = getDb();
  const config = getConfig();

  const allSessions = await db.select().from(sessions).where(and(eq(sessions.isRevoked, false), gte(sessions.expiresAt, new Date())));

  for (const session of allSessions) {
    const valid = await verifyRefreshToken(refreshToken, session.refreshTokenHash);
    if (valid) {
      const [user] = await db.select().from(users).where(eq(users.id, session.userId)).limit(1);
      if (!user) throw new UnauthorizedError('User not found');

      const tokens = generateTokens(user.id, user.email, user.role, true);

      const newRefreshTokenHash = await hashRefreshToken(tokens.refreshToken);
      await db.update(sessions).set({ refreshTokenHash: newRefreshTokenHash, lastActiveAt: new Date() }).where(eq(sessions.id, session.id));

      return tokens;
    }
  }

  throw new UnauthorizedError('Invalid or expired refresh token');
}

export async function revokeSession(sessionId: string, userId: string): Promise<void> {
  const db = getDb();
  await db.update(sessions).set({ isRevoked: true }).where(and(eq(sessions.id, sessionId), eq(sessions.userId, userId)));
  await logAuditAction({ userId, action: 'session.revoked', resource: 'session', resourceId: sessionId });
}

export async function revokeAllSessions(userId: string): Promise<void> {
  const db = getDb();
  await db.update(sessions).set({ isRevoked: true }).where(eq(sessions.userId, userId));
  await logSecurityEvent({ userId, eventType: 'all_sessions_revoked', severity: 'warning' });
  await logAuditAction({ userId, action: 'session.revoke_all' });
}

export async function getUserSessions(userId: string, currentSessionId?: string) {
  const db = getDb();
  const userSessions = await db.select().from(sessions).where(eq(sessions.userId, userId)).orderBy(sessions.createdAt);
  return userSessions.map((s) => ({
    id: s.id,
    userId: s.userId,
    deviceName: s.deviceName,
    ipAddress: s.ipAddress,
    lastActiveAt: s.lastActiveAt.toISOString(),
    createdAt: s.createdAt.toISOString(),
    isCurrent: s.id === currentSessionId,
  }));
}

export async function getUserById(userId: string): Promise<User | null> {
  const db = getDb();
  const [user] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
  if (!user) return null;
  return toUser(user);
}

export async function changePassword(userId: string, currentPassword: string, newPassword: string): Promise<void> {
  const db = getDb();
  const [user] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
  if (!user) throw new NotFoundError('User not found');

  const valid = await bcrypt.compare(currentPassword, user.passwordHash);
  if (!valid) throw new UnauthorizedError('Current password is incorrect');

  const passwordHash = await bcrypt.hash(newPassword, SALT_ROUNDS);
  await db.update(users).set({ passwordHash, updatedAt: new Date() }).where(eq(users.id, userId));
  await logSecurityEvent({ userId, eventType: 'password_changed', severity: 'info' });
}
