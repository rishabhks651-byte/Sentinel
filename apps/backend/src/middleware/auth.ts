import type { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import { getConfig } from '@sentinel/config';
import { UnauthorizedError, ForbiddenError } from '../utils/errors.js';
import { createModuleLogger } from '../utils/logger.js';

const log = createModuleLogger('auth-middleware');

export interface AuthUser {
  userId: string;
  email: string;
  role: string;
  mfaVerified: boolean;
}

declare global {
  namespace Express {
    interface Request {
      user?: AuthUser;
      requestId?: string;
    }
  }
}

export function authenticate(req: Request, _res: Response, next: NextFunction): void {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      throw new UnauthorizedError('Missing or invalid authorization header');
    }

    const token = authHeader.slice(7);
    if (!token) {
      throw new UnauthorizedError('Missing access token');
    }

    const config = getConfig();
    const payload = jwt.verify(token, config.auth.jwtSecret) as jwt.JwtPayload;

    if (!payload.sub || !payload.email || !payload.role) {
      throw new UnauthorizedError('Invalid token payload');
    }

    req.user = {
      userId: payload.sub,
      email: payload.email as string,
      role: payload.role as string,
      mfaVerified: (payload.mfaVerified as boolean) ?? true,
    };

    next();
  } catch (error) {
    if (error instanceof jwt.TokenExpiredError) {
      next(new UnauthorizedError('Access token expired'));
    } else if (error instanceof jwt.JsonWebTokenError) {
      next(new UnauthorizedError('Invalid access token'));
    } else if (error instanceof UnauthorizedError) {
      next(error);
    } else {
      log.error('Unexpected authentication error', { error: (error as Error).message });
      next(new UnauthorizedError('Authentication failed'));
    }
  }
}

export function optionalAuth(req: Request, _res: Response, next: NextFunction): void {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      next();
      return;
    }

    const token = authHeader.slice(7);
    if (!token) {
      next();
      return;
    }

    const config = getConfig();
    const payload = jwt.verify(token, config.auth.jwtSecret) as jwt.JwtPayload;

    if (payload.sub && payload.email) {
      req.user = {
        userId: payload.sub,
        email: payload.email as string,
        role: (payload.role as string) ?? 'user',
        mfaVerified: (payload.mfaVerified as boolean) ?? true,
      };
    }
  } catch {
    // Silently continue without auth
  }
  next();
}

export function requireMFA(req: Request, _res: Response, next: NextFunction): void {
  if (!req.user?.mfaVerified) {
    next(new ForbiddenError('MFA verification required'));
    return;
  }
  next();
}

export function requireRole(...roles: string[]) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    if (!req.user) {
      next(new UnauthorizedError('Authentication required'));
      return;
    }
    if (!roles.includes(req.user.role)) {
      next(new ForbiddenError('Insufficient permissions'));
      return;
    }
    next();
  };
}
