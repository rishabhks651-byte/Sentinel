import rateLimit from 'express-rate-limit';
import type { Request } from 'express';
import { getConfig } from '@sentinel/config';

export function createGeneralLimiter() {
  const config = getConfig();
  return rateLimit({
    windowMs: config.rateLimiting.windowMs,
    max: config.rateLimiting.maxRequests,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      success: false,
      error: { code: 'RATE_LIMITED', message: 'Too many requests, please try again later' },
    },
  });
}

export function createAuthLimiter() {
  const config = getConfig();
  return rateLimit({
    windowMs: config.rateLimiting.authWindowMs,
    max: config.rateLimiting.authMaxRequests,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      success: false,
      error: { code: 'RATE_LIMITED', message: 'Too many authentication attempts, please try again later' },
    },
    keyGenerator: (req: Request) => {
      return req.ip ?? req.socket.remoteAddress ?? 'unknown';
    },
    skipSuccessfulRequests: true,
  });
}

export function createStrictLimiter(windowMs: number, max: number) {
  return rateLimit({
    windowMs,
    max,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      success: false,
      error: { code: 'RATE_LIMITED', message: 'Too many requests, please try again later' },
    },
  });
}
