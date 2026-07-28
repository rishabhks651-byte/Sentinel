import { Router } from 'express';
import { authenticate } from '../middleware/auth.js';
import { validate } from '../middleware/validate.js';
import { createAuthLimiter } from '../middleware/rateLimiter.js';
import * as authService from '../services/auth.js';
import * as mfaService from '../services/mfa.js';
import { validateLoginRequest, validateRegisterRequest, validateForgotPasswordRequest, validateResetPasswordRequest } from '@sentinel/shared';
import { createModuleLogger } from '../utils/logger.js';

const router = Router();
const log = createModuleLogger('auth-route');
const authLimiter = createAuthLimiter();

router.post('/register', authLimiter, validate(validateRegisterRequest), async (req, res, next) => {
  try {
    const deviceInfo = {
      userAgent: req.headers['user-agent'],
      ip: req.ip,
      deviceName: req.body.deviceName,
    };

    const result = await authService.registerUser(req.body.email, req.body.password, req.body.displayName, deviceInfo);
    res.status(201).json({ success: true, data: result });
  } catch (error) {
    next(error);
  }
});

router.post('/login', authLimiter, validate(validateLoginRequest), async (req, res, next) => {
  try {
    const deviceInfo = {
      userAgent: req.headers['user-agent'],
      ip: req.ip,
      deviceName: req.body.deviceName,
    };

    const result = await authService.loginUser(req.body.email, req.body.password, deviceInfo);
    res.json({ success: true, data: result });
  } catch (error) {
    next(error);
  }
});

router.post('/refresh', async (req, res, next) => {
  try {
    const { refreshToken } = req.body;
    if (!refreshToken) {
      res.status(400).json({ success: false, error: { code: 'VALIDATION_ERROR', message: 'Refresh token is required' } });
      return;
    }

    const tokens = await authService.refreshTokens(refreshToken);
    res.json({ success: true, data: { tokens } });
  } catch (error) {
    next(error);
  }
});

router.post('/logout', authenticate, async (req, res, next) => {
  try {
    const { sessionId } = req.body;
    if (sessionId) {
      await authService.revokeSession(sessionId, req.user!.userId);
    } else {
      await authService.revokeAllSessions(req.user!.userId);
    }
    res.json({ success: true, data: { message: 'Logged out successfully' } });
  } catch (error) {
    next(error);
  }
});

router.get('/me', authenticate, async (req, res, next) => {
  try {
    const user = await authService.getUserById(req.user!.userId);
    if (!user) {
      res.status(404).json({ success: false, error: { code: 'NOT_FOUND', message: 'User not found' } });
      return;
    }
    res.json({ success: true, data: { user } });
  } catch (error) {
    next(error);
  }
});

router.get('/sessions', authenticate, async (req, res, next) => {
  try {
    const sessions = await authService.getUserSessions(req.user!.userId);
    res.json({ success: true, data: { sessions } });
  } catch (error) {
    next(error);
  }
});

router.post('/sessions/:id/revoke', authenticate, async (req, res, next) => {
  try {
    await authService.revokeSession(req.params.id, req.user!.userId);
    res.json({ success: true, data: { message: 'Session revoked' } });
  } catch (error) {
    next(error);
  }
});

router.post('/change-password', authenticate, async (req, res, next) => {
  try {
    const { currentPassword, newPassword } = req.body;
    if (!currentPassword || !newPassword) {
      res.status(400).json({ success: false, error: { code: 'VALIDATION_ERROR', message: 'Current and new passwords are required' } });
      return;
    }
    await authService.changePassword(req.user!.userId, currentPassword, newPassword);
    res.json({ success: true, data: { message: 'Password changed successfully' } });
  } catch (error) {
    next(error);
  }
});

export default router;
