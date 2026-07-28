import { Router } from 'express';
import { authenticate } from '../middleware/auth.js';
import * as mfaService from '../services/mfa.js';
import { createModuleLogger } from '../utils/logger.js';

const router = Router();
const log = createModuleLogger('mfa-route');

router.post('/setup', authenticate, async (req, res, next) => {
  try {
    const result = await mfaService.setupMFA(req.user!.userId);
    res.json({ success: true, data: result });
  } catch (error) {
    next(error);
  }
});

router.post('/enable', authenticate, async (req, res, next) => {
  try {
    const { code } = req.body;
    if (!code) {
      res.status(400).json({ success: false, error: { code: 'VALIDATION_ERROR', message: 'Verification code is required' } });
      return;
    }
    await mfaService.verifyAndEnableMFA(req.user!.userId, code);
    res.json({ success: true, data: { message: 'MFA enabled successfully' } });
  } catch (error) {
    next(error);
  }
});

router.post('/disable', authenticate, async (req, res, next) => {
  try {
    const { password, code } = req.body;
    if (!password || !code) {
      res.status(400).json({ success: false, error: { code: 'VALIDATION_ERROR', message: 'Password and verification code are required' } });
      return;
    }
    await mfaService.disableMFA(req.user!.userId, password, code);
    res.json({ success: true, data: { message: 'MFA disabled successfully' } });
  } catch (error) {
    next(error);
  }
});

router.post('/verify', async (req, res, next) => {
  try {
    const { userId, code } = req.body;
    if (!userId || !code) {
      res.status(400).json({ success: false, error: { code: 'VALIDATION_ERROR', message: 'User ID and verification code are required' } });
      return;
    }

    const valid = await mfaService.verifyMFACode(userId, code);
    if (!valid) {
      // Check recovery code
      const recoveryValid = await mfaService.verifyRecoveryCode(userId, code);
      if (!recoveryValid) {
        res.status(400).json({ success: false, error: { code: 'MFA:INVALID_CODE', message: 'Invalid verification code' } });
        return;
      }
    }

    // Generate tokens after successful MFA
    const { default: jwt } = await import('jsonwebtoken');
    const { getConfig } = await import('@sentinel/config');
    const config = getConfig();

    const accessToken = jwt.sign(
      { sub: userId, email: req.body.email, role: req.body.role ?? 'user', mfaVerified: true },
      config.auth.jwtSecret,
      { expiresIn: config.auth.jwtExpiresIn },
    );

    res.json({ success: true, data: { accessToken, mfaVerified: true } });
  } catch (error) {
    next(error);
  }
});

export default router;
