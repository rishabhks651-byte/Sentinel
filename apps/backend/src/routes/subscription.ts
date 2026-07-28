import { Router } from 'express';
import { authenticate } from '../middleware/auth.js';
import * as subscriptionService from '../services/subscription.js';
import { PLANS } from '@sentinel/shared';
import { createModuleLogger } from '../utils/logger.js';

const router = Router();
const log = createModuleLogger('subscription-route');

router.get('/plans', (_req, res) => {
  res.json({ success: true, data: { plans: PLANS } });
});

router.get('/current', authenticate, async (req, res, next) => {
  try {
    const sub = await subscriptionService.getUserSubscription(req.user!.userId);
    res.json({ success: true, data: { subscription: sub } });
  } catch (error) {
    next(error);
  }
});

router.post('/checkout', authenticate, async (req, res, next) => {
  try {
    const { priceId, successUrl, cancelUrl } = req.body;
    if (!priceId || !successUrl || !cancelUrl) {
      res.status(400).json({ success: false, error: { code: 'VALIDATION_ERROR', message: 'priceId, successUrl, and cancelUrl are required' } });
      return;
    }

    const result = subscriptionService.createStripeCheckoutSession(req.user!.userId, priceId, successUrl, cancelUrl);
    res.json({ success: true, data: result });
  } catch (error) {
    next(error);
  }
});

router.post('/webhook', async (req, res) => {
  const signature = req.headers['stripe-signature'] as string;
  await subscriptionService.handleStripeWebhook(req.body, signature);
  res.json({ received: true });
});

export default router;
