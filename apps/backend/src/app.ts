import express from 'express';
import { securityMiddleware } from './middleware/security.js';
import { errorHandler, notFoundHandler, requestIdMiddleware } from './middleware/errorHandler.js';
import { createGeneralLimiter } from './middleware/rateLimiter.js';
import healthRoutes from './routes/health.js';
import authRoutes from './routes/auth.js';
import mfaRoutes from './routes/mfa.js';
import subscriptionRoutes from './routes/subscription.js';
import { createModuleLogger } from './utils/logger.js';

const log = createModuleLogger('app');

export function createApp(): express.Express {
  const app = express();

  // Request ID
  app.use(requestIdMiddleware);

  // Security middleware
  securityMiddleware(app);

  // General rate limiting
  app.use(createGeneralLimiter());

  // Body parsing - use raw for webhooks, json for everything else
  app.use('/api/subscription/webhook', express.raw({ type: 'application/json' }));
  app.use(express.json({ limit: '1mb' }));

  // Health check (no auth)
  app.use('/api/health', healthRoutes);

  // Auth routes (no auth required for login/register)
  app.use('/api/auth', authRoutes);

  // MFA routes
  app.use('/api/mfa', mfaRoutes);

  // Subscription routes
  app.use('/api/subscription', subscriptionRoutes);

  // 404 handler
  app.use(notFoundHandler);

  // Error handler
  app.use(errorHandler);

  log.info('Application initialized');

  return app;
}
