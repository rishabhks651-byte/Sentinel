import { Router } from 'express';
import { testConnection } from '../db/index.js';
import { createModuleLogger } from '../utils/logger.js';

const router = Router();
const log = createModuleLogger('health-route');

router.get('/', async (_req, res) => {
  const start = Date.now();
  let dbStatus: 'ok' | 'error' = 'error';
  let dbLatency = 0;
  let dbError: string | undefined;

  try {
    const dbStart = Date.now();
    const connected = await testConnection();
    dbLatency = Date.now() - dbStart;
    if (connected) {
      dbStatus = 'ok';
    } else {
      dbError = 'Database connection failed';
    }
  } catch (error) {
    dbError = (error as Error).message;
  }

  const overallStatus = dbStatus === 'ok' ? 'ok' : 'degraded';

  res.json({
    status: overallStatus,
    version: '1.0.0',
    uptime: process.uptime(),
    timestamp: new Date().toISOString(),
    checks: {
      database: { status: dbStatus, latency: dbLatency, error: dbError },
      api: { status: 'ok', latency: Date.now() - start },
    },
  });
});

export default router;
