import { getDb } from '../db/index.js';
import { securityEvents, auditLogs } from '../db/schema.js';
import { createModuleLogger } from '../utils/logger.js';

const log = createModuleLogger('audit');

export async function logSecurityEvent(params: {
  userId?: string;
  eventType: string;
  severity: 'info' | 'warning' | 'critical';
  ipAddress?: string;
  userAgent?: string;
  metadata?: Record<string, unknown>;
}): Promise<void> {
  try {
    const db = getDb();
    await db.insert(securityEvents).values({
      userId: params.userId ?? null,
      eventType: params.eventType,
      severity: params.severity,
      ipAddress: params.ipAddress ?? null,
      userAgent: params.userAgent ?? null,
      metadata: params.metadata ?? null,
    });
  } catch (error) {
    log.error('Failed to log security event', { error: (error as Error).message, eventType: params.eventType });
  }
}

export async function logAuditAction(params: {
  userId?: string;
  action: string;
  resource?: string;
  resourceId?: string;
  details?: Record<string, unknown>;
  ipAddress?: string;
}): Promise<void> {
  try {
    const db = getDb();
    await db.insert(auditLogs).values({
      userId: params.userId ?? null,
      action: params.action,
      resource: params.resource ?? null,
      resourceId: params.resourceId ?? null,
      details: params.details ?? null,
      ipAddress: params.ipAddress ?? null,
    });
  } catch (error) {
    log.error('Failed to log audit action', { error: (error as Error).message, action: params.action });
  }
}
