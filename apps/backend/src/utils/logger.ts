import winston from 'winston';

const sensitiveFields = new Set([
  'password', 'token', 'secret', 'authorization', 'cookie',
  'jwt', 'refreshToken', 'accessToken', 'apiKey', 'stripeKey',
  'encryptionKey', 'mfaSecret', 'recoveryCode',
]);

function sanitize(data: unknown): unknown {
  if (typeof data === 'string') return data;
  if (data === null || data === undefined) return data;
  if (Array.isArray(data)) return data.map(sanitize);
  if (typeof data === 'object') {
    const obj: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(data as Record<string, unknown>)) {
      if (sensitiveFields.has(key.toLowerCase())) {
        obj[key] = '[REDACTED]';
      } else if (typeof value === 'object' && value !== null) {
        obj[key] = sanitize(value);
      } else {
        obj[key] = value;
      }
    }
    return obj;
  }
  return data;
}

const sanitizeFormat = winston.format((info) => {
  if (info.metadata) {
    info.metadata = sanitize(info.metadata);
  }
  if (info.error instanceof Error) {
    info.error = {
      message: info.error.message,
      name: info.error.name,
      stack: process.env.NODE_ENV === 'development' ? info.error.stack : undefined,
    };
  }
  return info;
});

export const logger = winston.createLogger({
  level: process.env.LOG_LEVEL ?? 'info',
  format: winston.format.combine(
    sanitizeFormat(),
    winston.format.timestamp(),
    winston.format.errors({ stack: false }),
    winston.format.json(),
  ),
  defaultMeta: { service: 'sentinel-api' },
  transports: [
    new winston.transports.Console({
      format: process.env.NODE_ENV === 'development'
        ? winston.format.combine(
            winston.format.colorize(),
            winston.format.printf(({ timestamp, level, message, ...meta }) => {
              const metaStr = Object.keys(meta).length > 1
                ? ` ${JSON.stringify(sanitize(meta), null, 0)}`
                : '';
              return `${timestamp} [${level}]: ${message}${metaStr}`;
            }),
          )
        : winston.format.json(),
    }),
  ],
});

export function createModuleLogger(module: string) {
  return {
    info: (message: string, meta?: Record<string, unknown>) => logger.info(message, { ...meta, module }),
    warn: (message: string, meta?: Record<string, unknown>) => logger.warn(message, { ...meta, module }),
    error: (message: string, meta?: Record<string, unknown>) => logger.error(message, { ...meta, module }),
    debug: (message: string, meta?: Record<string, unknown>) => logger.debug(message, { ...meta, module }),
  };
}
