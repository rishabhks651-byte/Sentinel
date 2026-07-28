import type { ApiError } from '@sentinel/shared';
import { ErrorCodes } from '@sentinel/shared';

export class AppError extends Error {
  public readonly statusCode: number;
  public readonly code: string;
  public readonly details?: Record<string, string[]>;

  constructor(statusCode: number, code: string, message: string, details?: Record<string, string[]>) {
    super(message);
    this.name = 'AppError';
    this.statusCode = statusCode;
    this.code = code;
    this.details = details;
  }
}

export class ValidationError extends AppError {
  constructor(details: Record<string, string[]>) {
    super(400, ErrorCodes.VALIDATION_ERROR, 'Validation failed', details);
    this.name = 'ValidationError';
  }
}

export class UnauthorizedError extends AppError {
  constructor(message = 'Authentication required') {
    super(401, ErrorCodes.UNAUTHORIZED, message);
    this.name = 'UnauthorizedError';
  }
}

export class ForbiddenError extends AppError {
  constructor(message = 'Access denied') {
    super(403, ErrorCodes.FORBIDDEN, message);
    this.name = 'ForbiddenError';
  }
}

export class NotFoundError extends AppError {
  constructor(message = 'Resource not found') {
    super(404, ErrorCodes.NOT_FOUND, message);
    this.name = 'NotFoundError';
  }
}

export class ConflictError extends AppError {
  constructor(message: string) {
    super(409, ErrorCodes.CONFLICT, message);
    this.name = 'ConflictError';
  }
}

export class RateLimitError extends AppError {
  constructor(message = 'Too many requests') {
    super(429, ErrorCodes.RATE_LIMITED, message);
    this.name = 'RateLimitError';
  }
}

export function toApiError(error: unknown, requestId?: string): ApiError {
  if (error instanceof AppError) {
    return {
      code: error.code,
      message: error.message,
      details: error.details,
      requestId,
    };
  }

  if (error instanceof Error) {
    if (process.env.NODE_ENV === 'production') {
      return { code: ErrorCodes.INTERNAL_ERROR, message: 'An unexpected error occurred', requestId };
    }
    return { code: ErrorCodes.INTERNAL_ERROR, message: error.message, requestId };
  }

  return { code: ErrorCodes.INTERNAL_ERROR, message: 'An unexpected error occurred', requestId };
}
