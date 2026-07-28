import type { Request, Response, NextFunction } from 'express';
import { ValidationError } from '../utils/errors.js';

type ValidatorFn<T> = (input: unknown) => { data?: T; errors: Record<string, string[]> };

export function validate<T>(validator: ValidatorFn<T>) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    const result = validator(req.body);
    if (!result.data || Object.keys(result.errors).length > 0) {
      next(new ValidationError(result.errors));
      return;
    }
    req.body = result.data;
    next();
  };
}
