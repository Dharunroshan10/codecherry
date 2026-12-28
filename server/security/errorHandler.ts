import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { MulterError } from 'multer';
import { BudgetExceededError } from '../stage4/llmGateway.ts';
import { ArchiveSecurityError } from './archiveSandbox.ts';
import { ForbiddenError, NotFoundError, UnauthorizedError } from './authz.ts';
import { logger, scrubSecrets } from './logger.ts';
import { SsrfError } from './ssrfGuard.ts';

export interface RequestWithId extends Request {
  requestId?: string;
}

export function requestIdMiddleware(req: RequestWithId, res: Response, next: NextFunction): void {
  const id = crypto.randomUUID();
  req.requestId = id;
  res.setHeader('X-Request-Id', id);
  next();
}

function looksSensitiveOrInternal(msg: string): boolean {
  return (
    /sqlite|postgres|syntax error|unique constraint|foreign key|enoent|econnrefused|at\s+\S+\.(?:ts|js):\d+/i.test(
      msg,
    ) || /[A-Za-z]:\\|\/(?:Users|home|var|tmp|etc|app)\//i.test(msg)
  );
}

export function unifiedErrorHandler(
  err: unknown,
  req: RequestWithId,
  res: Response,
  _next: NextFunction,
): void {
  const requestId = req.requestId || crypto.randomUUID();
  const isProd = process.env.NODE_ENV === 'production';

  let statusCode = 500;
  let code = 'INTERNAL_ERROR';
  let userMessage = 'An unexpected server error occurred.';

  if (err instanceof UnauthorizedError) {
    statusCode = err.statusCode;
    code = err.code;
    userMessage = err.message;
  } else if (err instanceof ForbiddenError) {
    statusCode = err.statusCode;
    code = err.code;
    userMessage = err.message;
  } else if (err instanceof NotFoundError) {
    statusCode = err.statusCode;
    code = err.code;
    userMessage = err.message;
  } else if (err instanceof SsrfError) {
    statusCode = err.statusCode;
    code = err.code;
    userMessage = err.message;
  } else if (err instanceof ArchiveSecurityError) {
    statusCode = err.statusCode;
    code = err.code;
    userMessage = err.message;
  } else if (err instanceof BudgetExceededError) {
    statusCode = err.statusCode;
    code = 'RATE_LIMIT_EXCEEDED';
    userMessage = err.message;
  } else if (err instanceof MulterError) {
    statusCode = err.code === 'LIMIT_FILE_SIZE' ? 413 : 400;
    code = err.code || 'UPLOAD_ERROR';
    userMessage =
      err.code === 'LIMIT_FILE_SIZE'
        ? 'Uploaded archive exceeds the 25 MB limit.'
        : 'Invalid multipart upload.';
  } else if (err instanceof Error) {
    const clean = scrubSecrets(err.message);
    if (!isProd && !looksSensitiveOrInternal(clean)) {
      userMessage = clean;
    } else if (looksSensitiveOrInternal(clean)) {
      userMessage = 'Request could not be completed safely.';
    } else {
      userMessage = isProd ? 'An unexpected server error occurred.' : clean;
    }
  }

  logger.error(
    'Unhandled API error',
    {
      method: req.method,
      path: req.originalUrl,
      statusCode,
      code,
      error: err instanceof Error ? err : String(err),
    },
    requestId,
  );

  if (res.headersSent) return;
  res.status(statusCode).json({
    error: scrubSecrets(userMessage),
    code,
    requestId,
  });
}
