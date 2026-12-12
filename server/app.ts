import express, { type Express } from 'express';
import {
  attachSessionMiddleware,
  csrfProtectionMiddleware,
  securityHeadersMiddleware,
} from './middleware.ts';
import { createApiRouter } from './routes.ts';

export function createApiApp(): Express {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  app.use(securityHeadersMiddleware);
  app.use(express.json({ limit: '1mb' }));

  app.use('/api', attachSessionMiddleware, csrfProtectionMiddleware, createApiRouter());

  // Safe JSON 404 for unknown API paths
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  return app;
}
