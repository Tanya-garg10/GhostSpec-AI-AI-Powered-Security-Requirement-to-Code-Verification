import 'dotenv/config';
import express from 'express';
import fs from 'fs';
import path from 'path';
import { getDb } from './server/db/database.ts';
import { ensureDemoProjectSeeded } from './server/demo/seedDemoProject.ts';
import { createApiRouter } from './server/routes/api.ts';

const PORT = Number(process.env.PORT || 3000);

export async function createApp() {
  const app = express();
  app.set('trust proxy', 1);

  // Strict origin check (no wildcard CORS with credentials/tokens)
  app.use((req, res, next) => {
    const origin = req.headers.origin;
    const allowedOrigin = process.env.APP_URL;
    if (origin && (origin === allowedOrigin || origin.startsWith('http://localhost:') || origin.startsWith('http://127.0.0.1:'))) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    }
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });

  app.use(express.json({ limit: '2mb' }));

  const db = getDb();
  // Seed in the background so the HTTP port opens immediately (hosts like Render
  // fail the deploy if no port is bound). A seeding failure must not crash the server.
  ensureDemoProjectSeeded(db)
    .then(() => console.log('Demo projects seeded.'))
    .catch((err) => console.error('Demo project seeding failed:', err));

  app.use('/api', createApiRouter(db));

  // Global safe error handler
  app.use((err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    const message = err.message || 'Unexpected server error.';
    if (message.includes('File too large')) {
      res.status(413).json({ error: 'Uploaded file exceeds the 25 MB size limit.' });
      return;
    }
    res.status(500).json({ error: 'An internal error occurred while processing the request.' });
  });

  const isProd = process.env.NODE_ENV === 'production';
  const distDir = path.resolve(process.cwd(), 'dist');

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else if (fs.existsSync(distDir)) {
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  return app;
}

// Start server when run directly
const isMainModule =
  process.argv[1] &&
  (process.argv[1].endsWith('server.ts') || process.argv[1].endsWith('server.js'));

if (isMainModule) {
  createApp()
    .then((app) => {
      app.listen(PORT, '0.0.0.0', () => {
        console.log(`GhostSpec AI running on http://0.0.0.0:${PORT}`);
      });
    })
    .catch((err) => {
      console.error('Failed to start GhostSpec AI server:', err);
      process.exit(1);
    });
}
