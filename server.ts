import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApp } from './server/app.ts';
import { PostgresPersistenceAdapter } from './server/postgres.ts';
import { AegisStore, store as defaultFileStore, type PersistedState } from './server/store.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT ?? 3000);
const isProduction = process.env.NODE_ENV === 'production';

async function bootstrap() {
  let activeStore: AegisStore = defaultFileStore;
  let pgAdapter: PostgresPersistenceAdapter<PersistedState> | null = null;

  const databaseUrl = process.env.DATABASE_URL?.trim();
  if (databaseUrl) {
    pgAdapter = new PostgresPersistenceAdapter<PersistedState>({ connectionString: databaseUrl });
    await pgAdapter.init();
    const initialState = await pgAdapter.loadAsync();
    activeStore = new AegisStore(pgAdapter, initialState);
    console.log(
      JSON.stringify({
        level: 'info',
        event: 'postgres_initialized',
        hydrated: Boolean(initialState),
      }),
    );
  }

  const app = createApp(activeStore, { isProduction });

  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    if (fs.existsSync(distPath)) {
      app.use(express.static(distPath));
      app.get('*', (_req: Request, res: Response) => {
        res.sendFile(path.join(distPath, 'index.html'));
      });
    }
  }

  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(
      JSON.stringify({
        level: 'info',
        event: 'server_started',
        port: PORT,
        env: isProduction ? 'production' : 'development',
        persistence: pgAdapter ? pgAdapter.describe() : 'atomic-file',
      }),
    );
  });

  let shuttingDown = false;
  const gracefulShutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(JSON.stringify({ level: 'info', event: 'server_shutdown', signal }));
    activeStore.shutdown();
    if (pgAdapter) {
      await pgAdapter.close().catch((err) => {
        console.error('Error closing PostgreSQL pool:', err);
      });
    }
    server.close(() => {
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 5000).unref();
  };

  process.on('SIGTERM', () => {
    void gracefulShutdown('SIGTERM');
  });
  process.on('SIGINT', () => {
    void gracefulShutdown('SIGINT');
  });
}

bootstrap().catch((err) => {
  console.error('Failed to start tweetAI server:', err);
  process.exit(1);
});
