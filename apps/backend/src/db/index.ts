import { drizzle } from 'drizzle-orm/node-postgres';
import pg from 'pg';
import { getConfig } from '@sentinel/config';
import * as schema from './schema.js';
import { createModuleLogger } from '../utils/logger.js';

const log = createModuleLogger('database');

let _db: ReturnType<typeof drizzle> | null = null;
let _pool: pg.Pool | null = null;

export function getDb() {
  if (!_db) {
    const config = getConfig();
    _pool = new pg.Pool({ connectionString: config.database.url });

    _pool.on('error', (err) => {
      log.error('Unexpected database pool error', { error: err.message });
    });

    _db = drizzle(_pool, { schema });
  }
  return _db;
}

export async function testConnection(): Promise<boolean> {
  try {
    const db = getDb();
    await db.execute('SELECT 1');
    return true;
  } catch (error) {
    log.error('Database connection test failed', { error: (error as Error).message });
    return false;
  }
}

export async function closeConnection(): Promise<void> {
  if (_pool) {
    await _pool.end();
    _pool = null;
    _db = null;
  }
}
