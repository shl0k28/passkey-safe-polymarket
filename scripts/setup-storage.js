#!/usr/bin/env node

const path = require('path');
const { Pool } = require('pg');
const { PostgresStore, resolveDatabaseUrlFromEnv, readBoolean } = require('../postgresStore');
const { loadEnvFiles } = require('../envLoader');

async function main() {
  const projectRoot = path.resolve(__dirname, '..');
  const nodeEnv = String(process.env.NODE_ENV || 'development').trim();
  const loaded = loadEnvFiles([
    path.join(projectRoot, '.env'),
    path.join(projectRoot, `.env.${nodeEnv}`),
    path.join(projectRoot, '.env.local'),
  ]);

  const connectionString = resolveDatabaseUrlFromEnv(process.env);
  if (!connectionString) {
    throw new Error('Missing Postgres URL (POSTGRES_URL or DATABASE_URL)');
  }

  const schema = String(process.env.POSTGRES_SCHEMA || 'passkeys').trim() || 'passkeys';

  const store = new PostgresStore({
    connectionString,
    schemaName: schema,
    ssl: readBoolean(process.env.POSTGRES_SSL, true),
    sslRejectUnauthorized: readBoolean(process.env.POSTGRES_SSL_REJECT_UNAUTHORIZED, false),
    maxPoolSize: Number(process.env.POSTGRES_MAX_POOL_SIZE || 4),
    connectionTimeoutMs: Number(process.env.POSTGRES_CONNECTION_TIMEOUT_MS || 10000),
    idleTimeoutMs: Number(process.env.POSTGRES_IDLE_TIMEOUT_MS || 30000),
    statementTimeoutMs: Number(process.env.POSTGRES_STATEMENT_TIMEOUT_MS || 30000),
  });

  await store.init();

  const pool = new Pool({
    connectionString,
    ssl: readBoolean(process.env.POSTGRES_SSL, true)
      ? { rejectUnauthorized: readBoolean(process.env.POSTGRES_SSL_REJECT_UNAUTHORIZED, false) }
      : undefined,
  });

  const tableResult = await pool.query(
    `SELECT table_name FROM information_schema.tables WHERE table_schema = $1 ORDER BY table_name`,
    [schema]
  );

  await pool.end();
  await store.close();

  const redisUrl = String(
    process.env.REDIS_URL || process.env.ELASTICACHE_REDIS_URL || process.env.ELASTICACHE_URL || ''
  ).trim();

  console.log(
    JSON.stringify(
      {
        ok: true,
        loadedEnvFiles: loaded,
        postgres: {
          schema,
          tables: tableResult.rows.map((row) => row.table_name),
        },
        redis: {
          configured: Boolean(redisUrl),
          url: redisUrl ? redisUrl.replace(/:\/\/([^@]+@)?/, '://<redacted>@') : null,
        },
      },
      null,
      2
    )
  );
}

main().catch((error) => {
  console.error('[setup-storage] failed:', error?.message || error);
  process.exit(1);
});
