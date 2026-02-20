const crypto = require('crypto');
const { Pool } = require('pg');

const readOptionalString = (value) => {
  const trimmed = String(value || '').trim();
  return trimmed.length > 0 ? trimmed : undefined;
};

const readNumber = (value, fallback, min, max) => {
  const parsed = Number(value);
  if (!Number.isFinite(parsed)) return fallback;
  if (typeof min === 'number' && parsed < min) return min;
  if (typeof max === 'number' && parsed > max) return max;
  return parsed;
};

const readBoolean = (value, fallback) => {
  const trimmed = String(value || '').trim().toLowerCase();
  if (trimmed === 'true' || trimmed === '1' || trimmed === 'yes') return true;
  if (trimmed === 'false' || trimmed === '0' || trimmed === 'no') return false;
  return fallback;
};

const toIso = (value) => {
  if (!value) return null;
  if (value instanceof Date) return value.toISOString();
  const parsed = Date.parse(String(value));
  if (!Number.isFinite(parsed)) return null;
  return new Date(parsed).toISOString();
};

const parseJsonSafe = (value) => {
  if (value == null) return null;
  if (typeof value === 'object') return value;
  if (typeof value !== 'string') return null;
  try {
    return JSON.parse(value);
  } catch {
    return null;
  }
};

const quoteIdentifier = (value) => {
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(value)) {
    throw new Error(`invalid schema identifier: ${value}`);
  }
  return `"${value}"`;
};

const redactConnectionString = (value) => {
  return String(value || '').replace(/(postgres(?:ql)?:\/\/[^:]+):[^@]+@/i, '$1:***@');
};

const resolveDatabaseUrlFromEnv = (env = process.env) => {
  const direct =
    readOptionalString(env.POSTGRES_URL) ||
    readOptionalString(env.DATABASE_URL) ||
    readOptionalString(env.POSTGRES_CONNECTION_URL) ||
    readOptionalString(env.POSTGRES_CONNECTION_STRING) ||
    readOptionalString(env.DB_URL);

  if (direct && /^postgres(?:ql)?:\/\//i.test(direct)) {
    return direct;
  }

  const host =
    readOptionalString(env.POSTGRES_HOST) || readOptionalString(env.PGHOST) || readOptionalString(direct);
  const database =
    readOptionalString(env.POSTGRES_DATABASE) ||
    readOptionalString(env.POSTGRES_DB) ||
    readOptionalString(env.PGDATABASE) ||
    'postgres';
  const username =
    readOptionalString(env.POSTGRES_USERNAME) ||
    readOptionalString(env.POSTGRES_USER) ||
    readOptionalString(env.PGUSER);
  const password = readOptionalString(env.POSTGRES_PASSWORD) || readOptionalString(env.PGPASSWORD);
  const port = Math.floor(readNumber(env.POSTGRES_PORT || env.PGPORT, 5432, 1, 65535));

  if (!host || !database || !username || typeof password !== 'string') {
    return undefined;
  }

  const encodedUser = encodeURIComponent(username);
  const encodedPassword = encodeURIComponent(password);
  const encodedDatabase = encodeURIComponent(database);

  return `postgresql://${encodedUser}:${encodedPassword}@${host}:${port}/${encodedDatabase}`;
};

const mapRowToUser = (row) => {
  if (!row) return null;

  const kms = parseJsonSafe(row.kms_json);
  const safe = parseJsonSafe(row.safe_json);

  return {
    id: row.id,
    username: row.username,
    userId: row.webauthn_user_id,
    credentialId: row.credential_id,
    publicKeySpki: row.public_key_spki,
    publicKeyPem: row.public_key_pem,
    signCount: Number(row.sign_count || 0),
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
    passkeyIdentityAddress: row.passkey_identity_address || null,
    address: row.wallet_address,
    kms,
    safe: safe || null,
  };
};

class PostgresStore {
  constructor(config) {
    this.connectionString = config.connectionString;
    this.schemaName = config.schemaName;
    this.ssl = config.ssl;
    this.sslRejectUnauthorized = config.sslRejectUnauthorized;
    this.maxPoolSize = config.maxPoolSize;
    this.connectionTimeoutMs = config.connectionTimeoutMs;
    this.idleTimeoutMs = config.idleTimeoutMs;
    this.statementTimeoutMs = config.statementTimeoutMs;

    this.pool = null;
    this.initialized = false;
  }

  async init() {
    if (this.initialized) return;
    if (!this.connectionString) {
      throw new Error('Postgres connection string is missing');
    }

    this.pool = new Pool({
      connectionString: this.connectionString,
      max: this.maxPoolSize,
      idleTimeoutMillis: this.idleTimeoutMs,
      connectionTimeoutMillis: this.connectionTimeoutMs,
      statement_timeout: this.statementTimeoutMs,
      application_name: 'polyhedge-test-passkeys',
      ssl: this.ssl
        ? {
            rejectUnauthorized: this.sslRejectUnauthorized,
          }
        : undefined,
    });

    this.pool.on('error', (error) => {
      const message = error instanceof Error ? error.message : String(error);
      console.error(`[store][postgres] pool error: ${message}`);
    });

    console.log(`[store][postgres] pool initialized (${redactConnectionString(this.connectionString)})`);
    await this.ensureSchema();
    this.initialized = true;
  }

  async ensureSchema() {
    const schema = quoteIdentifier(this.schemaName);

    await this.pool.query(`CREATE SCHEMA IF NOT EXISTS ${schema};`);

    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS ${schema}.users (
        id text PRIMARY KEY,
        username text NOT NULL UNIQUE,
        webauthn_user_id text NOT NULL,
        passkey_identity_address text,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now()
      );
    `);

    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS ${schema}.webauthn_credentials (
        credential_id text PRIMARY KEY,
        user_id text NOT NULL REFERENCES ${schema}.users(id) ON DELETE CASCADE,
        public_key_spki text NOT NULL,
        public_key_pem text NOT NULL,
        sign_count bigint NOT NULL DEFAULT 0,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        last_used_at timestamptz,
        revoked_at timestamptz
      );
    `);

    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS ${schema}.wallets (
        user_id text PRIMARY KEY REFERENCES ${schema}.users(id) ON DELETE CASCADE,
        wallet_address text NOT NULL UNIQUE,
        kms_json jsonb NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now()
      );
    `);

    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS ${schema}.safes (
        user_id text PRIMARY KEY REFERENCES ${schema}.users(id) ON DELETE CASCADE,
        safe_json jsonb NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now()
      );
    `);

    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS ${schema}.audit_events (
        id bigserial PRIMARY KEY,
        username text,
        action text NOT NULL,
        status text NOT NULL,
        details_json jsonb,
        created_at timestamptz NOT NULL DEFAULT now()
      );
    `);

    await this.pool.query(
      `CREATE INDEX IF NOT EXISTS idx_users_username ON ${schema}.users (username);`
    );
    await this.pool.query(
      `CREATE INDEX IF NOT EXISTS idx_credentials_user_id ON ${schema}.webauthn_credentials (user_id);`
    );
    await this.pool.query(
      `CREATE INDEX IF NOT EXISTS idx_wallets_address ON ${schema}.wallets (wallet_address);`
    );
    await this.pool.query(
      `CREATE INDEX IF NOT EXISTS idx_audit_events_created_at ON ${schema}.audit_events (created_at DESC);`
    );

    console.log(`[store][postgres] schema ready (${this.schemaName})`);
  }

  async getUserByUsername(username) {
    const schema = quoteIdentifier(this.schemaName);

    const query = `
      SELECT
        u.id,
        u.username,
        u.webauthn_user_id,
        u.passkey_identity_address,
        u.created_at,
        u.updated_at,
        c.credential_id,
        c.public_key_spki,
        c.public_key_pem,
        c.sign_count,
        w.wallet_address,
        w.kms_json,
        s.safe_json
      FROM ${schema}.users u
      JOIN ${schema}.webauthn_credentials c ON c.user_id = u.id AND c.revoked_at IS NULL
      JOIN ${schema}.wallets w ON w.user_id = u.id
      LEFT JOIN ${schema}.safes s ON s.user_id = u.id
      WHERE u.username = $1
      LIMIT 1;
    `;

    const result = await this.pool.query(query, [username]);
    return mapRowToUser(result.rows[0]);
  }

  async listUsers() {
    const schema = quoteIdentifier(this.schemaName);

    const query = `
      SELECT
        u.id,
        u.username,
        u.webauthn_user_id,
        u.passkey_identity_address,
        u.created_at,
        u.updated_at,
        c.credential_id,
        c.public_key_spki,
        c.public_key_pem,
        c.sign_count,
        w.wallet_address,
        w.kms_json,
        s.safe_json
      FROM ${schema}.users u
      JOIN ${schema}.webauthn_credentials c ON c.user_id = u.id AND c.revoked_at IS NULL
      JOIN ${schema}.wallets w ON w.user_id = u.id
      LEFT JOIN ${schema}.safes s ON s.user_id = u.id
      ORDER BY u.created_at DESC;
    `;

    const result = await this.pool.query(query);
    return result.rows.map(mapRowToUser);
  }

  async saveUser(inputUser) {
    const schema = quoteIdentifier(this.schemaName);
    const nowIso = new Date().toISOString();

    const user = {
      ...inputUser,
      id: inputUser.id || crypto.randomUUID(),
      updatedAt: nowIso,
    };

    if (!user.username || !user.userId || !user.credentialId || !user.publicKeySpki || !user.publicKeyPem) {
      throw new Error('Cannot persist user: missing required credential fields');
    }
    if (!user.address || !user.kms) {
      throw new Error('Cannot persist user: missing wallet/kms fields');
    }

    const client = await this.pool.connect();

    try {
      await client.query('BEGIN');

      const userResult = await client.query(
        `
          INSERT INTO ${schema}.users (
            id,
            username,
            webauthn_user_id,
            passkey_identity_address,
            created_at,
            updated_at
          )
          VALUES ($1::text, $2::text, $3::text, $4::text, $5::timestamptz, $6::timestamptz)
          ON CONFLICT (username)
          DO UPDATE SET
            webauthn_user_id = EXCLUDED.webauthn_user_id,
            passkey_identity_address = EXCLUDED.passkey_identity_address,
            updated_at = EXCLUDED.updated_at
          RETURNING id, created_at;
        `,
        [
          user.id,
          user.username,
          user.userId,
          user.passkeyIdentityAddress || null,
          user.createdAt || nowIso,
          nowIso,
        ]
      );

      const persistedUserId = userResult.rows[0].id;
      const persistedCreatedAt = toIso(userResult.rows[0].created_at) || user.createdAt || nowIso;

      await client.query(
        `
          INSERT INTO ${schema}.webauthn_credentials (
            credential_id,
            user_id,
            public_key_spki,
            public_key_pem,
            sign_count,
            created_at,
            updated_at,
            last_used_at,
            revoked_at
          )
          VALUES (
            $1::text,
            $2::text,
            $3::text,
            $4::text,
            $5::bigint,
            $6::timestamptz,
            $7::timestamptz,
            $8::timestamptz,
            NULL
          )
          ON CONFLICT (credential_id)
          DO UPDATE SET
            user_id = EXCLUDED.user_id,
            public_key_spki = EXCLUDED.public_key_spki,
            public_key_pem = EXCLUDED.public_key_pem,
            sign_count = EXCLUDED.sign_count,
            updated_at = EXCLUDED.updated_at,
            last_used_at = EXCLUDED.last_used_at,
            revoked_at = NULL;
        `,
        [
          user.credentialId,
          persistedUserId,
          user.publicKeySpki,
          user.publicKeyPem,
          Number.isFinite(Number(user.signCount)) ? Number(user.signCount) : 0,
          persistedCreatedAt,
          nowIso,
          nowIso,
        ]
      );

      await client.query(
        `
          INSERT INTO ${schema}.wallets (
            user_id,
            wallet_address,
            kms_json,
            created_at,
            updated_at
          )
          VALUES ($1::text, $2::text, $3::jsonb, $4::timestamptz, $5::timestamptz)
          ON CONFLICT (user_id)
          DO UPDATE SET
            wallet_address = EXCLUDED.wallet_address,
            kms_json = EXCLUDED.kms_json,
            updated_at = EXCLUDED.updated_at;
        `,
        [
          persistedUserId,
          user.address,
          JSON.stringify(user.kms),
          persistedCreatedAt,
          nowIso,
        ]
      );

      if (user.safe) {
        await client.query(
          `
            INSERT INTO ${schema}.safes (
              user_id,
              safe_json,
              created_at,
              updated_at
            )
            VALUES ($1::text, $2::jsonb, $3::timestamptz, $4::timestamptz)
            ON CONFLICT (user_id)
            DO UPDATE SET
              safe_json = EXCLUDED.safe_json,
              updated_at = EXCLUDED.updated_at;
          `,
          [persistedUserId, JSON.stringify(user.safe), persistedCreatedAt, nowIso]
        );
      }

      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }

    return this.getUserByUsername(user.username);
  }

  async recordAudit({ username, action, status, details }) {
    const schema = quoteIdentifier(this.schemaName);

    await this.pool.query(
      `
        INSERT INTO ${schema}.audit_events (
          username,
          action,
          status,
          details_json,
          created_at
        )
        VALUES ($1::text, $2::text, $3::text, $4::jsonb, $5::timestamptz);
      `,
      [username || null, action, status, JSON.stringify(details || {}), new Date().toISOString()]
    );
  }

  async ping() {
    await this.pool.query('SELECT 1');
    return true;
  }

  async close() {
    if (!this.pool) return;
    await this.pool.end();
    this.pool = null;
    this.initialized = false;
  }
}

module.exports = {
  PostgresStore,
  resolveDatabaseUrlFromEnv,
  redactConnectionString,
  readBoolean,
  readNumber,
};
