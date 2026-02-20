# test-passkeys

Production-ready reference app for:

`passkey authentication -> AWS KMS-protected EOA -> Polymarket Safe deployment`

This repo is designed to be open-sourced safely:

1. No runtime dependency on sibling repo env files.
2. `.env` is ignored by git.
3. `.env.example` is placeholder-only.
4. Secrets are masked in logs where applicable.

## What this app does

1. Registers and verifies browser passkeys (WebAuthn).
2. Creates one custodial EOA private key per user.
3. Encrypts each private key with AWS KMS envelope encryption and stores ciphertext in Postgres.
4. Reuses the same passkey + wallet on later logins.
5. Deploys a Polymarket-compatible Safe using local signing.
6. Optionally allows private key export for demo mode only.

## Custody model (important)

This architecture is passkey-authorized custody, not direct passkey-native EVM signing:

1. Passkey verifies user intent on backend.
2. Backend decrypts KMS-encrypted EOA key.
3. Backend signs Safe deployment with that EOA.

If your product requirement is "passkey cryptographic key directly controls the wallet," that is a different architecture.

## Stack

1. Frontend: Vite + React + TypeScript + Chakra UI.
2. Backend: Node HTTP server (`server.js`).
3. Persistent storage: Postgres (`pg`).
4. Challenge store: Redis / ElastiCache (`ioredis`) for short-lived WebAuthn challenges and locks.
5. Key custody: AWS KMS (`Encrypt` / `Decrypt`) via `@aws-sdk/client-kms`.
6. Safe deploy: `@polymarket/builder-relayer-client` + local signing creds.

## Repo layout

1. `server.js`: API server and orchestration logic.
2. `src/`: React UI.
3. `postgresStore.js`: DB schema + persistence layer.
4. `challengeStore.js`: Redis/memory challenge store.
5. `envLoader.js`: local env loader.
6. `scripts/setup-storage.js`: Postgres schema bootstrap/verification.
7. `scripts/provision-elasticache.sh`: ElastiCache serverless provisioning helper.
8. `.env.example`: safe template for local/prod config.

## Environment loading

Runtime only loads env from this repo:

1. `test-passkeys/.env`
2. `test-passkeys/.env.<NODE_ENV>` (optional)
3. `test-passkeys/.env.local` (optional)

Cross-repo fallback loading is intentionally disabled.

## Quick start (local)

1. Install dependencies:
```bash
npm install
```

2. Create env file:
```bash
cp .env.example .env
```

3. Fill required values in `.env`:
`POSTGRES_URL`, `REDIS_URL`, `POLY_BUILDER_*`, `EXECUTION_SIGNER_KMS_*`, RPC values.

4. Initialize database schema:
```bash
npm run storage:setup
```

5. Start app:
```bash
npm run dev
```

6. Open UI:
`http://localhost:5173` (or Vite fallback port like `5174`).

7. API base:
`http://localhost:8787`

## Local development without reachable Redis

If ElastiCache is VPC-only and unavailable from your laptop:

```bash
REDIS_REQUIRED=false REDIS_URL=redis://127.0.0.1:1 npm run dev
```

The app will fallback to in-memory challenge storage.

## Step-by-step product demo flow

1. Open UI.
2. In "Create Passkey Wallet", register username and confirm passkey ceremony.
3. In "Create Safe", authorize with passkey challenge.
4. Confirm safe creation response payload.
5. Optionally launch automation action (if configured in your flow).

## API endpoints

1. `GET /api/config`
2. `GET /api/health`
3. `GET /api/accounts`
4. `POST /api/register/options`
5. `POST /api/register/verify`
6. `POST /api/login/options`
7. `POST /api/login/verify`
8. `POST /api/safe/create/options`
9. `POST /api/safe/create/verify`
10. `POST /api/wallet/export/options`
11. `POST /api/wallet/export/verify`

## Database tables

Schema defaults to `passkeys` and includes:

1. `users`
2. `webauthn_credentials`
3. `wallets`
4. `safes`
5. `audit_events`

## AWS production hosting guide

### 1) Provision networking

1. Use one VPC for compute + data.
2. Private subnets for Redis and ideally DB.
3. Security group rules:
`app-sg -> rds-sg:5432`
`app-sg -> redis-sg:6379/6380`
`alb-sg -> app-sg:8787` (or your proxy port)

### 2) Provision Postgres (RDS)

1. Create PostgreSQL instance.
2. Create DB and user with least privileges.
3. Enforce SSL where possible.
4. Put connection URL into app env as `POSTGRES_URL`.

### 3) Provision Redis (ElastiCache serverless)

1. Create serverless Redis cache.
2. Attach `redis-sg`.
3. Allow inbound from `app-sg`.
4. Set `REDIS_URL=rediss://<endpoint>:6379`.
5. Set `REDIS_REQUIRED=true` in production.

Redis has no tables. This app uses key prefixes:

1. `${REDIS_KEY_PREFIX}:challenge:*`
2. `${REDIS_KEY_PREFIX}:lock:*`

### 4) Provision KMS key + IAM permissions

1. Create symmetric KMS key (`SYMMETRIC_DEFAULT`) and alias.
2. Grant app role:
`kms:Encrypt`
`kms:Decrypt`
`kms:DescribeKey`
3. Scope permissions to this specific key ARN.

### 5) Obtain chain + builder credentials

1. Polymarket builder credentials:
`POLY_BUILDER_API_KEY`
`POLY_BUILDER_SECRET`
`POLY_BUILDER_PASSPHRASE`
2. Polygon RPC URL (Alchemy recommended):
`POLY_RPC_URL`
3. Keep all secrets in a secret manager or root-owned env file.

### 6) Compute host (EC2/ECS)

1. Deploy app on EC2, ECS, or EKS.
2. Ensure workload can reach RDS + Redis.
3. Attach IAM role with KMS permissions.
4. Install Node runtime matching your lockfile expectations.

### 7) Configure production env

Use `.env.example` as base and set:

1. `SAFE_CREATE_MODE=live`
2. `ALLOW_PRIVATE_KEY_EXPORT=false`
3. `RP_ID=<your-domain>`
4. `ORIGIN=https://<your-domain>`
5. `WEBAUTHN_ALLOWED_ORIGINS=https://<your-domain>`

### 8) Start service with systemd (EC2 example)

Example unit:

```ini
[Unit]
Description=test-passkeys API
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/test-passkeys/current
EnvironmentFile=/etc/polyhedge/test-passkeys.env
ExecStart=/usr/bin/node /opt/test-passkeys/current/server.js
Restart=always
RestartSec=5
KillSignal=SIGINT
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
```

Then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable test-passkeys
sudo systemctl restart test-passkeys
sudo systemctl status test-passkeys
```

### 9) Reverse proxy + TLS

1. Put ALB/Nginx/CloudFront in front.
2. Terminate TLS with ACM certificate.
3. Forward to app service.
4. Preserve host/origin headers correctly for WebAuthn origin validation.

### 10) Production validation checklist

1. `GET /api/health` returns `postgres: true` and `redis: true`.
2. `GET /api/config` shows `safeCreateMode: live`.
3. `kmsConfigured: true`.
4. `builderCredentialsConfigured: true`.
5. Passkey register/login flow succeeds on production domain.
6. Safe deployment succeeds on chain.

## Security hardening checklist

1. Keep `ALLOW_PRIVATE_KEY_EXPORT=false` in production.
2. Restrict CORS/WebAuthn origins to real domain only.
3. Use least-privilege IAM for KMS.
4. Do not expose DB/Redis publicly unless absolutely required.
5. Rotate builder and DB credentials regularly.
6. Mask or avoid sensitive logs.
7. Enable backups and retention for RDS.
8. Monitor auth/audit events and anomaly traffic.

## Open-source release checklist (no secret leaks)

Before pushing public:

1. Ensure `.env` is not tracked:
```bash
git ls-files | rg '^\\.env$'
```
This should output nothing.

2. Ensure only `.env.example` is tracked:
```bash
git ls-files | rg '^\\.env'
```
Expected output: `.env.example` only.

3. Verify staged changes do not include secrets:
```bash
git diff --cached
```

4. Rotate any credential that was ever committed previously.

5. Do not publish account-specific IDs, private endpoints, or internal URLs in docs unless intended.

## Scripts

1. `npm run dev`: run API + UI.
2. `npm run dev:api`: run backend only.
3. `npm run dev:ui`: run frontend only.
4. `npm run storage:setup`: create/validate Postgres schema and tables.
5. `npm run elasticache:provision`: create/reuse Redis serverless cache.
6. `npm run build`: production frontend build.
7. `npm run start`: run backend in non-dev mode.

## Troubleshooting

1. `Origin mismatch`:
Update `ORIGIN` and `WEBAUTHN_ALLOWED_ORIGINS` to exact browser origin.

2. API starts but no Redis in local:
Set `REDIS_REQUIRED=false` for local testing.

3. Safe create returns `400 bad request`:
Check builder creds, chain ID, and RPC URL.

4. KMS errors:
Verify key ID, region, IAM permissions, and key policy.
