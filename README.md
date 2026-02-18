# test-passkeys

Minimal demo for one path only:

`passkey wallet -> KMS-encrypted EOA key -> Polymarket Safe deploy via local client.deploy()`

## Stack

1. Frontend: Vite + React + TypeScript + Chakra UI
2. Backend: Node (`server.js`) with WebAuthn verification
3. Custody: AWS KMS (`Encrypt` + `Decrypt` of generated EOA private key)
4. Safe deploy: `@polymarket/builder-relayer-client` + local builder creds (`BuilderConfig.localBuilderCreds`)

## What it does

1. Register passkey wallet.
2. Generate random EVM private key on server.
3. Encrypt private key with KMS and store ciphertext.
4. Derive user EOA address from decrypted key.
5. Passkey-authorize Safe creation and call `client.deploy()` on Polymarket relayer.

## Install

```bash
cd test-passkeys
npm install --cache .npm-cache
```

## Run

```bash
cd test-passkeys
npm run dev
```

This starts:

1. API at `http://localhost:8787`
2. Vite UI at `http://localhost:5173` (or next free port)

## Required env vars (for live deploy)

1. `EXECUTION_SIGNER_KMS_KEY_ID`
2. `EXECUTION_SIGNER_KMS_REGION`
3. `POLY_BUILDER_API_KEY`
4. `POLY_BUILDER_SECRET`
5. `POLY_BUILDER_PASSPHRASE`

Optional:

1. `POLY_RPC_URL` (defaults to Alchemy from `ALCHEMY_API_KEY` if present, else polygon-rpc)
2. `POLY_RELAYER_URL` (defaults to `https://relayer-v2.polymarket.com`)
3. `SAFE_CREATE_MODE=live|simulate`
4. `WEBAUTHN_ALLOWED_ORIGINS=http://localhost:8787,http://localhost:5173,http://localhost:5174`

## Env fallback loading

Server auto-loads unset env vars from:

1. `../api/.env`
2. `../executor/.env`
3. `../term/.env`

## API endpoints

1. `GET /api/config`
2. `GET /api/accounts`
3. `POST /api/register/options`
4. `POST /api/register/verify`
5. `POST /api/safe/create/options`
6. `POST /api/safe/create/verify`

## Notes

1. State is in-memory (no DB).
2. KMS is envelope encryption for user private keys (not KMS asymmetric key-signing).
3. `simulate` mode skips on-chain deploy and returns deterministic mock safe.
