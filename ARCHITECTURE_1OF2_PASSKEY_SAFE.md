# 1-of-2 Passkey + Backend Safe Architecture

This document sketches the end-to-end infrastructure for the model you requested:

- passkey onboarding/authentication for users
- Safe with 2 owners
- threshold = 1 (either owner can execute)
- one owner is user-associated (`user_execution_eoa`)
- one owner is backend automation owner (`privy_server_owner`)
- agent automation executes Polymarket-compatible Safe transactions

## Goal

`passkey -> controls user wallet identity -> controls Safe lifecycle`, while keeping backend automation available through the second owner.

Important tradeoff:

- In `1-of-2`, backend owner can execute without interactive user approval.
- User control is enforced by policy/risk controls and emergency revocation, not by signature threshold.

## High-Level Components

1. `Web Client` (`test-passkeys/public`)
- WebAuthn registration and assertions
- explicit user action for create/execute/revoke
- session and approval UX

2. `Passkey Auth Service` (`test-passkeys/server.js`, split into modules later)
- challenge issuance
- WebAuthn assertion verification
- user/passkey binding

3. `Wallet Orchestrator`
- creates per-user execution signer identity (`user_execution_eoa`)
- deploys Safe
- configures Safe owners and records metadata

4. `Execution Engine`
- receives agent intents
- checks policy limits
- signs/submits relayer transactions from `privy_server_owner`

5. `Policy Engine`
- global controls: max notional/day, allowlist markets/contracts
- user controls: per-market caps, side restrictions, pause windows
- session controls: TTL, allowed actions, nonce

6. `Persistence`
- Postgres: users, credentials, safes, policies, approvals, executions
- Redis: queues, short-lived sessions, idempotency keys

7. `Secrets + Signing`
- KMS/HSM for user execution key encryption/decryption
- Privy server wallet remains second Safe owner

8. `Observability`
- append-only audit logs
- metrics and alerts (failed auth, unusual notional, repeated replays)

## Trust Model

### Owners

1. `Owner A`: `user_execution_eoa`
2. `Owner B`: `privy_server_owner`
3. `threshold`: `1`

### What passkey controls in this model

1. Account bootstrap and binding
2. Safe creation authorization
3. Policy creation/changes
4. Pause/revoke automation
5. High-risk actions requiring step-up

### What passkey does not cryptographically control

1. Direct secp256k1 EOA transaction signing key on the user device
2. Autonomous backend executions when policy allows owner B to act alone

### Privy passkey notes

1. Privy passkeys are a first-class login method for user authentication.
2. A passkey login can be linked to embedded wallets/server-wallet orchestration.
3. For passkey + server-wallet patterns, Privy supports custom auth flow with server-owned signing keys.

## End-to-End Flows

### A) User Onboarding + Safe Creation

```mermaid
sequenceDiagram
  participant U as User Browser
  participant A as Passkey Auth API
  participant O as Wallet Orchestrator
  participant R as Polymarket Relayer
  participant C as Safe Contract

  U->>A: register/options
  A-->>U: WebAuthn challenge
  U->>A: register/verify + attestation
  A-->>U: user account created

  U->>A: safe/create/options
  A-->>U: challenge for CREATE_SAFE
  U->>A: safe/create/verify + assertion
  A->>O: authorize create safe(user_id)
  O->>R: deploy safe for user_execution_eoa
  R->>C: deploy tx
  O->>R: addOwnerWithThreshold(privy_server_owner, 1)
  O->>R: addOwnerWithThreshold(passkey_controller_safe, 1)
  R->>C: owner add tx
  O-->>A: safe metadata
  A-->>U: safe ready
```

### A.1) External Bootstrap (recommended)

When the passkey-controller safe is created outside this service (Privy/AA stack or another wallet service), the orchestration service should call that bootstrap endpoint first, then use the returned controller-safe address as a Safe owner.

In `test-passkeys` this is configurable via:

1. `PASSKEY_CONTROLLER_SAFE_MODE=external`
2. `PASSKEY_CONTROLLER_SAFE_CREATE_URL`

### B) Automation Session Grant

1. User approves automation scope with passkey.
2. Backend mints session token (`session_id`, limits, expiry).
3. Agent can submit jobs only with valid active session.

### C) Agent Execution

```mermaid
sequenceDiagram
  participant G as Agent
  participant E as Execution Engine
  participant P as Policy Engine
  participant R as Polymarket Relayer
  participant C as Safe

  G->>E: submit trade intent (idempotency key)
  E->>P: evaluate(user policy + session limits)
  P-->>E: allow/deny + computed caps
  E->>R: execute as privy_server_owner (SAFE tx)
  R->>C: Safe execution
  E-->>G: tx hash + execution record
```

### D) Emergency Revoke / Kill Switch

1. User passkey action sets `automation_paused=true`.
2. Execution engine rejects all new jobs.
3. Optional on-chain owner rotation/removal job is triggered.

## API Surface (Target)

### Already present in prototype

1. `POST /api/safe/create/options`
2. `POST /api/safe/create/verify`
3. `POST /api/safe/execute/options`
4. `POST /api/safe/execute/verify`

### Add for production

1. `POST /api/automation/session/options`
2. `POST /api/automation/session/verify`
3. `POST /api/automation/session/revoke`
4. `POST /api/agent/jobs`
5. `GET /api/agent/jobs/:id`
6. `POST /api/safe/policy/update/options`
7. `POST /api/safe/policy/update/verify`
8. `POST /api/safe/pause/options`
9. `POST /api/safe/pause/verify`

## Data Model (Target Tables)

1. `users`
- `id`, `username`, `created_at`, `status`

2. `passkey_credentials`
- `user_id`, `credential_id`, `public_key`, `sign_count`, `origin`, `rp_id`

3. `safe_accounts`
- `user_id`, `safe_address`, `owner_a`, `owner_b`, `threshold`, `chain_id`, `mode`

4. `user_execution_keys`
- `user_id`, `kms_key_id`, `encrypted_key_blob`, `rotation_version`

5. `automation_sessions`
- `id`, `user_id`, `scope_json`, `expires_at`, `revoked_at`

6. `policy_profiles`
- `user_id`, `max_order_notional`, `daily_notional_cap`, `allowed_markets_json`, `paused`

7. `execution_jobs`
- `id`, `user_id`, `session_id`, `intent_hash`, `status`, `tx_hash`, `error`

8. `audit_events`
- `id`, `user_id`, `event_type`, `payload_json`, `created_at`

## Security Controls

1. Mandatory
- strict challenge TTL and one-time use
- origin and rpId pinning
- replay protection (`sign_count`, job idempotency)
- per-user and global rate limiting
- allowlist validation for contract targets

2. Strongly recommended
- passkey step-up for policy changes and withdrawals
- circuit breaker on abnormal loss/notional
- immutable audit log shipping
- owner rotation playbooks

## Rollout Plan

1. Phase 1: Persisted auth + safe state
- move in-memory maps to DB
- add KMS storage for user execution keys

2. Phase 2: Policy/session layer
- implement automation sessions + revocation
- enforce policy before execution

3. Phase 3: Agent queue
- async job workers
- retries with idempotency and dead-letter queue

4. Phase 4: Hardening
- monitoring, alerting, incident runbooks
- key rotation and safe owner rotation flows

## What this repo currently maps to

1. `server.js` already has:
- passkey verification
- safe create (live/simulate)
- safe execute (live)

2. Missing for production:
- durable DB
- policy/session tables and checks
- KMS-backed key custody
- audited queue-based agent execution
