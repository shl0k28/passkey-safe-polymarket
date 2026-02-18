# MVP Requirements (Bare Minimum)

Goal: demonstrate this message clearly and credibly:

`With your passkeys, you can create Polymarket automation agents.`

## Product Minimum

1. Passkey signup/login (WebAuthn) bound to a user profile.
2. Passkey-authorized Safe creation flow (1-of-1 owner, threshold 1) using a user-linked KMS execution signer.
3. Agent creation flow that is passkey-authorized.
4. Agent runtime that can run unattended cycles (paper mode is acceptable for MVP).
5. Pause/resume control that requires passkey authorization.
6. Visible dashboard with agent status, run history, and key metrics.

## Security Minimum

1. Challenge TTL + one-time challenge usage.
2. WebAuthn verification with `origin`, `rpIdHash`, UP/UV, signature, and signCount replay checks.
3. Rate limiting per IP + per user on auth and execute endpoints.
4. Idempotency key support for execution jobs.
5. Audit log of agent create/toggle/run events.

## Backend Minimum

1. API service for passkey auth, safe orchestration, and agent control.
2. Persistent database for users, passkeys, safes, agents, runs.
3. Worker/scheduler for periodic agent cycles.
4. Secret management for any private signing keys.

## Infra Minimum (AWS)

1. `ECS Fargate` for API + worker containers.
2. `RDS Postgres` for persistent state.
3. `ElastiCache Redis` for queues, locks, and short-lived sessions.
4. `KMS` + `Secrets Manager` for key material and credentials.
5. `CloudWatch` logs + alarms.
6. `ALB` + `Route53` + `ACM` for HTTPS custom domain.

## Non-Goals For MVP

1. Full production strategy engine.
2. Multi-chain routing.
3. Formal policy DSL.
4. Sophisticated backtesting.

## Exit Criteria

1. New user can create passkey wallet in <60 seconds.
2. Same user can create Safe in <90 seconds.
3. Same user can launch agent in <60 seconds with passkey authorization.
4. Agent generates scheduled runs and visible decisions in dashboard.
5. Pause/resume works and is passkey-gated.
