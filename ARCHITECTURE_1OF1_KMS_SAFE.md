# 1-of-1 KMS Safe Architecture

This is the current model implemented in `test-passkeys`.

## Objective

`passkey auth -> user-linked KMS signer -> 1-of-1 Safe -> agent automation`

The passkey authorizes sensitive actions at the API layer, while on-chain ownership is a single EOA derived from the user's KMS-backed secp256k1 key.

## Ownership Model

1. Safe owners: exactly 1
2. Owner address: `executionSignerAddress` (generated per user, stored encrypted with AWS KMS)
3. Threshold: `1`

## End-to-End Flow

1. User registers WebAuthn passkey.
2. Backend creates a per-user execution signer private key.
3. Private key is stored as KMS ciphertext (`executionSignerKeyMaterial`).
4. The corresponding EVM address is exposed as the user wallet address.
5. User approves `CREATE_POLYMARKET_SAFE` via passkey assertion.
6. Backend decrypts signer key in-memory, signs relayer request, deploys Safe.
7. Safe remains 1-of-1 with the same KMS signer as owner.
8. Agent lifecycle operations are passkey-authorized and executed by backend services per policy.

## Why this model

1. Cleaner than multi-safe/owner bootstrapping.
2. Deterministic ownership: one user signer -> one Safe owner.
3. Compatible with backend automation while preserving passkey-gated API control.

## Current limits

1. In-memory persistence (demo-only).
2. Policy/risk controls are basic and should be expanded before production.
3. If relayer rejects SAFE-CREATE, deployment fails even when passkey and KMS are valid.

## SDK boundary

1. Safe deployment/execution uses `@polymarket/builder-relayer-client`.
2. `@polymarket/clob-client` is for orderbook/CLOB APIs and trading operations after account setup.
