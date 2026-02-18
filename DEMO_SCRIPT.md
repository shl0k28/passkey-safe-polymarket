# Shareholder Demo Script (5 Minutes)

## Setup

1. Start server: `node server.js`
2. Open: `http://localhost:8787`
3. Confirm top badges show `Mode: live`.

## Script

1. Open with headline:
- "This system lets users create Polymarket automation agents using passkeys."

2. Step 1: Create passkey wallet
- Enter username and click `Create Passkey Wallet`.
- Approve browser passkey prompt.
- Point to metric increase in `Passkey Wallets`.

3. Step 2: Create 1-of-1 Safe
- Select user, click `Authorize + Create Safe`.
- Approve passkey prompt.
- Explain owner model: Safe owner is the user's KMS-backed execution wallet, threshold `1`.

4. Step 3: Launch automation agent
- Fill strategy fields, click `Authorize + Create Agent`.
- Approve passkey prompt.
- Point to `Agents` metric and agent JSON state.

5. Trigger runtime
- Select agent, click `Run Cycle Now`.
- Show generated decision + notional.
- Mention scheduler continues autonomous cycles.

6. Governance control
- Click `Pause Agent (Passkey)`.
- Approve passkey prompt.
- Show status flips to `PAUSED`.

## Key Talking Points

1. User intent and governance are passkey-authorized.
2. Automation is continuous once agent is active.
3. Safe ownership is deterministic per user signer and is passkey-authorized at creation.
4. This MVP can be hardened with AWS KMS, DB persistence, and policy controls.
