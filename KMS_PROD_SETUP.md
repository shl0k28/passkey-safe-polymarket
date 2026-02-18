# AWS KMS Production Setup (Execution Signer Keys)

This app now supports KMS-backed custody for per-user execution signer keys.

Key points:

1. Passkey private keys remain on user authenticators (WebAuthn).
2. EVM execution signer keys are generated server-side and encrypted with AWS KMS.
3. Only ciphertext blobs are persisted in app state.

## 1) Create a KMS key (once)

```bash
aws kms create-key \
  --region eu-west-1 \
  --description "Polyhedge test-passkeys execution signer envelope key" \
  --key-usage ENCRYPT_DECRYPT \
  --origin AWS_KMS
```

Create alias:

```bash
aws kms create-alias \
  --region eu-west-1 \
  --alias-name alias/polyhedge-passkey-execution-signer \
  --target-key-id <KEY_ID>
```

This workspace already created:

1. Region: `eu-west-1`
2. Alias: `alias/polyhedge-passkey-execution-signer`
3. KeyId: `60d23c75-ab83-4d4f-8bcb-31961b762080`

## 2) Configure runtime env

```bash
export EXECUTION_SIGNER_CUSTODY_MODE=kms
export EXECUTION_SIGNER_KMS_KEY_ID=alias/polyhedge-passkey-execution-signer
export EXECUTION_SIGNER_KMS_REGION=eu-west-1
export REQUIRE_KMS_FOR_LIVE=true
```

Run:

```bash
cd /Users/shlok/Desktop/shlok/polyhedge-v2/test-passkeys
node server.js
```

## 3) Validate app config

```bash
curl -sS http://localhost:8787/api/config
```

Check:

1. `executionSignerCustodyMode` = `kms`
2. `executionSignerKmsConfigured` = `true`
3. `executionSignerKmsKeyId` shows your alias or masked key id

## 4) IAM least privilege policy (example)

Attach to the app role/user and replace `<ACCOUNT_ID>`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowExecutionSignerKmsOps",
      "Effect": "Allow",
      "Action": [
        "kms:Encrypt",
        "kms:Decrypt",
        "kms:DescribeKey"
      ],
      "Resource": "arn:aws:kms:eu-west-1:<ACCOUNT_ID>:key/60d23c75-ab83-4d4f-8bcb-31961b762080"
    }
  ]
}
```

## 5) Operational notes

1. Use encryption context consistently (this app binds app + user + chain metadata).
2. Rotate KMS keys periodically and re-encrypt stored blobs in batches.
3. Move user/safe/key metadata to durable storage (RDS/DynamoDB) before production launch.
4. Keep `memory` custody disabled in production.
