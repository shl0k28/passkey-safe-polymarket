#!/usr/bin/env node

const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const path = require('path');
const { URL } = require('url');

const MONOREPO_ROOT = path.resolve(__dirname, '..');

function parseEnvLine(rawLine) {
  const line = String(rawLine || '').trim();
  if (!line || line.startsWith('#')) return null;

  const equalsIdx = line.indexOf('=');
  if (equalsIdx <= 0) return null;

  const key = line.slice(0, equalsIdx).trim();
  if (!key) return null;

  let value = line.slice(equalsIdx + 1).trim();
  if (
    (value.startsWith('"') && value.endsWith('"')) ||
    (value.startsWith("'") && value.endsWith("'"))
  ) {
    value = value.slice(1, -1);
  }

  return { key, value };
}

function loadEnvFallbackFromFiles(filePaths) {
  const loaded = [];

  for (const filePath of filePaths) {
    if (!fs.existsSync(filePath)) continue;

    const raw = fs.readFileSync(filePath, 'utf8');
    for (const rawLine of raw.split(/\r?\n/)) {
      const entry = parseEnvLine(rawLine);
      if (!entry) continue;
      if (process.env[entry.key] == null || process.env[entry.key] === '') {
        process.env[entry.key] = entry.value;
      }
    }
    loaded.push(filePath);
  }

  return loaded;
}

const LOADED_ENV_FILES = loadEnvFallbackFromFiles([
  path.join(MONOREPO_ROOT, 'api', '.env'),
  path.join(MONOREPO_ROOT, 'executor', '.env'),
  path.join(MONOREPO_ROOT, 'term', '.env'),
]);

const PORT = Number(process.env.PORT || 8787);
const RP_ID = process.env.RP_ID || 'localhost';
const ORIGIN = process.env.ORIGIN || `http://localhost:${PORT}`;
const WEBAUTHN_ALLOWED_ORIGINS_RAW = String(process.env.WEBAUTHN_ALLOWED_ORIGINS || '').trim();
const WEBAUTHN_ALLOW_LOCALHOST_DEV_ORIGINS =
  String(process.env.WEBAUTHN_ALLOW_LOCALHOST_DEV_ORIGINS || 'true').trim().toLowerCase() !==
  'false';

const CHALLENGE_TTL_MS = 5 * 60 * 1000;

const PUBLIC_DIR = path.join(__dirname, 'public');
const DIST_DIR = path.join(__dirname, 'dist');
const STATIC_DIR = fs.existsSync(DIST_DIR) ? DIST_DIR : PUBLIC_DIR;

const POLY_RELAYER_URL = process.env.POLY_RELAYER_URL || 'https://relayer-v2.polymarket.com';
const POLY_CHAIN_ID = Number(process.env.POLY_CHAIN_ID || 137);

const ALCHEMY_API_KEY = process.env.ALCHEMY_API_KEY || process.env.ALCHEMY_APP_ID || '';
const DEFAULT_ALCHEMY_POLYGON_RPC_URL = ALCHEMY_API_KEY
  ? `https://polygon-mainnet.g.alchemy.com/v2/${ALCHEMY_API_KEY}`
  : '';

const POLY_RPC_URL = (
  process.env.POLY_RPC_URL ||
  process.env.POLYGON_RPC_URL ||
  DEFAULT_ALCHEMY_POLYGON_RPC_URL ||
  'https://polygon-rpc.com'
).trim();

const POLY_RPC_SOURCE = process.env.POLY_RPC_URL
  ? 'POLY_RPC_URL'
  : process.env.POLYGON_RPC_URL
    ? 'POLYGON_RPC_URL'
    : DEFAULT_ALCHEMY_POLYGON_RPC_URL
      ? 'ALCHEMY_API_KEY'
      : 'default_polygon_rpc';

const POLY_BUILDER_API_KEY = String(process.env.POLY_BUILDER_API_KEY || '').trim();
const POLY_BUILDER_SECRET = String(process.env.POLY_BUILDER_SECRET || '').trim();
const POLY_BUILDER_PASSPHRASE = String(process.env.POLY_BUILDER_PASSPHRASE || '').trim();

const EXECUTION_SIGNER_KMS_KEY_ID = String(
  process.env.EXECUTION_SIGNER_KMS_KEY_ID ||
    process.env.PASSKEY_EOA_KMS_KEY_ID ||
    process.env.KMS_KEY_ID ||
    ''
).trim();

const EXECUTION_SIGNER_KMS_REGION = String(
  process.env.EXECUTION_SIGNER_KMS_REGION ||
    process.env.AWS_REGION ||
    process.env.AWS_DEFAULT_REGION ||
    ''
).trim();

const EXECUTION_SIGNER_KMS_CONTEXT_APP = String(
  process.env.EXECUTION_SIGNER_KMS_CONTEXT_APP || 'polyhedge-test-passkeys'
).trim();

const SAFE_CREATE_MODE_EXPLICIT = String(process.env.SAFE_CREATE_MODE || '').trim().toLowerCase();

const usersByUsername = new Map();
const pendingChallenges = new Map();

let cachedKmsDeps = null;
let cachedKmsClient = null;
let cachedSafeDeps = null;

function normalizeOrigin(value) {
  const raw = String(value || '').trim();
  if (!raw) return '';
  try {
    return new URL(raw).origin;
  } catch {
    return '';
  }
}

function parseAllowedWebAuthnOrigins() {
  const origins = new Set();
  const primaryOrigin = normalizeOrigin(ORIGIN);
  if (primaryOrigin) origins.add(primaryOrigin);

  if (WEBAUTHN_ALLOWED_ORIGINS_RAW) {
    for (const item of WEBAUTHN_ALLOWED_ORIGINS_RAW.split(',')) {
      const normalized = normalizeOrigin(item);
      if (normalized) origins.add(normalized);
    }
  }

  if (RP_ID === 'localhost' && WEBAUTHN_ALLOW_LOCALHOST_DEV_ORIGINS) {
    origins.add('http://localhost:5173');
    origins.add('http://localhost:5174');
    origins.add('http://localhost:5175');
  }

  return Array.from(origins);
}

const WEBAUTHN_ALLOWED_ORIGINS = parseAllowedWebAuthnOrigins();

function isWebAuthnOriginAllowed(receivedOrigin) {
  const normalized = normalizeOrigin(receivedOrigin);
  if (!normalized) return false;
  return WEBAUTHN_ALLOWED_ORIGINS.includes(normalized);
}

function safeCreateMode() {
  if (SAFE_CREATE_MODE_EXPLICIT === 'live' || SAFE_CREATE_MODE_EXPLICIT === 'simulate') {
    return SAFE_CREATE_MODE_EXPLICIT;
  }
  if (isBuilderCredsConfigured() && isKmsConfigured()) {
    return 'live';
  }
  return 'simulate';
}

function isBuilderCredsConfigured() {
  return Boolean(POLY_BUILDER_API_KEY && POLY_BUILDER_SECRET && POLY_BUILDER_PASSPHRASE);
}

function isKmsConfigured() {
  return Boolean(EXECUTION_SIGNER_KMS_KEY_ID && EXECUTION_SIGNER_KMS_REGION);
}

function validUsername(username) {
  return typeof username === 'string' && /^[a-zA-Z0-9_.-]{3,32}$/.test(username);
}

function toBase64Url(value) {
  const buffer = Buffer.isBuffer(value) ? value : Buffer.from(value);
  return buffer
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function fromBase64Url(value) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error('Expected a base64url string');
  }
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4 || 4)) % 4);
  return Buffer.from(padded, 'base64');
}

function timingSafeEqualBase64Url(a, b) {
  const left = fromBase64Url(a);
  const right = fromBase64Url(b);
  if (left.length !== right.length) {
    return false;
  }
  return crypto.timingSafeEqual(left, right);
}

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest();
}

function walletAddressFromSpki(spkiBuffer) {
  const hashHex = sha256(spkiBuffer).toString('hex');
  return `0x${hashHex.slice(-40)}`;
}

function spkiToPem(spkiBuffer) {
  const b64 = spkiBuffer.toString('base64').match(/.{1,64}/g).join('\n');
  return `-----BEGIN PUBLIC KEY-----\n${b64}\n-----END PUBLIC KEY-----\n`;
}

function normalizePrivateKeyHex(value) {
  const key = String(value || '').trim().toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(key)) {
    throw new Error('Invalid private key format');
  }
  if (key === `0x${'0'.repeat(64)}`) {
    throw new Error('Private key cannot be zero');
  }
  return key;
}

function generatePrivateKeyHex() {
  let key = crypto.randomBytes(32);
  while (key.equals(Buffer.alloc(32))) {
    key = crypto.randomBytes(32);
  }
  return `0x${key.toString('hex')}`;
}

function maskRpcUrlForDisplay(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.hostname.endsWith('alchemy.com')) {
      return `${parsed.origin}/v2/<redacted>`;
    }
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return rawUrl;
  }
}

function maskKeyIdForDisplay(keyId) {
  const value = String(keyId || '').trim();
  if (!value) return '';
  if (value.startsWith('alias/')) return value;
  if (value.startsWith('arn:')) {
    const parts = value.split('/');
    const last = parts[parts.length - 1] || value;
    return `arn:.../${last}`;
  }
  if (value.length <= 12) return value;
  return `${value.slice(0, 6)}...${value.slice(-6)}`;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';

    req.on('data', (chunk) => {
      body += chunk;
      if (body.length > 1024 * 1024) {
        reject(new Error('Request body too large'));
        req.destroy();
      }
    });

    req.on('end', () => {
      if (!body) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(body));
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });

    req.on('error', (error) => reject(error));
  });
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendError(res, statusCode, message, details) {
  sendJson(res, statusCode, {
    ok: false,
    error: message,
    details: details || null,
  });
}

function debugLog(stage, payload) {
  const ts = new Date().toISOString();
  if (payload === undefined) {
    console.log(`[test-passkeys][${ts}] ${stage}`);
    return;
  }
  console.log(`[test-passkeys][${ts}] ${stage}`, payload);
}

function formatError(error) {
  if (!error) return { message: 'Unknown error' };
  const message = error?.message || String(error);
  const detail = {
    message,
    name: error?.name || null,
    status: error?.status || null,
    statusCode: error?.statusCode || null,
    code: error?.code || null,
    stackTop: typeof error?.stack === 'string' ? error.stack.split('\n').slice(0, 4).join('\n') : null,
  };
  if (error?.response && typeof error.response === 'object') {
    detail.response = {
      status: error.response.status || null,
      data: error.response.data || null,
    };
  }
  return detail;
}

async function withTimeout(promise, timeoutMs, label) {
  let timeoutId;
  const timeoutPromise = new Promise((_, reject) => {
    timeoutId = setTimeout(() => {
      reject(new Error(`${label} timed out after ${timeoutMs}ms`));
    }, timeoutMs);
  });

  try {
    return await Promise.race([promise, timeoutPromise]);
  } finally {
    clearTimeout(timeoutId);
  }
}

function cleanupExpiredChallenges() {
  const now = Date.now();
  for (const [challengeId, challenge] of pendingChallenges.entries()) {
    if (challenge.expiresAt <= now) {
      pendingChallenges.delete(challengeId);
    }
  }
}

function newChallengeRecord(type, data) {
  const challengeId = toBase64Url(crypto.randomBytes(16));
  pendingChallenges.set(challengeId, {
    type,
    ...data,
    expiresAt: Date.now() + CHALLENGE_TTL_MS,
  });
  return challengeId;
}

function parseClientData(clientDataB64u) {
  const bytes = fromBase64Url(clientDataB64u);
  const text = bytes.toString('utf8');
  return { raw: bytes, parsed: JSON.parse(text) };
}

function parseAuthenticatorData(authDataB64u) {
  const buffer = fromBase64Url(authDataB64u);
  if (buffer.length < 37) {
    throw new Error('Invalid authenticatorData length');
  }

  return {
    raw: buffer,
    rpIdHash: buffer.subarray(0, 32),
    flags: buffer[32],
    signCount: buffer.readUInt32BE(33),
  };
}

function hashChallengePayload(payload) {
  return toBase64Url(sha256(Buffer.from(JSON.stringify(payload), 'utf8')));
}

function buildAssertionPublicKeyOptions(user, challenge) {
  return {
    challenge,
    rpId: RP_ID,
    allowCredentials: [{ type: 'public-key', id: user.credentialId }],
    timeout: 60_000,
    userVerification: 'required',
  };
}

function verifyWebAuthnAssertion(user, expectedChallenge, assertion) {
  const response = assertion?.response || {};
  const assertionCredentialId = String(assertion?.rawId || assertion?.id || '');

  if (!assertionCredentialId || !timingSafeEqualBase64Url(assertionCredentialId, user.credentialId)) {
    throw new Error('Assertion credential id mismatch');
  }
  if (!response.clientDataJSON || !response.authenticatorData || !response.signature) {
    throw new Error('Assertion response is incomplete');
  }

  const { raw: clientDataRaw, parsed: clientData } = parseClientData(response.clientDataJSON);

  if (clientData.type !== 'webauthn.get') {
    throw new Error('clientData type must be webauthn.get');
  }
  if (!timingSafeEqualBase64Url(clientData.challenge, expectedChallenge)) {
    throw new Error('Challenge mismatch');
  }
  if (!isWebAuthnOriginAllowed(clientData.origin)) {
    throw new Error(
      `Origin mismatch. Allowed: ${WEBAUTHN_ALLOWED_ORIGINS.join(', ')}, received ${clientData.origin}`
    );
  }

  const authData = parseAuthenticatorData(response.authenticatorData);
  const expectedRpIdHash = sha256(Buffer.from(RP_ID, 'utf8'));

  if (!crypto.timingSafeEqual(authData.rpIdHash, expectedRpIdHash)) {
    throw new Error('rpIdHash mismatch');
  }

  const userPresent = (authData.flags & 0x01) !== 0;
  const userVerified = (authData.flags & 0x04) !== 0;

  if (!userPresent) throw new Error('User presence flag (UP) was not set');
  if (!userVerified) throw new Error('User verification flag (UV) was not set');

  const signedPayload = Buffer.concat([authData.raw, sha256(clientDataRaw)]);
  const signature = fromBase64Url(response.signature);
  const validSignature = crypto.verify('sha256', signedPayload, user.publicKeyPem, signature);

  if (!validSignature) {
    throw new Error('Signature verification failed');
  }

  if ((authData.signCount !== 0 || user.signCount !== 0) && authData.signCount <= user.signCount) {
    throw new Error('Non-increasing signCount detected (possible credential clone or replay)');
  }

  user.signCount = authData.signCount;

  return {
    signCount: authData.signCount,
    clientDataJSON: response.clientDataJSON,
    authenticatorData: response.authenticatorData,
    signature: response.signature,
  };
}

function getSafeCreateIntent(user) {
  return {
    action: 'CREATE_POLYMARKET_SAFE',
    username: user.username,
    passkeyWalletAddress: user.address,
    passkeyIdentityAddress: user.passkeyIdentityAddress || null,
    safeOwnerAddress: user.address,
    ownershipModel: '1-of-1',
    chainId: POLY_CHAIN_ID,
    mode: safeCreateMode(),
    nonce: toBase64Url(crypto.randomBytes(12)),
    issuedAt: new Date().toISOString(),
  };
}

function executionSignerKmsContextForUser(user) {
  return {
    app: EXECUTION_SIGNER_KMS_CONTEXT_APP,
    username: String(user.username || ''),
    userId: String(user.userId || ''),
    chainId: String(POLY_CHAIN_ID),
  };
}

function loadKmsDeps() {
  if (cachedKmsDeps) return cachedKmsDeps;

  try {
    const kms = require('@aws-sdk/client-kms');
    cachedKmsDeps = {
      KMSClient: kms.KMSClient,
      EncryptCommand: kms.EncryptCommand,
      DecryptCommand: kms.DecryptCommand,
    };
  } catch {
    throw new Error('Missing dependency @aws-sdk/client-kms. Run npm install in test-passkeys.');
  }

  return cachedKmsDeps;
}

function getKmsClient() {
  if (!isKmsConfigured()) {
    throw new Error(
      'Missing EXECUTION_SIGNER_KMS_KEY_ID or EXECUTION_SIGNER_KMS_REGION. KMS custody is required.'
    );
  }

  if (cachedKmsClient) return cachedKmsClient;
  const { KMSClient } = loadKmsDeps();
  cachedKmsClient = new KMSClient({ region: EXECUTION_SIGNER_KMS_REGION });
  return cachedKmsClient;
}

async function encryptExecutionSignerPrivateKeyWithKms(user, privateKeyHex) {
  const key = normalizePrivateKeyHex(privateKeyHex);
  const kmsClient = getKmsClient();
  const { EncryptCommand } = loadKmsDeps();
  const encryptionContext = executionSignerKmsContextForUser(user);

  const response = await kmsClient.send(
    new EncryptCommand({
      KeyId: EXECUTION_SIGNER_KMS_KEY_ID,
      Plaintext: Buffer.from(key, 'utf8'),
      EncryptionContext: encryptionContext,
    })
  );

  if (!response.CiphertextBlob) {
    throw new Error('KMS encryption returned empty CiphertextBlob');
  }

  return {
    provider: 'aws-kms',
    keyId: response.KeyId || EXECUTION_SIGNER_KMS_KEY_ID,
    region: EXECUTION_SIGNER_KMS_REGION,
    ciphertextB64: Buffer.from(response.CiphertextBlob).toString('base64'),
    encryptionContext,
    createdAt: new Date().toISOString(),
  };
}

async function decryptExecutionSignerPrivateKeyFromKms(user, keyMaterial) {
  if (!keyMaterial || keyMaterial.provider !== 'aws-kms') {
    throw new Error('Missing KMS key material for user');
  }

  const ciphertextB64 = String(keyMaterial.ciphertextB64 || '').trim();
  if (!ciphertextB64) {
    throw new Error('Missing KMS ciphertext payload');
  }

  const kmsClient = getKmsClient();
  const { DecryptCommand } = loadKmsDeps();

  const response = await kmsClient.send(
    new DecryptCommand({
      CiphertextBlob: Buffer.from(ciphertextB64, 'base64'),
      EncryptionContext: keyMaterial.encryptionContext || executionSignerKmsContextForUser(user),
      KeyId: keyMaterial.keyId || EXECUTION_SIGNER_KMS_KEY_ID,
    })
  );

  if (!response.Plaintext) {
    throw new Error('KMS decryption returned empty Plaintext');
  }

  return normalizePrivateKeyHex(Buffer.from(response.Plaintext).toString('utf8'));
}

function loadSafeDeps() {
  if (cachedSafeDeps) return cachedSafeDeps;

  try {
    const { RelayClient, RelayerTxType } = require('@polymarket/builder-relayer-client');
    const { deriveSafe } = require('@polymarket/builder-relayer-client/dist/builder/derive');
    const { getContractConfig } = require('@polymarket/builder-relayer-client/dist/config');
    const { BuilderConfig } = require('@polymarket/builder-signing-sdk');
    const { ethers } = require('ethers');

    cachedSafeDeps = {
      RelayClient,
      RelayerTxType,
      deriveSafe,
      getContractConfig,
      BuilderConfig,
      ethers,
    };
  } catch {
    throw new Error(
      'Missing Safe deployment dependencies. Run npm install in test-passkeys (including ethers).' 
    );
  }

  return cachedSafeDeps;
}

function readBuilderCreds() {
  if (!isBuilderCredsConfigured()) {
    throw new Error(
      'Missing POLY_BUILDER_API_KEY/POLY_BUILDER_SECRET/POLY_BUILDER_PASSPHRASE env vars for local signing.'
    );
  }

  return {
    key: POLY_BUILDER_API_KEY,
    secret: POLY_BUILDER_SECRET,
    passphrase: POLY_BUILDER_PASSPHRASE,
  };
}

function getUserSafeView(user) {
  return {
    username: user.username,
    address: user.address,
    passkeyIdentityAddress: user.passkeyIdentityAddress,
    credentialId: user.credentialId,
    signCount: user.signCount,
    createdAt: user.createdAt,
    kms: {
      provider: user.kms?.provider || null,
      keyId: maskKeyIdForDisplay(user.kms?.keyId || ''),
      region: user.kms?.region || null,
      createdAt: user.kms?.createdAt || null,
    },
    safe: user.safe || null,
  };
}

async function createKmsWalletForUser(user) {
  if (user.kms && user.address) {
    return;
  }

  const privateKeyHex = generatePrivateKeyHex();
  const keyMaterial = await encryptExecutionSignerPrivateKeyWithKms(user, privateKeyHex);

  const { ethers } = loadSafeDeps();
  const wallet = new ethers.Wallet(privateKeyHex);

  user.kms = keyMaterial;
  user.address = wallet.address;
}

async function createSafeSimulated(user) {
  const safeSeed = `simulated-safe:${user.address.toLowerCase()}:${POLY_CHAIN_ID}`;
  const safeAddress = `0x${sha256(Buffer.from(safeSeed, 'utf8')).toString('hex').slice(-40)}`;

  user.safe = {
    safeAddress,
    expectedSafeAddress: safeAddress,
    mode: 'simulate',
    chainId: POLY_CHAIN_ID,
    owners: [user.address],
    threshold: '1',
    ownershipModel: '1-of-1',
    safeOwnerAddress: user.address,
    passkeyWalletAddress: user.address,
    deployedAt: new Date().toISOString(),
    deploymentTxHash: null,
    alreadyExisted: false,
    relayerUrl: POLY_RELAYER_URL,
    note:
      'Simulation mode only. Set SAFE_CREATE_MODE=live and provide POLY_BUILDER_* + KMS env vars for on-chain deployment.',
  };

  return user.safe;
}

async function deploySafeLive(user) {
  if (POLY_CHAIN_ID !== 137) {
    throw new Error('This server currently supports Polygon deployment only (POLY_CHAIN_ID=137).');
  }

  const deps = loadSafeDeps();
  const { ethers, RelayClient, RelayerTxType, BuilderConfig, deriveSafe, getContractConfig } = deps;

  if (!isKmsConfigured()) {
    throw new Error('KMS configuration missing. Cannot deploy live safe.');
  }

  const privateKeyHex = await decryptExecutionSignerPrivateKeyFromKms(user, user.kms);
  const provider = new ethers.providers.JsonRpcProvider(POLY_RPC_URL);
  const wallet = new ethers.Wallet(privateKeyHex, provider);

  user.address = wallet.address;

  const builderConfig = new BuilderConfig({
    localBuilderCreds: readBuilderCreds(),
  });

  const client = new RelayClient(
    POLY_RELAYER_URL,
    POLY_CHAIN_ID,
    wallet,
    builderConfig,
    RelayerTxType.SAFE
  );

  const factoryAddress = getContractConfig(POLY_CHAIN_ID).SafeContracts.SafeFactory;
  const expectedSafeAddress = deriveSafe(wallet.address, factoryAddress);

  debugLog('safe:deploy:start', {
    username: user.username,
    ownerAddress: wallet.address,
    expectedSafeAddress,
    chainId: POLY_CHAIN_ID,
  });

  const alreadyDeployed = await client.getDeployed(expectedSafeAddress).catch(() => false);

  let safeAddress = expectedSafeAddress;
  let deploymentTxHash = null;

  if (!alreadyDeployed) {
    const response = await client.deploy();
    const result = await withTimeout(response.wait(), 180_000, 'safe deployment');
    if (!result) {
      throw new Error('Safe deployment returned no result');
    }
    safeAddress = result.proxyAddress || expectedSafeAddress;
    deploymentTxHash = result.transactionHash || null;
  }

  const safeAbi = [
    'function getOwners() view returns (address[])',
    'function getThreshold() view returns (uint256)',
  ];

  const safeContract = new ethers.Contract(safeAddress, safeAbi, provider);
  const owners = await safeContract.getOwners();
  const threshold = await safeContract.getThreshold();

  user.safe = {
    safeAddress,
    expectedSafeAddress,
    mode: 'live',
    chainId: POLY_CHAIN_ID,
    owners,
    threshold: threshold.toString(),
    ownershipModel: '1-of-1',
    safeOwnerAddress: wallet.address,
    passkeyWalletAddress: user.address,
    deployedAt: new Date().toISOString(),
    deploymentTxHash,
    alreadyExisted: alreadyDeployed,
    relayerUrl: POLY_RELAYER_URL,
    rpcUrlDisplay: maskRpcUrlForDisplay(POLY_RPC_URL),
    builderSignMode: 'local',
  };

  debugLog('safe:deploy:done', {
    username: user.username,
    safeAddress,
    deploymentTxHash,
    alreadyExisted: alreadyDeployed,
  });

  return user.safe;
}

async function createOrGetSafeForUser(user) {
  if (user.safe && user.safe.safeAddress) {
    return {
      ...user.safe,
      alreadyExisted: true,
    };
  }

  if (safeCreateMode() === 'simulate') {
    return createSafeSimulated(user);
  }

  return deploySafeLive(user);
}

async function handleRegisterOptions(req, res) {
  const body = await readJsonBody(req);
  const username = String(body.username || '').trim();

  if (!validUsername(username)) {
    sendError(res, 400, 'Username must match [a-zA-Z0-9_.-] and be 3-32 chars');
    return;
  }
  if (usersByUsername.has(username)) {
    sendError(res, 409, 'Username already has a registered passkey wallet');
    return;
  }

  const challenge = toBase64Url(crypto.randomBytes(32));
  const userId = toBase64Url(crypto.randomBytes(16));
  const challengeId = newChallengeRecord('register', { username, challenge, userId });

  sendJson(res, 200, {
    ok: true,
    challengeId,
    publicKey: {
      challenge,
      rp: {
        id: RP_ID,
        name: 'In-House Passkey Wallet',
      },
      user: {
        id: userId,
        name: username,
        displayName: username,
      },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      timeout: 60_000,
      attestation: 'none',
      authenticatorSelection: {
        residentKey: 'required',
        userVerification: 'required',
      },
    },
  });
}

async function handleRegisterVerify(req, res) {
  const body = await readJsonBody(req);
  const challengeId = String(body.challengeId || '');
  const challenge = pendingChallenges.get(challengeId);

  if (!challenge || challenge.type !== 'register') {
    sendError(res, 400, 'Unknown or expired register challenge');
    return;
  }

  const credential = body.credential || {};
  const response = credential.response || {};

  try {
    if (credential.type !== 'public-key') {
      throw new Error('Credential type must be public-key');
    }
    if (!response.clientDataJSON) {
      throw new Error('Missing clientDataJSON');
    }
    if (!response.publicKey) {
      throw new Error('Browser did not expose credential public key (getPublicKey unsupported)');
    }

    const { parsed: clientData } = parseClientData(response.clientDataJSON);

    if (clientData.type !== 'webauthn.create') {
      throw new Error('clientData type must be webauthn.create');
    }
    if (!timingSafeEqualBase64Url(clientData.challenge, challenge.challenge)) {
      throw new Error('Challenge mismatch');
    }
    if (!isWebAuthnOriginAllowed(clientData.origin)) {
      throw new Error(
        `Origin mismatch. Allowed: ${WEBAUTHN_ALLOWED_ORIGINS.join(', ')}, received ${clientData.origin}`
      );
    }

    const spki = fromBase64Url(response.publicKey);
    const passkeyIdentityAddress = walletAddressFromSpki(spki);

    const user = {
      username: challenge.username,
      userId: challenge.userId,
      credentialId: String(credential.rawId || credential.id || ''),
      publicKeySpki: toBase64Url(spki),
      publicKeyPem: spkiToPem(spki),
      signCount: 0,
      createdAt: new Date().toISOString(),
      passkeyIdentityAddress,
      address: null,
      kms: null,
      safe: null,
    };

    if (!user.credentialId) {
      throw new Error('Credential id is required');
    }

    await createKmsWalletForUser(user);

    usersByUsername.set(user.username, user);
    pendingChallenges.delete(challengeId);

    sendJson(res, 200, {
      ok: true,
      account: getUserSafeView(user),
    });
  } catch (error) {
    pendingChallenges.delete(challengeId);
    sendError(res, 400, error.message, formatError(error));
  }
}

async function handleSafeCreateOptions(req, res) {
  const body = await readJsonBody(req);
  const username = String(body.username || '').trim();
  const user = usersByUsername.get(username);

  if (!user) {
    sendError(res, 404, 'No passkey wallet found for username');
    return;
  }

  const safeIntent = getSafeCreateIntent(user);
  const challenge = hashChallengePayload(safeIntent);
  const challengeId = newChallengeRecord('safe-create', {
    username,
    challenge,
    safeIntent,
  });

  sendJson(res, 200, {
    ok: true,
    challengeId,
    safeIntent,
    publicKey: buildAssertionPublicKeyOptions(user, challenge),
  });
}

async function handleSafeCreateVerify(req, res) {
  const body = await readJsonBody(req);
  const challengeId = String(body.challengeId || '');
  const challenge = pendingChallenges.get(challengeId);

  if (!challenge || challenge.type !== 'safe-create') {
    sendError(res, 400, 'Unknown or expired safe create challenge');
    return;
  }

  const user = usersByUsername.get(challenge.username);
  if (!user) {
    pendingChallenges.delete(challengeId);
    sendError(res, 404, 'User no longer exists');
    return;
  }

  try {
    debugLog('safe:create:verify:start', { username: user.username });

    const assertionProof = verifyWebAuthnAssertion(user, challenge.challenge, body.assertion || {});

    pendingChallenges.delete(challengeId);

    const safe = await createOrGetSafeForUser(user);

    sendJson(res, 200, {
      ok: true,
      safe,
      authorization: {
        action: 'CREATE_POLYMARKET_SAFE',
        username: user.username,
        verifiedAt: new Date().toISOString(),
        webauthn: assertionProof,
      },
    });
  } catch (error) {
    pendingChallenges.delete(challengeId);
    const details = formatError(error);
    debugLog('safe:create:verify:error', details);
    sendError(res, 400, error.message || 'Safe create failed', details);
  }
}

function handleAccounts(res) {
  const accounts = Array.from(usersByUsername.values()).map(getUserSafeView);
  sendJson(res, 200, { ok: true, accounts });
}

function handleConfig(res) {
  sendJson(res, 200, {
    ok: true,
    safeCreateMode: safeCreateMode(),
    safeOwnershipModel: '1-of-1',
    chainId: POLY_CHAIN_ID,
    relayerUrl: POLY_RELAYER_URL,
    rpcSource: POLY_RPC_SOURCE,
    rpcUrlDisplay: maskRpcUrlForDisplay(POLY_RPC_URL),
    kmsConfigured: isKmsConfigured(),
    kmsRegion: EXECUTION_SIGNER_KMS_REGION || null,
    kmsKeyId: maskKeyIdForDisplay(EXECUTION_SIGNER_KMS_KEY_ID),
    builderCredentialsConfigured: isBuilderCredsConfigured(),
    builderSignMode: 'local',
    webauthnAllowedOrigins: WEBAUTHN_ALLOWED_ORIGINS,
    uiStaticSource: STATIC_DIR === DIST_DIR ? 'dist' : 'public',
    loadedEnvFiles: LOADED_ENV_FILES,
  });
}

function serveStaticFile(pathname, res) {
  const cleanPath = pathname === '/' ? '/index.html' : pathname;
  const fullPath = path.normalize(path.join(STATIC_DIR, cleanPath));

  if (!fullPath.startsWith(STATIC_DIR)) {
    sendError(res, 403, 'Invalid path');
    return;
  }

  const sendFile = (targetPath) => {
    fs.readFile(targetPath, (error, content) => {
      if (error) {
        sendError(res, 404, 'Not found');
        return;
      }

      const extension = path.extname(targetPath).toLowerCase();
      const mimeTypes = {
        '.html': 'text/html; charset=utf-8',
        '.js': 'application/javascript; charset=utf-8',
        '.mjs': 'application/javascript; charset=utf-8',
        '.css': 'text/css; charset=utf-8',
        '.json': 'application/json; charset=utf-8',
        '.svg': 'image/svg+xml',
        '.png': 'image/png',
        '.jpg': 'image/jpeg',
        '.jpeg': 'image/jpeg',
        '.woff2': 'font/woff2',
      };

      res.writeHead(200, {
        'Content-Type': mimeTypes[extension] || 'application/octet-stream',
        'Cache-Control': 'no-store',
      });
      res.end(content);
    });
  };

  fs.readFile(fullPath, (error) => {
    if (!error) {
      sendFile(fullPath);
      return;
    }

    if (STATIC_DIR === DIST_DIR) {
      const spaEntry = path.join(DIST_DIR, 'index.html');
      sendFile(spaEntry);
      return;
    }

    sendError(res, 404, 'Not found');
  });
}

const server = http.createServer(async (req, res) => {
  cleanupExpiredChallenges();

  const requestUrl = new URL(req.url, ORIGIN);
  const { pathname } = requestUrl;

  try {
    if (req.method === 'GET' && pathname === '/api/config') {
      handleConfig(res);
      return;
    }
    if (req.method === 'GET' && pathname === '/api/accounts') {
      handleAccounts(res);
      return;
    }
    if (req.method === 'POST' && pathname === '/api/register/options') {
      await handleRegisterOptions(req, res);
      return;
    }
    if (req.method === 'POST' && pathname === '/api/register/verify') {
      await handleRegisterVerify(req, res);
      return;
    }
    if (req.method === 'POST' && pathname === '/api/safe/create/options') {
      await handleSafeCreateOptions(req, res);
      return;
    }
    if (req.method === 'POST' && pathname === '/api/safe/create/verify') {
      await handleSafeCreateVerify(req, res);
      return;
    }

    if (req.method === 'GET') {
      serveStaticFile(pathname, res);
      return;
    }

    sendError(res, 405, 'Method not allowed');
  } catch (error) {
    sendError(res, 500, error?.message || 'Internal server error', formatError(error));
  }
});

server.listen(PORT, () => {
  console.log(`[test-passkeys] Running at ${ORIGIN}`);
  console.log(`[test-passkeys] RP_ID=${RP_ID}`);
  console.log(`[test-passkeys] SAFE_CREATE_MODE=${safeCreateMode()}`);
  console.log(`[test-passkeys] SAFE_OWNERSHIP_MODEL=1-of-1 (KMS wallet owner)`);
  console.log(`[test-passkeys] BUILDER_SIGN_MODE=local`);
  console.log(`[test-passkeys] BUILDER_CREDS_CONFIGURED=${isBuilderCredsConfigured()}`);
  console.log(`[test-passkeys] POLY_RELAYER_URL=${POLY_RELAYER_URL}`);
  console.log(`[test-passkeys] POLY_RPC_SOURCE=${POLY_RPC_SOURCE}`);
  console.log(`[test-passkeys] POLY_RPC_URL=${maskRpcUrlForDisplay(POLY_RPC_URL)}`);
  console.log(`[test-passkeys] EXECUTION_SIGNER_KMS_REGION=${EXECUTION_SIGNER_KMS_REGION || '<unset>'}`);
  console.log(
    `[test-passkeys] EXECUTION_SIGNER_KMS_KEY_ID=${maskKeyIdForDisplay(
      EXECUTION_SIGNER_KMS_KEY_ID
    ) || '<unset>'}`
  );
  console.log(`[test-passkeys] EXECUTION_SIGNER_KMS_CONFIGURED=${isKmsConfigured()}`);
  console.log(`[test-passkeys] WEBAUTHN_ALLOWED_ORIGINS=${WEBAUTHN_ALLOWED_ORIGINS.join(', ')}`);
  console.log(`[test-passkeys] UI_STATIC_SOURCE=${STATIC_DIR === DIST_DIR ? 'dist' : 'public'}`);
  if (LOADED_ENV_FILES.length > 0) {
    console.log(`[test-passkeys] Loaded env fallbacks from: ${LOADED_ENV_FILES.join(', ')}`);
  }
});
