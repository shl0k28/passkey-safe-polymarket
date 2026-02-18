const state = {
  config: null,
  accounts: [],
  agents: [],
};

const registerUsernameInput = document.querySelector('#register-username');
const registerButton = document.querySelector('#register-btn');

const safeUsernameSelect = document.querySelector('#safe-username');
const safeCreateButton = document.querySelector('#safe-create-btn');

const agentUsernameSelect = document.querySelector('#agent-username');
const agentCreateButton = document.querySelector('#agent-create-btn');
const agentMarketInput = document.querySelector('#agent-market');
const agentSideSelect = document.querySelector('#agent-side');
const agentCadenceInput = document.querySelector('#agent-cadence');
const agentMaxOrderInput = document.querySelector('#agent-max-order');
const agentDailyCapInput = document.querySelector('#agent-daily-cap');
const agentDryRunInput = document.querySelector('#agent-dry-run');

const agentControlSelect = document.querySelector('#agent-control-id');
const agentRunButton = document.querySelector('#agent-run-btn');
const agentToggleButton = document.querySelector('#agent-toggle-btn');

const statusNode = document.querySelector('#status');
const statusNoteNode = document.querySelector('#status-note');
const accountsView = document.querySelector('#accounts-view');
const configView = document.querySelector('#config-view');
const agentsView = document.querySelector('#agents-view');
const resultView = document.querySelector('#result-view');

const badgeMode = document.querySelector('#badge-mode');
const badgeChain = document.querySelector('#badge-chain');
const badgeOwner = document.querySelector('#badge-owner');

const metricWallets = document.querySelector('#metric-wallets');
const metricSafes = document.querySelector('#metric-safes');
const metricAgents = document.querySelector('#metric-agents');
const metricRuns = document.querySelector('#metric-runs');

const stepWallet = document.querySelector('#step-wallet');
const stepSafe = document.querySelector('#step-safe');
const stepAgent = document.querySelector('#step-agent');

const modePill = document.querySelector('#mode-pill');
const credPill = document.querySelector('#cred-pill');
const DEFAULT_REQUEST_TIMEOUT_MS = 90_000;

function debugLog(stage, payload) {
  const timestamp = new Date().toISOString();
  if (payload === undefined) {
    console.log(`[passkey-demo][${timestamp}] ${stage}`);
    return;
  }
  console.log(`[passkey-demo][${timestamp}] ${stage}`, payload);
}

function setStatus(message, isError = false, note = '') {
  statusNode.textContent = message;
  statusNode.classList.toggle('error', isError);
  statusNoteNode.textContent = note || (isError ? 'Action failed. Check details below.' : 'Action completed.');
}

function bufferToBase64Url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (const value of bytes) binary += String.fromCharCode(value);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlToUint8Array(base64Url) {
  const normalized = base64Url.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4 || 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function decodeCreationOptions(options) {
  return {
    ...options,
    challenge: base64UrlToUint8Array(options.challenge),
    user: {
      ...options.user,
      id: base64UrlToUint8Array(options.user.id),
    },
  };
}

function decodeRequestOptions(options) {
  return {
    ...options,
    challenge: base64UrlToUint8Array(options.challenge),
    allowCredentials: (options.allowCredentials || []).map((credential) => ({
      ...credential,
      id: base64UrlToUint8Array(credential.id),
    })),
  };
}

function serializeRegistrationCredential(credential) {
  const response = credential.response;
  const publicKey = response.getPublicKey ? response.getPublicKey() : null;

  return {
    id: credential.id,
    rawId: bufferToBase64Url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: bufferToBase64Url(response.clientDataJSON),
      attestationObject: bufferToBase64Url(response.attestationObject),
      publicKey: publicKey ? bufferToBase64Url(publicKey) : null,
      publicKeyAlgorithm: response.getPublicKeyAlgorithm ? response.getPublicKeyAlgorithm() : null,
    },
  };
}

function serializeAssertion(assertion) {
  return {
    id: assertion.id,
    rawId: bufferToBase64Url(assertion.rawId),
    type: assertion.type,
    response: {
      authenticatorData: bufferToBase64Url(assertion.response.authenticatorData),
      clientDataJSON: bufferToBase64Url(assertion.response.clientDataJSON),
      signature: bufferToBase64Url(assertion.response.signature),
      userHandle: assertion.response.userHandle
        ? bufferToBase64Url(assertion.response.userHandle)
        : null,
    },
  };
}

function assertWebAuthnAvailable() {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error('WebAuthn is not available in this browser');
  }
}

async function getJson(url, options = {}, meta = {}) {
  const label = meta.label || `${options.method || 'GET'} ${url}`;
  const timeoutMs = Number(meta.timeoutMs || DEFAULT_REQUEST_TIMEOUT_MS);
  const startedAt = Date.now();
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

  debugLog(`${label} -> request:start`, { timeoutMs });

  try {
    const response = await fetch(url, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        ...(options.headers || {}),
      },
      signal: controller.signal,
    });

    const raw = await response.text();
    let body = {};
    if (raw) {
      try {
        body = JSON.parse(raw);
      } catch {
        throw new Error(`Invalid JSON response for ${label}`);
      }
    }

    if (!response.ok || body.ok === false) {
      throw new Error(body.error || `Request failed: ${response.status}`);
    }

    debugLog(`${label} -> request:done`, { ms: Date.now() - startedAt, status: response.status });
    return body;
  } catch (error) {
    if (error?.name === 'AbortError') {
      const timeoutError = new Error(`${label} timed out after ${timeoutMs}ms`);
      debugLog(`${label} -> request:timeout`, { ms: Date.now() - startedAt });
      throw timeoutError;
    }
    debugLog(`${label} -> request:error`, { message: error?.message || String(error) });
    throw error;
  } finally {
    clearTimeout(timeoutId);
  }
}

function syncSelectOptions(selectNode, items, getValue, getLabel) {
  const previous = selectNode.value;
  selectNode.innerHTML = '';

  for (const item of items) {
    const option = document.createElement('option');
    option.value = getValue(item);
    option.textContent = getLabel(item);
    selectNode.appendChild(option);
  }

  if (items.length === 0) return;
  const stillExists = items.some((item) => getValue(item) === previous);
  selectNode.value = stillExists ? previous : getValue(items[0]);
}

function getSelectedAgent() {
  const id = agentControlSelect.value;
  return state.agents.find((agent) => agent.id === id) || null;
}

function updateMetrics() {
  const walletCount = state.accounts.length;
  const safeCount = state.accounts.filter((account) => account.safe?.safeAddress).length;
  const agentCount = state.agents.length;
  const runCount = state.agents.reduce((sum, agent) => sum + Number(agent.runCount || 0), 0);

  metricWallets.textContent = String(walletCount);
  metricSafes.textContent = String(safeCount);
  metricAgents.textContent = String(agentCount);
  metricRuns.textContent = String(runCount);
}

function updateStory() {
  const walletReady = state.accounts.length > 0;
  const safeReady = state.accounts.some((account) => account.safe?.safeAddress);
  const agentReady = state.agents.length > 0;

  stepWallet.classList.toggle('done', walletReady);
  stepSafe.classList.toggle('done', safeReady);
  stepAgent.classList.toggle('done', agentReady);
}

function updateBadges() {
  const config = state.config;
  if (!config) return;

  badgeMode.textContent = `Mode: ${config.safeCreateMode}`;
  badgeChain.textContent = `Chain: ${config.chainId}`;
  badgeOwner.textContent = `Owner Model: ${config.safeOwnershipModel || '1-of-1'} | custody=${config.executionSignerCustodyMode || '--'}`;

  modePill.textContent = `mode=${config.safeCreateMode}`;
  modePill.classList.toggle('warn', config.safeCreateMode !== 'live');

  credPill.textContent = config.builderCredentialsConfigured
    ? 'builder credentials loaded'
    : 'builder credentials missing';
  credPill.classList.toggle('warn', !config.builderCredentialsConfigured);
}

function updateAgentControls() {
  const agent = getSelectedAgent();
  if (!agent) {
    agentToggleButton.textContent = 'Pause/Resume (Passkey)';
    return;
  }
  const nextLabel = agent.status === 'ACTIVE' ? 'Pause Agent (Passkey)' : 'Resume Agent (Passkey)';
  agentToggleButton.textContent = nextLabel;
}

function refreshViews() {
  accountsView.textContent = JSON.stringify(state.accounts, null, 2);
  configView.textContent = JSON.stringify(state.config || {}, null, 2);
  agentsView.textContent = JSON.stringify(state.agents, null, 2);

  syncSelectOptions(
    safeUsernameSelect,
    state.accounts,
    (item) => item.username,
    (item) => `${item.username} (${String(item.address).slice(0, 10)}...)`
  );

  syncSelectOptions(
    agentUsernameSelect,
    state.accounts,
    (item) => item.username,
    (item) => `${item.username} (${String(item.address).slice(0, 10)}...)`
  );

  syncSelectOptions(
    agentControlSelect,
    state.agents,
    (item) => item.id,
    (item) => `${item.id} | ${item.status} | ${item.config.market}`
  );

  updateMetrics();
  updateStory();
  updateBadges();
  updateAgentControls();
}

async function refreshConfig() {
  const body = await getJson('/api/config', { method: 'GET' });
  state.config = body;
}

async function refreshAccounts() {
  const body = await getJson('/api/accounts', { method: 'GET' });
  state.accounts = body.accounts || [];
}

async function refreshAgents() {
  const body = await getJson('/api/agents', { method: 'GET' });
  state.agents = body.agents || [];
}

async function refreshAll() {
  await Promise.all([refreshConfig(), refreshAccounts(), refreshAgents()]);
  refreshViews();
}

async function registerWallet() {
  assertWebAuthnAvailable();

  const username = registerUsernameInput.value.trim();
  if (!username) throw new Error('Username is required');

  setStatus('Requesting passkey registration challenge...', false, 'Browser passkey prompt will open.');
  const optionsResponse = await getJson('/api/register/options', {
    method: 'POST',
    body: JSON.stringify({ username }),
  });

  const credential = await navigator.credentials.create({
    publicKey: decodeCreationOptions(optionsResponse.publicKey),
  });

  if (!credential) throw new Error('No credential was created');

  const verifyResponse = await getJson('/api/register/verify', {
    method: 'POST',
    body: JSON.stringify({
      challengeId: optionsResponse.challengeId,
      credential: serializeRegistrationCredential(credential),
    }),
  });

  await refreshAll();
  resultView.textContent = JSON.stringify(verifyResponse, null, 2);
  setStatus(`Passkey wallet created for ${verifyResponse.account.username}`, false, 'Step 1 complete.');
}

async function createSafe() {
  assertWebAuthnAvailable();
  const username = safeUsernameSelect.value;
  if (!username) throw new Error('Create a passkey wallet first');

  debugLog('safe:create:start', { username });
  setStatus('Preparing Safe creation authorization...', false, 'Passkey prompt required.');
  const optionsResponse = await getJson(
    '/api/safe/create/options',
    {
      method: 'POST',
      body: JSON.stringify({ username }),
    },
    { label: 'safe/create/options', timeoutMs: 45_000 }
  );
  debugLog('safe:create:options:received', { challengeId: optionsResponse.challengeId });

  debugLog('safe:create:passkey_prompt:open');
  const assertion = await navigator.credentials.get({
    publicKey: decodeRequestOptions(optionsResponse.publicKey),
  });
  debugLog('safe:create:passkey_prompt:resolved', { ok: Boolean(assertion) });

  if (!assertion) throw new Error('No assertion was returned');

  setStatus('Deploying Safe onchain...', false, 'This can take 30-120 seconds. Check browser console logs.');
  const verifyResponse = await getJson(
    '/api/safe/create/verify',
    {
      method: 'POST',
      body: JSON.stringify({
        challengeId: optionsResponse.challengeId,
        assertion: serializeAssertion(assertion),
      }),
    },
    { label: 'safe/create/verify', timeoutMs: 180_000 }
  );
  debugLog('safe:create:verify:received', {
    safeAddress: verifyResponse?.safe?.safeAddress,
    mode: verifyResponse?.safe?.mode,
  });

  await refreshAll();
  resultView.textContent = JSON.stringify(verifyResponse, null, 2);
  setStatus(`Safe ready: ${verifyResponse.safe.safeAddress}`, false, 'Step 2 complete.');
}

async function createAgent() {
  assertWebAuthnAvailable();

  const username = agentUsernameSelect.value;
  if (!username) throw new Error('Create a passkey wallet first');

  const config = {
    market: agentMarketInput.value.trim(),
    side: agentSideSelect.value,
    cadenceMinutes: Number(agentCadenceInput.value.trim()),
    maxOrderUsd: Number(agentMaxOrderInput.value.trim()),
    dailyCapUsd: Number(agentDailyCapInput.value.trim()),
    dryRun: Boolean(agentDryRunInput.checked),
    autoStart: true,
  };

  setStatus('Preparing agent creation authorization...', false, 'Passkey prompt required.');
  const optionsResponse = await getJson('/api/agent/create/options', {
    method: 'POST',
    body: JSON.stringify({ username, config }),
  });

  const assertion = await navigator.credentials.get({
    publicKey: decodeRequestOptions(optionsResponse.publicKey),
  });

  if (!assertion) throw new Error('No assertion was returned');

  const verifyResponse = await getJson('/api/agent/create/verify', {
    method: 'POST',
    body: JSON.stringify({
      challengeId: optionsResponse.challengeId,
      assertion: serializeAssertion(assertion),
    }),
  });

  await refreshAll();
  resultView.textContent = JSON.stringify(verifyResponse, null, 2);
  setStatus(`Automation agent launched: ${verifyResponse.agent.id}`, false, 'Step 3 complete.');
}

async function runAgentNow() {
  const agent = getSelectedAgent();
  if (!agent) throw new Error('Create an agent first');

  setStatus(`Running agent ${agent.id}...`, false, 'Simulating backend automation cycle.');
  const response = await getJson('/api/agent/run', {
    method: 'POST',
    body: JSON.stringify({
      agentId: agent.id,
      trigger: 'manual_dashboard',
    }),
  });

  await refreshAll();
  resultView.textContent = JSON.stringify(response, null, 2);
  setStatus(
    `Agent ${agent.id} decision: ${response.run.action} ${response.run.notionalUsd} USD`,
    false,
    response.run.reason
  );
}

async function toggleAgentStatus() {
  assertWebAuthnAvailable();

  const agent = getSelectedAgent();
  if (!agent) throw new Error('Create an agent first');

  const nextStatus = agent.status === 'ACTIVE' ? 'PAUSED' : 'ACTIVE';

  setStatus(`Authorizing ${nextStatus.toLowerCase()} action...`, false, 'Passkey prompt required.');
  const optionsResponse = await getJson('/api/agent/toggle/options', {
    method: 'POST',
    body: JSON.stringify({
      username: agent.username,
      agentId: agent.id,
      nextStatus,
    }),
  });

  const assertion = await navigator.credentials.get({
    publicKey: decodeRequestOptions(optionsResponse.publicKey),
  });

  if (!assertion) throw new Error('No assertion was returned');

  const verifyResponse = await getJson('/api/agent/toggle/verify', {
    method: 'POST',
    body: JSON.stringify({
      challengeId: optionsResponse.challengeId,
      assertion: serializeAssertion(assertion),
    }),
  });

  await refreshAll();
  resultView.textContent = JSON.stringify(verifyResponse, null, 2);
  setStatus(`Agent ${verifyResponse.agent.id} is now ${verifyResponse.agent.status}`, false, 'Status updated.');
}

registerButton.addEventListener('click', async () => {
  try {
    registerButton.disabled = true;
    await registerWallet();
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    registerButton.disabled = false;
  }
});

safeCreateButton.addEventListener('click', async () => {
  try {
    safeCreateButton.disabled = true;
    debugLog('safe:create:button:clicked');
    await createSafe();
  } catch (error) {
    debugLog('safe:create:button:error', { message: error.message });
    setStatus(error.message, true);
  } finally {
    debugLog('safe:create:button:finally:reenable');
    safeCreateButton.disabled = false;
  }
});

agentCreateButton.addEventListener('click', async () => {
  try {
    agentCreateButton.disabled = true;
    await createAgent();
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    agentCreateButton.disabled = false;
  }
});

agentRunButton.addEventListener('click', async () => {
  try {
    agentRunButton.disabled = true;
    await runAgentNow();
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    agentRunButton.disabled = false;
  }
});

agentToggleButton.addEventListener('click', async () => {
  try {
    agentToggleButton.disabled = true;
    await toggleAgentStatus();
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    agentToggleButton.disabled = false;
  }
});

agentControlSelect.addEventListener('change', () => {
  updateAgentControls();
});

(async () => {
  try {
    await refreshAll();
    setStatus('Ready', false, 'Start at Step 1 to create your passkey wallet.');
  } catch (error) {
    setStatus(error.message, true);
  }
})();

setInterval(async () => {
  try {
    await refreshAgents();
    refreshViews();
  } catch {
    return;
  }
}, 8000);
