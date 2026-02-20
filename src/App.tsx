import {
  Badge,
  Box,
  Button,
  Container,
  FormControl,
  FormLabel,
  Grid,
  GridItem,
  HStack,
  Heading,
  Input,
  Select,
  Text,
  Textarea,
  VStack,
} from '@chakra-ui/react'
import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  decodeCreationOptions,
  decodeRequestOptions,
  serializeAssertion,
  serializeRegistrationCredential,
} from './lib/webauthn'

type ConfigResponse = {
  safeCreateMode?: string
  safeOwnershipModel?: string
  chainId?: number
  relayerUrl?: string
  rpcUrlDisplay?: string
  kmsConfigured?: boolean
  builderCredentialsConfigured?: boolean
  builderSignMode?: string
  uiStaticSource?: string
  allowPrivateKeyExport?: boolean
  storage?: {
    provider?: string
    schema?: string
  }
  challengeStore?: {
    mode?: string
    redisUrlConfigured?: boolean
    redisRequired?: boolean
  }
}

type SafeInfo = {
  safeAddress?: string
  mode?: string
  deploymentTxHash?: string | null
  alreadyExisted?: boolean
}

type Account = {
  username: string
  address: string
  passkeyIdentityAddress?: string
  safe?: SafeInfo | null
}

const API_BASE = String(import.meta.env.VITE_API_BASE || '').trim()
const DEFAULT_TIMEOUT_MS = 180_000

const apiUrl = (path: string) => (API_BASE ? `${API_BASE}${path}` : path)
const pretty = (value: unknown) => JSON.stringify(value, null, 2)

export default function App() {
  const [config, setConfig] = useState<ConfigResponse | null>(null)
  const [accounts, setAccounts] = useState<Account[]>([])

  const [registerUsername, setRegisterUsername] = useState('')
  const [loginUsername, setLoginUsername] = useState('')
  const [safeUsername, setSafeUsername] = useState('')
  const [exportUsername, setExportUsername] = useState('')

  const [busyRegister, setBusyRegister] = useState(false)
  const [busyLogin, setBusyLogin] = useState(false)
  const [busySafe, setBusySafe] = useState(false)
  const [busyExport, setBusyExport] = useState(false)

  const [status, setStatus] = useState('Ready')
  const [statusError, setStatusError] = useState(false)
  const [result, setResult] = useState('No action output yet.')
  const [consoleLines, setConsoleLines] = useState<string[]>([])
  const [exportedPrivateKey, setExportedPrivateKey] = useState('')

  const pushLog = useCallback((line: string, payload?: unknown) => {
    const ts = new Date().toISOString()
    const content = payload === undefined ? line : `${line} ${JSON.stringify(payload)}`
    const finalLine = `[passkey-react][${ts}] ${content}`
    console.log(finalLine)
    setConsoleLines((prev) => [finalLine, ...prev].slice(0, 120))
  }, [])

  const setStatusText = useCallback((message: string, isError = false) => {
    setStatus(message)
    setStatusError(isError)
  }, [])

  const requestJson = useCallback(
    async <T,>(path: string, options: RequestInit = {}, label = path): Promise<T> => {
      const controller = new AbortController()
      const timeoutId = setTimeout(() => controller.abort(), DEFAULT_TIMEOUT_MS)
      const startedAt = Date.now()

      pushLog(`${label} -> request:start`)
      try {
        const response = await fetch(apiUrl(path), {
          ...options,
          headers: {
            'Content-Type': 'application/json',
            ...(options.headers || {}),
          },
          signal: controller.signal,
        })

        const raw = await response.text()
        const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}

        if (!response.ok || body.ok === false) {
          const message = String(body.error || `Request failed: ${response.status}`)
          const details = body.details ? ` ${JSON.stringify(body.details)}` : ''
          throw new Error(`${message}${details}`)
        }

        pushLog(`${label} -> request:done`, { ms: Date.now() - startedAt, status: response.status })
        return body as T
      } catch (error) {
        if (error instanceof Error && error.name === 'AbortError') {
          throw new Error(`${label} timed out after ${DEFAULT_TIMEOUT_MS}ms`)
        }
        pushLog(`${label} -> request:error`, {
          message: error instanceof Error ? error.message : String(error),
        })
        throw error
      } finally {
        clearTimeout(timeoutId)
      }
    },
    [pushLog],
  )

  const refreshAll = useCallback(async () => {
    const [configResponse, accountsResponse] = await Promise.all([
      requestJson<{ ok: true } & ConfigResponse>('/api/config', { method: 'GET' }, 'config'),
      requestJson<{ accounts?: Account[] }>('/api/accounts', { method: 'GET' }, 'accounts'),
    ])

    setConfig(configResponse)
    setAccounts(accountsResponse.accounts || [])
  }, [requestJson])

  useEffect(() => {
    void (async () => {
      try {
        await refreshAll()
      } catch (error) {
        setStatusText(error instanceof Error ? error.message : 'Failed to load', true)
      }
    })()
  }, [refreshAll, setStatusText])

  useEffect(() => {
    if (!accounts.length) {
      setLoginUsername('')
      setSafeUsername('')
      setExportUsername('')
      return
    }

    if (!accounts.some((account) => account.username === loginUsername)) {
      setLoginUsername(accounts[0].username)
    }
    if (!accounts.some((account) => account.username === safeUsername)) {
      setSafeUsername(accounts[0].username)
    }
    if (!accounts.some((account) => account.username === exportUsername)) {
      setExportUsername(accounts[0].username)
    }
  }, [accounts, loginUsername, safeUsername, exportUsername])

  const assertWebAuthn = () => {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      throw new Error('WebAuthn is unavailable in this browser')
    }
  }

  const registerPasskeyWallet = async () => {
    assertWebAuthn()

    const username = registerUsername.trim()
    if (!username) {
      throw new Error('Username is required')
    }

    setStatusText('Requesting passkey registration challenge...')
    const options = await requestJson<{ challengeId: string; publicKey: Record<string, unknown> }>(
      '/api/register/options',
      {
        method: 'POST',
        body: JSON.stringify({ username }),
      },
      'register/options',
    )

    pushLog('register:passkey_prompt:open')
    const credential = (await navigator.credentials.create({
      publicKey: decodeCreationOptions(options.publicKey),
    })) as PublicKeyCredential | null
    pushLog('register:passkey_prompt:resolved', { ok: Boolean(credential) })

    if (!credential) {
      throw new Error('No passkey credential was created')
    }

    const verifyResponse = await requestJson('/api/register/verify', {
      method: 'POST',
      body: JSON.stringify({
        challengeId: options.challengeId,
        credential: serializeRegistrationCredential(credential),
      }),
    }, 'register/verify')

    setResult(pretty(verifyResponse))
    await refreshAll()
    setLoginUsername(username)
    setSafeUsername(username)
    setExportUsername(username)
    setStatusText(`Passkey wallet created for ${username}`)
  }

  const loginPasskeyWallet = async () => {
    assertWebAuthn()

    const username = loginUsername.trim()
    if (!username) {
      throw new Error('Select a wallet username first')
    }

    setStatusText('Requesting login challenge...')
    const options = await requestJson<{ challengeId: string; publicKey: Record<string, unknown> }>(
      '/api/login/options',
      {
        method: 'POST',
        body: JSON.stringify({ username }),
      },
      'login/options',
    )

    pushLog('login:passkey_prompt:open')
    const assertion = (await navigator.credentials.get({
      publicKey: decodeRequestOptions(options.publicKey),
    })) as PublicKeyCredential | null
    pushLog('login:passkey_prompt:resolved', { ok: Boolean(assertion) })

    if (!assertion) {
      throw new Error('No passkey assertion returned')
    }

    const verifyResponse = await requestJson('/api/login/verify', {
      method: 'POST',
      body: JSON.stringify({
        challengeId: options.challengeId,
        assertion: serializeAssertion(assertion),
      }),
    }, 'login/verify')

    setResult(pretty(verifyResponse))
    await refreshAll()
    setStatusText(`Logged in as ${username}`)
  }

  const createSafe = async () => {
    assertWebAuthn()

    if (!safeUsername) {
      throw new Error('Create or login to a passkey wallet first')
    }

    setStatusText('Preparing safe authorization challenge...')
    const options = await requestJson<{ challengeId: string; publicKey: Record<string, unknown> }>(
      '/api/safe/create/options',
      {
        method: 'POST',
        body: JSON.stringify({ username: safeUsername }),
      },
      'safe/create/options',
    )

    pushLog('safe:create:passkey_prompt:open')
    const assertion = (await navigator.credentials.get({
      publicKey: decodeRequestOptions(options.publicKey),
    })) as PublicKeyCredential | null
    pushLog('safe:create:passkey_prompt:resolved', { ok: Boolean(assertion) })

    if (!assertion) {
      throw new Error('No passkey assertion returned')
    }

    setStatusText('Deploying Safe using local signer + client.deploy()...')
    const verifyResponse = await requestJson('/api/safe/create/verify', {
      method: 'POST',
      body: JSON.stringify({
        challengeId: options.challengeId,
        assertion: serializeAssertion(assertion),
      }),
    }, 'safe/create/verify')

    setResult(pretty(verifyResponse))
    await refreshAll()
    setStatusText('Safe creation finished')
  }

  const exportPrivateKey = async () => {
    assertWebAuthn()

    if (!exportUsername) {
      throw new Error('Select a wallet username first')
    }

    setStatusText('Requesting export authorization challenge...')
    const options = await requestJson<{ challengeId: string; publicKey: Record<string, unknown> }>(
      '/api/wallet/export/options',
      {
        method: 'POST',
        body: JSON.stringify({ username: exportUsername }),
      },
      'wallet/export/options',
    )

    pushLog('wallet:export:passkey_prompt:open')
    const assertion = (await navigator.credentials.get({
      publicKey: decodeRequestOptions(options.publicKey),
    })) as PublicKeyCredential | null
    pushLog('wallet:export:passkey_prompt:resolved', { ok: Boolean(assertion) })

    if (!assertion) {
      throw new Error('No passkey assertion returned')
    }

    const verifyResponse = await requestJson<{ wallet?: { privateKey?: string } }>('/api/wallet/export/verify', {
      method: 'POST',
      body: JSON.stringify({
        challengeId: options.challengeId,
        assertion: serializeAssertion(assertion),
      }),
    }, 'wallet/export/verify')

    setResult(pretty(verifyResponse))
    const plain = String(verifyResponse?.wallet?.privateKey || '')
    setExportedPrivateKey(plain)
    setStatusText('Private key exported to client view')
  }

  const metrics = useMemo(() => {
    const safeCount = accounts.filter((account) => account.safe?.safeAddress).length
    return {
      wallets: accounts.length,
      safes: safeCount,
    }
  }, [accounts])

  return (
    <Container maxW="7xl" py={6}>
      <VStack align="stretch" spacing={5}>
        <Box borderWidth="1px" borderColor="#c9b99f" borderRadius="xl" bg="#fffaf1" p={5}>
          <Heading size="lg">Passkey to KMS Wallet to Polymarket Safe</Heading>
          <Text mt={2} color="#4d5f59">
            Production-oriented demo: RDS-backed passkey/wallet state, Redis-backed short-lived challenges,
            and server-side local deploy using `RelayClient.deploy()`.
          </Text>
          <HStack spacing={2} mt={3} flexWrap="wrap">
            <Badge colorScheme="green">mode={config?.safeCreateMode || '--'}</Badge>
            <Badge colorScheme="blue">ownership={config?.safeOwnershipModel || '--'}</Badge>
            <Badge colorScheme="purple">chain={config?.chainId ?? '--'}</Badge>
            <Badge colorScheme="orange">kms={String(config?.kmsConfigured ?? '--')}</Badge>
            <Badge colorScheme="gray">builder-local={String(config?.builderCredentialsConfigured ?? '--')}</Badge>
            <Badge colorScheme="teal">store={config?.storage?.provider || '--'}</Badge>
            <Badge colorScheme="pink">challenge-store={config?.challengeStore?.mode || '--'}</Badge>
          </HStack>
        </Box>

        <Grid templateColumns={{ base: '1fr', xl: '1fr 1fr 1fr' }} gap={4}>
          <GridItem borderWidth="1px" borderRadius="xl" bg="white" p={4}>
            <Text fontSize="xs" color="#5e6f6a" textTransform="uppercase">Step 1</Text>
            <Heading size="md" mt={1}>Create Passkey Wallet</Heading>
            <FormControl mt={3}>
              <FormLabel>Username</FormLabel>
              <Input
                value={registerUsername}
                onChange={(e) => setRegisterUsername(e.target.value)}
                placeholder="shlok"
              />
            </FormControl>
            <Button
              mt={3}
              colorScheme="teal"
              isLoading={busyRegister}
              onClick={async () => {
                try {
                  setBusyRegister(true)
                  await registerPasskeyWallet()
                } catch (error) {
                  setStatusText(error instanceof Error ? error.message : 'Registration failed', true)
                } finally {
                  setBusyRegister(false)
                }
              }}
            >
              Create Passkey Wallet
            </Button>
          </GridItem>

          <GridItem borderWidth="1px" borderRadius="xl" bg="white" p={4}>
            <Text fontSize="xs" color="#5e6f6a" textTransform="uppercase">Step 2</Text>
            <Heading size="md" mt={1}>Login Existing Wallet</Heading>
            <FormControl mt={3}>
              <FormLabel>Wallet Username</FormLabel>
              <Select value={loginUsername} onChange={(e) => setLoginUsername(e.target.value)}>
                {accounts.map((account) => (
                  <option key={account.username} value={account.username}>
                    {account.username} ({account.address.slice(0, 10)}...)
                  </option>
                ))}
              </Select>
            </FormControl>
            <Button
              mt={3}
              colorScheme="teal"
              isLoading={busyLogin}
              onClick={async () => {
                try {
                  setBusyLogin(true)
                  await loginPasskeyWallet()
                } catch (error) {
                  setStatusText(error instanceof Error ? error.message : 'Login failed', true)
                } finally {
                  setBusyLogin(false)
                }
              }}
            >
              Login With Passkey
            </Button>
          </GridItem>

          <GridItem borderWidth="1px" borderRadius="xl" bg="white" p={4}>
            <Text fontSize="xs" color="#5e6f6a" textTransform="uppercase">Step 3</Text>
            <Heading size="md" mt={1}>Deploy 1-of-1 Safe</Heading>
            <FormControl mt={3}>
              <FormLabel>Wallet Username</FormLabel>
              <Select value={safeUsername} onChange={(e) => setSafeUsername(e.target.value)}>
                {accounts.map((account) => (
                  <option key={account.username} value={account.username}>
                    {account.username} ({account.address.slice(0, 10)}...)
                  </option>
                ))}
              </Select>
            </FormControl>
            <Button
              mt={3}
              colorScheme="teal"
              isLoading={busySafe}
              onClick={async () => {
                try {
                  setBusySafe(true)
                  await createSafe()
                } catch (error) {
                  setStatusText(error instanceof Error ? error.message : 'Safe creation failed', true)
                } finally {
                  setBusySafe(false)
                }
              }}
            >
              Authorize + Create Safe
            </Button>
            <Text mt={2} fontSize="sm" color="#5e6f6a">
              Owner is the user KMS wallet address. Deployment uses local builder creds.
            </Text>
          </GridItem>
        </Grid>

        <Grid templateColumns={{ base: '1fr', xl: '1fr 1fr' }} gap={4}>
          <GridItem borderWidth="1px" borderRadius="xl" bg="white" p={4}>
            <Heading size="sm">Key Export</Heading>
            <Text mt={2} fontSize="sm" color="#8b1d1d">
              Demo-only dangerous action. Keep disabled in production.
            </Text>
            <FormControl mt={3}>
              <FormLabel>Wallet Username</FormLabel>
              <Select value={exportUsername} onChange={(e) => setExportUsername(e.target.value)}>
                {accounts.map((account) => (
                  <option key={account.username} value={account.username}>
                    {account.username} ({account.address.slice(0, 10)}...)
                  </option>
                ))}
              </Select>
            </FormControl>
            <Button
              mt={3}
              colorScheme="red"
              isDisabled={!config?.allowPrivateKeyExport}
              isLoading={busyExport}
              onClick={async () => {
                try {
                  setBusyExport(true)
                  await exportPrivateKey()
                } catch (error) {
                  setStatusText(error instanceof Error ? error.message : 'Export failed', true)
                } finally {
                  setBusyExport(false)
                }
              }}
            >
              Export Private Key
            </Button>
            <Textarea
              mt={3}
              minH="96px"
              fontFamily="mono"
              fontSize="xs"
              readOnly
              value={exportedPrivateKey || 'No exported private key in client state.'}
            />
          </GridItem>

          <GridItem borderWidth="1px" borderRadius="xl" bg="white" p={4}>
            <Heading size="sm">Metrics</Heading>
            <HStack mt={2} spacing={3} flexWrap="wrap">
              <Badge colorScheme="green">wallets={metrics.wallets}</Badge>
              <Badge colorScheme="green">safes={metrics.safes}</Badge>
            </HStack>
            <Text mt={3} color={statusError ? 'red.500' : 'teal.700'}>
              {status}
            </Text>
            <Text mt={2} fontSize="sm" color="#5e6f6a">
              rpc={config?.rpcUrlDisplay || '--'}
            </Text>
            <Text fontSize="sm" color="#5e6f6a">
              relayer={config?.relayerUrl || '--'}
            </Text>
            <Text fontSize="sm" color="#5e6f6a">
              storeSchema={config?.storage?.schema || '--'}
            </Text>
            <Text fontSize="sm" color="#5e6f6a">
              uiSource={config?.uiStaticSource || '--'}
            </Text>
          </GridItem>
        </Grid>

        <Grid templateColumns={{ base: '1fr', lg: '1fr 1fr' }} gap={4}>
          <GridItem borderWidth="1px" borderRadius="xl" bg="white" p={4}>
            <Heading size="sm">Result</Heading>
            <Textarea mt={2} minH="180px" fontFamily="mono" fontSize="xs" readOnly value={result} />
          </GridItem>

          <GridItem borderWidth="1px" borderRadius="xl" bg="white" p={4}>
            <Heading size="sm">Accounts</Heading>
            <Textarea mt={2} minH="180px" fontFamily="mono" fontSize="xs" readOnly value={pretty(accounts)} />
          </GridItem>
        </Grid>

        <Grid templateColumns={{ base: '1fr' }} gap={4}>
          <GridItem borderWidth="1px" borderRadius="xl" bg="white" p={4}>
            <Heading size="sm">Client Logs</Heading>
            <Textarea mt={2} minH="220px" fontFamily="mono" fontSize="xs" readOnly value={consoleLines.join('\n')} />
          </GridItem>
        </Grid>
      </VStack>
    </Container>
  )
}
