const toBase64Url = (buffer: ArrayBuffer | Uint8Array): string => {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer)
  let binary = ''
  for (const value of bytes) binary += String.fromCharCode(value)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
}

const fromBase64Url = (base64Url: string): Uint8Array => {
  const normalized = base64Url.replace(/-/g, '+').replace(/_/g, '/')
  const padded = normalized + '='.repeat((4 - (normalized.length % 4 || 4)) % 4)
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i)
  }
  return bytes
}

export const decodeCreationOptions = (options: Record<string, unknown>): PublicKeyCredentialCreationOptions => {
  const publicKey = {
    ...options,
    challenge: fromBase64Url(String(options.challenge || '')),
    user: {
      ...(options.user as Record<string, unknown>),
      id: fromBase64Url(String((options.user as Record<string, unknown>)?.id || '')),
    },
  }
  return publicKey as unknown as PublicKeyCredentialCreationOptions
}

export const decodeRequestOptions = (options: Record<string, unknown>): PublicKeyCredentialRequestOptions => {
  const allowCredentialsRaw = (options.allowCredentials || []) as Array<Record<string, unknown>>
  const publicKey = {
    ...options,
    challenge: fromBase64Url(String(options.challenge || '')),
    allowCredentials: allowCredentialsRaw.map((credential) => ({
      ...credential,
      id: fromBase64Url(String(credential.id || '')),
    })),
  }
  return publicKey as unknown as PublicKeyCredentialRequestOptions
}

export const serializeRegistrationCredential = (credential: PublicKeyCredential) => {
  const response = credential.response as AuthenticatorAttestationResponse & {
    getPublicKey?: () => ArrayBuffer | null
    getPublicKeyAlgorithm?: () => number
  }
  const publicKey = response.getPublicKey ? response.getPublicKey() : null

  return {
    id: credential.id,
    rawId: toBase64Url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: toBase64Url(response.clientDataJSON),
      attestationObject: toBase64Url(response.attestationObject),
      publicKey: publicKey ? toBase64Url(publicKey) : null,
      publicKeyAlgorithm: response.getPublicKeyAlgorithm ? response.getPublicKeyAlgorithm() : null,
    },
  }
}

export const serializeAssertion = (assertion: PublicKeyCredential) => {
  const response = assertion.response as AuthenticatorAssertionResponse

  return {
    id: assertion.id,
    rawId: toBase64Url(assertion.rawId),
    type: assertion.type,
    response: {
      authenticatorData: toBase64Url(response.authenticatorData),
      clientDataJSON: toBase64Url(response.clientDataJSON),
      signature: toBase64Url(response.signature),
      userHandle: response.userHandle ? toBase64Url(response.userHandle) : null,
    },
  }
}
