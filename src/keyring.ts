import { bytesToUuid, newKeyId } from './bytes.ts'
import { openSecretKey } from './account_keys.ts'
import { CryptoError } from './errors.ts'
import { generateSymmetricKey, unwrapKey, wrapKey, type SymmetricKey } from './envelope.ts'
import { unwrapKeyWithSecretKey } from './hpke.ts'
import type { CryptoProvider } from './provider.ts'

/**
 * The key rows that a device syncs (encryption PRD §4.3), with bytes as bytes. The app reads them
 * from its local database; the server sends the bytes in base64.
 */

/** A version of the account key. Its row holds no key, only the wrap of the version before it. */
export interface AccountKeyVersionRow {
  id: string
  accountId: string
  version: number
  /** The previous version wrapped by this one. Null for the first version and after a reset. */
  previousVersionWrap: Uint8Array | null
}

/**
 * A key pair of the account: its secret key is wrapped by a version of the account key. The
 * header of the wrap names that version.
 */
export interface AccountKeyPairRow {
  id: string
  accountId: string
  purpose: 'signing' | 'encryption'
  wrappedSecretKey: Uint8Array
}

/** A version of a space key or of a container key. */
export interface KeyVersionRow {
  id: string
  spaceId: string
  keyDomain: string
  /** Both null for a space key. */
  containerType: string | null
  containerId: string | null
  version: number
  /** This key wrapped by its parent: the space key of a container key, or a parent container. */
  parentWrap: Uint8Array | null
  /** The previous version wrapped by this one. Null for the first version. */
  previousVersionWrap: Uint8Array | null
}

/** A key version wrapped for one account: to its encryption key pair, or under its account key. */
export interface KeyGrantRow {
  id: string
  keyVersionId: string
  recipientAccountId: string
  wrappingKeyId: string
  wrap: Uint8Array
}

/**
 * Where the key ring reads the rows. Each method returns what the device has now; a row that has
 * not synced yet is `null` or absent from a list. The key ring never writes.
 */
export interface KeyRingSource {
  accountKeyVersion(id: string): Promise<AccountKeyVersionRow | null>
  /**
   * The versions of the same account with the next version number. Usually one; two devices that
   * rotate offline can make two, and both are valid (encryption PRD §4.3).
   */
  nextAccountKeyVersions(row: AccountKeyVersionRow): Promise<AccountKeyVersionRow[]>
  accountKeyPair(id: string): Promise<AccountKeyPairRow | null>
  keyVersion(id: string): Promise<KeyVersionRow | null>
  /** The versions of the same key (space, key domain and container) with the next version number. */
  nextKeyVersions(row: KeyVersionRow): Promise<KeyVersionRow[]>
  /** The grants of a key version to the account of the key ring. */
  grants(keyVersionId: string): Promise<KeyGrantRow[]>
}

/** The UUID of the key that a wrap needs: bytes 2 to 18 of an envelope and of a public-key wrap. */
function wrappingKeyIdOf(wrap: Uint8Array): string {
  if (wrap.length < 18) throw new CryptoError('E_MALFORMED', 'The wrap is too short')
  return bytesToUuid(wrap.subarray(2, 18))
}

/** One way to a key failed: a row is missing (it can still sync), or a wrap does not open. */
type Attempt = { key: SymmetricKey } | { missing: true } | { failed: CryptoError }

function failureOf(error: unknown): { failed: CryptoError } {
  if (error instanceof CryptoError) return { failed: error }
  throw error
}

/** A wrap that opens nothing must not hide a way that can still open the key. */
function resultOf(attempts: Attempt[], keyId: string): SymmetricKey | null {
  for (const attempt of attempts) if ('key' in attempt) return attempt.key
  if (attempts.length === 0 || attempts.some((attempt) => 'missing' in attempt)) return null
  const firstFailure = attempts.find((attempt): attempt is { failed: CryptoError } => 'failed' in attempt)
  throw new CryptoError('E_DECRYPT_FAILED', `No wrap of key ${keyId} opens`, { cause: firstFailure?.failed })
}

/**
 * Opens the keys of the key tree (encryption PRD §4.1) from the account keys that the device
 * holds and the rows that it synced:
 *
 * - an older account key version, through the `previousVersionWrap` of the next version;
 * - the secret key of a key pair, under its account key version;
 * - a space key or a container key, through a grant, its parent key, or the next version.
 *
 * Each wrap binds the UUID of the key that it holds, and its header names the key that opens it.
 * A row that names the wrong key cannot open anything, so the key ring trusts no ID of a row.
 *
 * `null` means "not yet": a row on the way is missing, and can still sync. The app then asks for a
 * checkpoint, and after it treats `null` as "no access" (encryption PRD §4.3). An error means that
 * every row is there and no wrap opens: the data is damaged.
 *
 * The opened keys stay in the memory of this object only (encryption PRD §4.7). A missing key is
 * not remembered, so a later call sees the rows that synced in between.
 *
 * A chain has no length limit: an old version opens through each newer version, one step for each
 * rotation, and a key that rotates often makes a long chain. `path` holds the keys that the current
 * walk is opening. A key that is already on it is a loop of rows that wrap each other: that way
 * ends as "not yet", because a grant that syncs later can still open the loop from outside.
 */
export class KeyRing {
  readonly #provider: CryptoProvider
  readonly #source: KeyRingSource
  readonly #keys = new Map<string, SymmetricKey>()
  readonly #secretKeys = new Map<string, Uint8Array>()

  constructor(provider: CryptoProvider, source: KeyRingSource, accountKeys: SymmetricKey[] = []) {
    this.#provider = provider
    this.#source = source
    for (const accountKey of accountKeys) this.holdAccountKey(accountKey)
  }

  /** An account key that the device opened with a password, the recovery key or its key store. */
  holdAccountKey(accountKey: SymmetricKey): void {
    this.#keys.set(accountKey.id, accountKey)
  }

  /** Forgets every opened key, for example at a sign-out. */
  forget(): void {
    this.#keys.clear()
    this.#secretKeys.clear()
  }

  /** A version of the account key: held, or opened through the newer versions. */
  async openAccountKey(id: string): Promise<SymmetricKey | null> {
    return this.#openAccountKey(id, new Set())
  }

  /** The secret key of a key pair of the account. */
  async openSecretKey(pairId: string): Promise<Uint8Array | null> {
    return this.#openSecretKey(pairId, new Set())
  }

  /** A space key or a container key. */
  async openKey(keyVersionId: string): Promise<SymmetricKey | null> {
    return this.#openKey(keyVersionId, new Set())
  }

  /**
   * A key wrapped by any key of the ring: an item key in its content row, a key under a container
   * key, or a key wrapped to a key pair of the account (inbound mail). The header of the wrap names
   * the key that opens it.
   */
  async openWrappedKey(wrap: Uint8Array, wrappedKeyId: string): Promise<SymmetricKey | null> {
    const attempt = await this.#unwrap(wrap, wrappedKeyId, new Set())
    return resultOf([attempt], wrappedKeyId)
  }

  async #openAccountKey(id: string, path: Set<string>): Promise<SymmetricKey | null> {
    const held = this.#keys.get(id)
    if (held) return held
    if (path.has(id)) return null
    path.add(id)
    try {
      return await this.#openAccountKeyFromRows(id, path)
    } finally {
      path.delete(id)
    }
  }

  async #openAccountKeyFromRows(id: string, path: Set<string>): Promise<SymmetricKey | null> {
    const row = await this.#source.accountKeyVersion(id)
    if (!row) return null
    const attempts: Attempt[] = []
    for (const next of await this.#source.nextAccountKeyVersions(row)) {
      if (!next.previousVersionWrap) continue
      const newer = await this.#openAccountKey(next.id, path)
      if (!newer) {
        attempts.push({ missing: true })
        continue
      }
      try {
        attempts.push({ key: await unwrapKey(this.#provider, newer, next.previousVersionWrap, id) })
        break
      } catch (error) {
        attempts.push(failureOf(error))
      }
    }
    const key = resultOf(attempts, id)
    if (key) this.#keys.set(id, key)
    return key
  }

  async #openSecretKey(pairId: string, path: Set<string>): Promise<Uint8Array | null> {
    const held = this.#secretKeys.get(pairId)
    if (held) return held
    const pair = await this.#source.accountKeyPair(pairId)
    if (!pair) return null
    const accountKey = await this.#openAccountKey(wrappingKeyIdOf(pair.wrappedSecretKey), path)
    if (!accountKey) return null
    let secretKey: Uint8Array
    try {
      secretKey = await openSecretKey(this.#provider, accountKey, pair.id, pair.wrappedSecretKey)
    } catch (error) {
      throw new CryptoError('E_DECRYPT_FAILED', `The secret key of pair ${pairId} does not open`, {
        cause: error,
      })
    }
    this.#secretKeys.set(pairId, secretKey)
    return secretKey
  }

  async #openKey(keyVersionId: string, path: Set<string>): Promise<SymmetricKey | null> {
    const held = this.#keys.get(keyVersionId)
    if (held) return held
    if (path.has(keyVersionId)) return null
    path.add(keyVersionId)
    try {
      return await this.#openKeyFromRows(keyVersionId, path)
    } finally {
      path.delete(keyVersionId)
    }
  }

  async #openKeyFromRows(keyVersionId: string, path: Set<string>): Promise<SymmetricKey | null> {
    const row = await this.#source.keyVersion(keyVersionId)
    if (!row) return null

    const attempts: Attempt[] = []
    const settle = (key: SymmetricKey) => {
      this.#keys.set(keyVersionId, key)
      return key
    }

    // A grant first: it is one step, where a chain can be long.
    for (const grant of await this.#source.grants(keyVersionId)) {
      const attempt = await this.#unwrap(grant.wrap, keyVersionId, path)
      if ('key' in attempt) return settle(attempt.key)
      attempts.push(attempt)
    }
    if (row.parentWrap) {
      const attempt = await this.#unwrap(row.parentWrap, keyVersionId, path)
      if ('key' in attempt) return settle(attempt.key)
      attempts.push(attempt)
    }
    for (const next of await this.#source.nextKeyVersions(row)) {
      if (!next.previousVersionWrap) continue
      const attempt = await this.#unwrap(next.previousVersionWrap, keyVersionId, path)
      if ('key' in attempt) return settle(attempt.key)
      attempts.push(attempt)
    }
    return resultOf(attempts, keyVersionId)
  }

  /** Opens one wrap with the key that its header names: a key pair, else a symmetric key. */
  async #unwrap(wrap: Uint8Array, wrappedKeyId: string, path: Set<string>): Promise<Attempt> {
    let wrappingKeyId: string
    try {
      wrappingKeyId = wrappingKeyIdOf(wrap)
    } catch (error) {
      return failureOf(error)
    }
    try {
      const pair = this.#keys.has(wrappingKeyId) ? null : await this.#source.accountKeyPair(wrappingKeyId)
      if (pair) {
        if (pair.purpose !== 'encryption') {
          return { failed: new CryptoError('E_KEY_MISMATCH', `Key pair ${pair.id} does not encrypt`) }
        }
        const secretKey = await this.#openSecretKey(pair.id, path)
        if (!secretKey) return { missing: true }
        return {
          key: await unwrapKeyWithSecretKey(this.#provider, { id: pair.id, secretKey }, wrap, wrappedKeyId),
        }
      }
      const wrappingKey =
        (await this.#openAccountKey(wrappingKeyId, path)) ?? (await this.#openKey(wrappingKeyId, path))
      if (!wrappingKey) return { missing: true }
      return { key: await unwrapKey(this.#provider, wrappingKey, wrap, wrappedKeyId) }
    } catch (error) {
      return failureOf(error)
    }
  }
}

/** A grant under the account key, made from a grant to the encryption key pair. */
export interface ConvertedGrant {
  id: string
  keyVersionId: string
  recipientAccountId: string
  wrappingKeyId: string
  wrap: Uint8Array
}

/**
 * Grant conversion (encryption PRD §4.3): a grant arrives wrapped to the account public key (1187
 * bytes). At the first use, the device wraps the same key under the account key (79 bytes), uploads
 * the new grant and deletes the old one. The smaller grant syncs and opens faster.
 *
 * Returns `null` when the grant is already under a symmetric key, or when its key does not open
 * yet.
 */
export async function convertGrant(
  provider: CryptoProvider,
  keyRing: KeyRing,
  source: KeyRingSource,
  grant: KeyGrantRow,
  accountKey: SymmetricKey
): Promise<ConvertedGrant | null> {
  const pair = await source.accountKeyPair(wrappingKeyIdOf(grant.wrap))
  if (!pair) return null
  const key = await keyRing.openWrappedKey(grant.wrap, grant.keyVersionId)
  if (!key) return null
  return {
    id: newKeyId(provider.randomBytes(16)),
    keyVersionId: grant.keyVersionId,
    recipientAccountId: grant.recipientAccountId,
    wrappingKeyId: accountKey.id,
    wrap: await wrapKey(provider, accountKey, key),
  }
}

/** A new key version and its wraps, for the insert-only key rows. */
export interface NewKeyVersion {
  key: SymmetricKey
  /** The key under its parent, when it has one. */
  parentWrap: Uint8Array | null
  /** The previous version under the new key, when there is one. */
  previousVersionWrap: Uint8Array | null
}

/**
 * Makes a new space key or container key, or the next version of one (encryption PRD §4.1). The
 * new version wraps the previous one, so that a holder of the new key reads the old content; old
 * content is never encrypted again.
 */
export async function createKeyVersion(
  provider: CryptoProvider,
  { parent, previous }: { parent?: SymmetricKey; previous?: SymmetricKey } = {}
): Promise<NewKeyVersion> {
  const key = generateSymmetricKey(provider)
  return {
    key,
    parentWrap: parent ? await wrapKey(provider, parent, key) : null,
    previousVersionWrap: previous ? await wrapKey(provider, key, previous) : null,
  }
}
