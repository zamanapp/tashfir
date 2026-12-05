import { concatBytes, toHex, uuidToBytes } from './bytes.ts'
import { encodeCbor } from './cbor.ts'
import type { DeviceWrappingKey } from './device_keys.ts'
import { generateSymmetricKey, unwrapKey, wrapKey, type SymmetricKey } from './envelope.ts'
import { CryptoError } from './errors.ts'
import type { CryptoProvider } from './provider.ts'

/**
 * The key of the local database of a device (encryption PRD §4.7). SQLite3MultipleCiphers
 * encrypts each page of the file with it. One database holds all the accounts of a device, so the
 * key belongs to the database, not to an account. A new file gets a new key; a file is never
 * rekeyed.
 *
 * The key is kept as the account key is (§4.5):
 *
 * - "Remember me": sealed under the wrapping key of the device. `sealed` = version (1) ‖ nonce
 *   (12) ‖ AES-256-GCM ciphertext of the key ‖ tag (16). The associated data binds the name of the
 *   database and the key UUID, so an entry cannot be used for another database.
 * - "Do not remember me": wrapped under the account key of each signed-in account, with the
 *   symmetric key wrap of the envelope. After a reload, the password opens the account key, and the
 *   account key opens the database key.
 */

export const DATABASE_KEY_FORMAT_VERSION = 1
const DATABASE_KEY_LABEL = new TextEncoder().encode('tashfir-database-key-v1')
const NONCE_LENGTH = 12

/** The database key wrapped under the account key of one account. */
export interface DatabaseKeyAccountWrap {
  accountId: string
  accountKeyId: string
  wrap: Uint8Array
}

/** What a holder keeps for one database. */
export interface DatabaseKeyEntry {
  databaseName: string
  databaseKeyId: string
  /** "Remember me": the key sealed under the wrapping key of the device. */
  sealed: Uint8Array | null
  /** "Do not remember me": the key under the account key of each signed-in account. */
  accountWraps: DatabaseKeyAccountWrap[]
}

/** Where a runtime keeps the entries. It shares the wrapping key of the device keys. */
export interface DatabaseKeyHolder {
  wrappingKey(): Promise<DeviceWrappingKey>
  read(databaseName: string): Promise<DatabaseKeyEntry | null>
  write(entry: DatabaseKeyEntry): Promise<void>
  delete(databaseName: string): Promise<void>
}

/** A new database key: 256 bits from the random generator of the OS, with no seed. */
export function generateDatabaseKey(provider: CryptoProvider): SymmetricKey {
  return generateSymmetricKey(provider)
}

/**
 * The value of `PRAGMA key` for SQLite3MultipleCiphers. A raw key skips the PBKDF2 step at each
 * open. Run `PRAGMA user_version` after it: a wrong key fails there at once.
 */
export function databaseKeyPragma(key: SymmetricKey): string {
  return `raw:${toHex(key.bytes)}`
}

/** The associated data of a sealed entry: the label, then deterministic CBOR with integer keys. */
export function databaseKeyAssociatedData(entry: Pick<DatabaseKeyEntry, 'databaseName' | 'databaseKeyId'>): Uint8Array {
  return concatBytes(
    DATABASE_KEY_LABEL,
    encodeCbor(
      new Map<number, unknown>([
        [0, DATABASE_KEY_FORMAT_VERSION],
        [1, entry.databaseName],
        [2, uuidToBytes(entry.databaseKeyId)],
      ])
    )
  )
}

/** Seals a database key with a chosen nonce. Only the test vectors choose it (`/testing`). */
export async function sealDatabaseKeyWith(
  wrappingKey: DeviceWrappingKey,
  input: { databaseName: string; databaseKey: SymmetricKey },
  nonce: Uint8Array
): Promise<Uint8Array> {
  const ciphertext = await wrappingKey.seal(
    nonce,
    input.databaseKey.bytes,
    databaseKeyAssociatedData({ databaseName: input.databaseName, databaseKeyId: input.databaseKey.id })
  )
  return concatBytes(new Uint8Array([DATABASE_KEY_FORMAT_VERSION]), nonce, ciphertext)
}

/** Opens a sealed entry. Throws `E_DECRYPT_FAILED` when it does not open with this wrapping key. */
export async function openSealedDatabaseKey(
  wrappingKey: DeviceWrappingKey,
  entry: Pick<DatabaseKeyEntry, 'databaseName' | 'databaseKeyId'> & { sealed: Uint8Array }
): Promise<SymmetricKey> {
  if (entry.sealed[0] !== DATABASE_KEY_FORMAT_VERSION) {
    throw new CryptoError('E_UNKNOWN_VERSION', 'unknown database key format version')
  }
  const nonce = entry.sealed.subarray(1, 1 + NONCE_LENGTH)
  const ciphertext = entry.sealed.subarray(1 + NONCE_LENGTH)
  try {
    const bytes = await wrappingKey.open(nonce, ciphertext, databaseKeyAssociatedData(entry))
    return { id: entry.databaseKeyId, bytes }
  } catch {
    throw new CryptoError('E_DECRYPT_FAILED', 'the database key entry does not open')
  }
}

/**
 * Keeps the key of a database on this device, in place of an earlier entry. With `accounts`, the
 * key is wrapped under each account key ("do not remember me"); without it, it is sealed under the
 * wrapping key of the device ("remember me").
 */
export async function keepDatabaseKey(
  provider: CryptoProvider,
  holder: DatabaseKeyHolder,
  input: {
    databaseName: string
    databaseKey: SymmetricKey
    accounts?: { accountId: string; accountKey: SymmetricKey }[]
  }
): Promise<void> {
  const remember = input.accounts === undefined
  await holder.write({
    databaseName: input.databaseName,
    databaseKeyId: input.databaseKey.id,
    sealed: remember
      ? await sealDatabaseKeyWith(await holder.wrappingKey(), input, provider.randomBytes(NONCE_LENGTH))
      : null,
    accountWraps: remember
      ? []
      : await Promise.all(
          input.accounts!.map(async ({ accountId, accountKey }) => ({
            accountId,
            accountKeyId: accountKey.id,
            wrap: await wrapKey(provider, accountKey, input.databaseKey),
          }))
        ),
  })
}

/**
 * Wraps the database key for one more account ("do not remember me"), for example when a second
 * account signs in. An earlier wrap of the same account is replaced.
 */
export async function addDatabaseKeyAccount(
  provider: CryptoProvider,
  holder: DatabaseKeyHolder,
  input: { databaseName: string; databaseKey: SymmetricKey; accountId: string; accountKey: SymmetricKey }
): Promise<void> {
  const entry = await holder.read(input.databaseName)
  if (!entry || entry.databaseKeyId !== input.databaseKey.id) {
    throw new CryptoError('E_INVALID_INPUT', 'no entry of this database key to add an account to')
  }
  await holder.write({
    ...entry,
    accountWraps: [
      ...entry.accountWraps.filter((accountWrap) => accountWrap.accountId !== input.accountId),
      {
        accountId: input.accountId,
        accountKeyId: input.accountKey.id,
        wrap: await wrapKey(provider, input.accountKey, input.databaseKey),
      },
    ],
  })
}

/** Removes the wrap of one account, at its sign-out. The other accounts keep theirs. */
export async function removeDatabaseKeyAccount(
  holder: DatabaseKeyHolder,
  databaseName: string,
  accountId: string
): Promise<void> {
  const entry = await holder.read(databaseName)
  if (!entry) return
  await holder.write({
    ...entry,
    accountWraps: entry.accountWraps.filter((accountWrap) => accountWrap.accountId !== accountId),
  })
}

export type DatabaseKeyResult =
  | { status: 'open'; key: SymmetricKey }
  /**
   * "Do not remember me" and the device holds no account key yet: ask for the password, then try
   * again. Keep the file.
   */
  | { status: 'locked' }
  /**
   * No entry, or no way in: the device wrapping key changed, the entry was edited, no account wrap
   * is left, or the account keys that the device holds open none of them. The file cannot be read;
   * delete it and start a new one with a new key.
   */
  | { status: 'none' }

/**
 * The key of a database. `accountKeys` are the account keys that the device holds now, for an
 * entry of "do not remember me".
 */
export async function openDatabaseKey(
  provider: CryptoProvider,
  holder: DatabaseKeyHolder,
  databaseName: string,
  accountKeys: { accountId: string; accountKey: SymmetricKey }[] = []
): Promise<DatabaseKeyResult> {
  const entry = await holder.read(databaseName)
  if (!entry || entry.databaseName !== databaseName) return { status: 'none' }

  if (entry.sealed) {
    try {
      return { status: 'open', key: await openSealedDatabaseKey(await holder.wrappingKey(), { ...entry, sealed: entry.sealed }) }
    } catch (error) {
      if (!(error instanceof CryptoError)) throw error
      return { status: 'none' }
    }
  }

  if (entry.accountWraps.length === 0) return { status: 'none' }
  // With no account key yet, the person has not entered the password since the reload.
  if (accountKeys.length === 0) return { status: 'locked' }
  for (const accountWrap of entry.accountWraps) {
    const held = accountKeys.find(
      ({ accountId, accountKey }) => accountId === accountWrap.accountId && accountKey.id === accountWrap.accountKeyId
    )
    if (!held) continue
    try {
      return { status: 'open', key: await unwrapKey(provider, held.accountKey, accountWrap.wrap, entry.databaseKeyId) }
    } catch (error) {
      if (!(error instanceof CryptoError)) throw error
    }
  }
  // An account key is held and opens nothing: another account signed in, or its account key is
  // new since a reset. Its person cannot read this file, so it starts again (PRD §4.7).
  return { status: 'none' }
}

/** Deletes the key of a database, with its file (the last sign-out, a fresh start). */
export async function forgetDatabaseKey(holder: DatabaseKeyHolder, databaseName: string): Promise<void> {
  await holder.delete(databaseName)
}
