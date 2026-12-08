import { describe, expect, test } from 'vitest'
import { createAccountKeys, createResetKeys, wrapSecretKey } from '../src/account_keys.ts'
import { equalBytes } from '../src/bytes.ts'
import { generateSymmetricKey, wrapKey, type SymmetricKey } from '../src/envelope.ts'
import { generateKemKeyPair, wrapKeyToPublicKey } from '../src/hpke.ts'
import {
  convertGrant,
  createKeyVersion,
  KeyRing,
  type AccountKeyPairRow,
  type AccountKeyVersionRow,
  type KeyGrantRow,
  type KeyRingSource,
  type KeyVersionRow,
} from '../src/keyring.ts'
import type { CryptoProvider } from '../src/provider.ts'
import { fixedBytes } from './fixtures.ts'
import { providers } from './providers.ts'

const accountId = '0192f7a0-0000-7000-8000-0000000000c1'
const spaceId = '0192f7a0-0000-7000-8000-0000000000d1'

/** The rows of one device, as its local database would hold them. */
class Rows implements KeyRingSource {
  accountKeyVersions: AccountKeyVersionRow[] = []
  accountKeyPairs: AccountKeyPairRow[] = []
  keyVersions: KeyVersionRow[] = []
  keyGrants: KeyGrantRow[] = []

  async accountKeyVersion(id: string) {
    return this.accountKeyVersions.find((row) => row.id === id) ?? null
  }

  async nextAccountKeyVersions(row: AccountKeyVersionRow) {
    return this.accountKeyVersions.filter(
      (other) => other.accountId === row.accountId && other.version === row.version + 1
    )
  }

  async accountKeyPair(id: string) {
    return this.accountKeyPairs.find((row) => row.id === id) ?? null
  }

  async keyVersion(id: string) {
    return this.keyVersions.find((row) => row.id === id) ?? null
  }

  async nextKeyVersions(row: KeyVersionRow) {
    return this.keyVersions.filter(
      (other) =>
        other.spaceId === row.spaceId &&
        other.keyDomain === row.keyDomain &&
        other.containerType === row.containerType &&
        other.containerId === row.containerId &&
        other.version === row.version + 1
    )
  }

  async grants(keyVersionId: string) {
    return this.keyGrants.filter((row) => row.keyVersionId === keyVersionId)
  }
}

function spaceKeyRow(key: SymmetricKey, version: number, previousVersionWrap: Uint8Array | null = null): KeyVersionRow {
  return {
    id: key.id,
    spaceId,
    keyDomain: 'email',
    containerType: null,
    containerId: null,
    version,
    parentWrap: null,
    previousVersionWrap,
  }
}

let grantCount = 0
function grantRow(keyVersionId: string, wrappingKeyId: string, wrap: Uint8Array): KeyGrantRow {
  grantCount += 1
  return {
    id: `0192f7a0-0000-7000-8000-${grantCount.toString(16).padStart(12, '0')}`,
    keyVersionId,
    recipientAccountId: accountId,
    wrappingKeyId,
    wrap,
  }
}

/** A new account as the server stores it, and a space key granted to its encryption key pair. */
async function accountWithSpaceKey(provider: CryptoProvider) {
  const keys = await createAccountKeys(provider, { accountId, exportKey: fixedBytes(64, 0x41) })
  const rows = new Rows()
  rows.accountKeyVersions.push({ id: keys.accountKey.id, accountId, version: 1, previousVersionWrap: null })
  for (const pair of keys.bundle.keyPairs) {
    rows.accountKeyPairs.push({ id: pair.id, accountId, purpose: pair.purpose, wrappedSecretKey: pair.wrappedSecretKey })
  }
  const { key: spaceKey } = await createKeyVersion(provider)
  rows.keyVersions.push(spaceKeyRow(spaceKey, 1))
  rows.keyGrants.push(
    grantRow(spaceKey.id, keys.encryptionKeyPair.id, await wrapKeyToPublicKey(provider, keys.encryptionKeyPair, spaceKey))
  )
  return { keys, rows, spaceKey }
}

async function errorCodeOf(action: () => Promise<unknown>): Promise<string | undefined> {
  try {
    await action()
  } catch (error) {
    return (error as { code?: string }).code
  }
  return undefined
}

describe.each(providers)('key ring ($name)', (provider) => {
  test('a space key opens through its grant to the encryption key pair', async () => {
    const { keys, rows, spaceKey } = await accountWithSpaceKey(provider)
    const keyRing = new KeyRing(provider, rows, [keys.accountKey])

    const opened = await keyRing.openKey(spaceKey.id)
    expect(opened?.id).toBe(spaceKey.id)
    expect(equalBytes(opened!.bytes, spaceKey.bytes)).toBe(true)

    const secretKey = await keyRing.openSecretKey(keys.encryptionKeyPair.id)
    expect(equalBytes(secretKey!, keys.encryptionKeyPair.secretKey)).toBe(true)
  })

  test('a converted grant is under the account key and opens the same key alone', async () => {
    const { keys, rows, spaceKey } = await accountWithSpaceKey(provider)
    const keyRing = new KeyRing(provider, rows, [keys.accountKey])
    const [publicKeyGrant] = rows.keyGrants

    const converted = await convertGrant(provider, keyRing, rows, publicKeyGrant, keys.accountKey)
    expect(converted).not.toBeNull()
    expect(converted!.wrappingKeyId).toBe(keys.accountKey.id)
    expect(converted!.keyVersionId).toBe(spaceKey.id)
    expect(converted!.wrap.length).toBe(79)
    expect(converted!.id).not.toBe(publicKeyGrant.id)

    // The device uploads the new grant and deletes the old one.
    rows.keyGrants = [grantRow(converted!.keyVersionId, converted!.wrappingKeyId, converted!.wrap)]
    const fresh = new KeyRing(provider, rows, [keys.accountKey])
    expect(equalBytes((await fresh.openKey(spaceKey.id))!.bytes, spaceKey.bytes)).toBe(true)

    // A grant under the account key needs no conversion.
    expect(await convertGrant(provider, fresh, rows, rows.keyGrants[0], keys.accountKey)).toBeNull()
  })

  test('an older version of a space key opens through the newer version', async () => {
    const { keys, rows, spaceKey } = await accountWithSpaceKey(provider)
    const second = await createKeyVersion(provider, { previous: spaceKey })
    rows.keyVersions.push(spaceKeyRow(second.key, 2, second.previousVersionWrap))
    // Only the newest version is granted, as after a rotation.
    rows.keyGrants = [grantRow(second.key.id, keys.accountKey.id, await wrapKey(provider, keys.accountKey, second.key))]

    const keyRing = new KeyRing(provider, rows, [keys.accountKey])
    expect(equalBytes((await keyRing.openKey(spaceKey.id))!.bytes, spaceKey.bytes)).toBe(true)
  })

  test('a container key opens under its space key, and an item key under the container key', async () => {
    const { keys, rows, spaceKey } = await accountWithSpaceKey(provider)
    const container = await createKeyVersion(provider, { parent: spaceKey })
    rows.keyVersions.push({
      ...spaceKeyRow(container.key, 1),
      containerType: 'email_threads',
      containerId: '0192f7a0-0000-7000-8000-0000000000e1',
      parentWrap: container.parentWrap,
    })
    const itemKey = generateSymmetricKey(provider)
    const itemKeyWrap = await wrapKey(provider, container.key, itemKey)

    const keyRing = new KeyRing(provider, rows, [keys.accountKey])
    const opened = await keyRing.openWrappedKey(itemKeyWrap, itemKey.id)
    expect(equalBytes(opened!.bytes, itemKey.bytes)).toBe(true)
  })

  test('an item key wrapped to the encryption key pair opens (inbound mail)', async () => {
    const { keys, rows } = await accountWithSpaceKey(provider)
    const itemKey = generateSymmetricKey(provider)
    const wrap = await wrapKeyToPublicKey(provider, keys.encryptionKeyPair, itemKey)

    const keyRing = new KeyRing(provider, rows, [keys.accountKey])
    expect(equalBytes((await keyRing.openWrappedKey(wrap, itemKey.id))!.bytes, itemKey.bytes)).toBe(true)
  })

  test('an older account key version opens through the next version, and so does its key pair', async () => {
    const { keys, rows, spaceKey } = await accountWithSpaceKey(provider)
    const second = await createKeyVersion(provider, { previous: keys.accountKey })
    rows.accountKeyVersions.push({ id: second.key.id, accountId, version: 2, previousVersionWrap: second.previousVersionWrap })

    // The device holds only the newest account key.
    const keyRing = new KeyRing(provider, rows, [second.key])
    expect(equalBytes((await keyRing.openAccountKey(keys.accountKey.id))!.bytes, keys.accountKey.bytes)).toBe(true)
    expect(equalBytes((await keyRing.openKey(spaceKey.id))!.bytes, spaceKey.bytes)).toBe(true)
  })

  test('after a reset, the grant to the new key pair opens the key, and the old one is skipped', async () => {
    const { keys, rows, spaceKey } = await accountWithSpaceKey(provider)
    const reset = await createResetKeys(provider, {
      accountId,
      exportKey: fixedBytes(64, 0x42),
      chainHead: { nextSequence: 2, previousHash: fixedBytes(32, 0x01) },
      version: 2,
    })
    // A reset makes a new account key, not a version that wraps the old one.
    rows.accountKeyVersions.push({ id: reset.accountKey.id, accountId, version: 2, previousVersionWrap: null })
    for (const pair of reset.bundle.keyPairs) {
      rows.accountKeyPairs.push({ id: pair.id, accountId, purpose: pair.purpose, wrappedSecretKey: pair.wrappedSecretKey })
    }
    rows.keyGrants.push(
      grantRow(spaceKey.id, reset.encryptionKeyPair.id, await wrapKeyToPublicKey(provider, reset.encryptionKeyPair, spaceKey))
    )

    const keyRing = new KeyRing(provider, rows, [reset.accountKey])
    expect(equalBytes((await keyRing.openKey(spaceKey.id))!.bytes, spaceKey.bytes)).toBe(true)
    // The old account key does not open: no newer version wraps it.
    expect(await keyRing.openAccountKey(keys.accountKey.id)).toBeNull()
  })

  test('a key whose rows have not synced is "not yet", and opens once they arrive', async () => {
    const { keys, rows, spaceKey } = await accountWithSpaceKey(provider)
    const grants = rows.keyGrants
    rows.keyGrants = []
    const keyRing = new KeyRing(provider, rows, [keys.accountKey])

    expect(await keyRing.openKey(spaceKey.id)).toBeNull()
    expect(await keyRing.openKey('0192f7a0-0000-7000-8000-0000000000ff')).toBeNull()

    rows.keyGrants = grants
    expect(equalBytes((await keyRing.openKey(spaceKey.id))!.bytes, spaceKey.bytes)).toBe(true)
  })

  test('a grant that opens nothing is an error when no other way is left', async () => {
    const { keys, rows, spaceKey } = await accountWithSpaceKey(provider)
    // A wrap of another key, under the account key, filed as the grant of the space key.
    const other = generateSymmetricKey(provider)
    rows.keyGrants = [grantRow(spaceKey.id, keys.accountKey.id, await wrapKey(provider, keys.accountKey, other))]

    const keyRing = new KeyRing(provider, rows, [keys.accountKey])
    expect(await errorCodeOf(() => keyRing.openKey(spaceKey.id))).toBe('E_DECRYPT_FAILED')
  })

  test('a broken grant does not hide a grant that opens', async () => {
    const { keys, rows, spaceKey } = await accountWithSpaceKey(provider)
    const other = generateSymmetricKey(provider)
    rows.keyGrants.unshift(grantRow(spaceKey.id, keys.accountKey.id, await wrapKey(provider, keys.accountKey, other)))

    const keyRing = new KeyRing(provider, rows, [keys.accountKey])
    expect(equalBytes((await keyRing.openKey(spaceKey.id))!.bytes, spaceKey.bytes)).toBe(true)
  })

  test('a broken grant with a missing way is still "not yet"', async () => {
    const { keys, rows, spaceKey } = await accountWithSpaceKey(provider)
    const other = generateSymmetricKey(provider)
    // A grant to a key pair whose row has not synced, and a grant that opens another key.
    const stranger = await generateKemKeyPair(provider)
    rows.keyGrants = [
      grantRow(spaceKey.id, keys.accountKey.id, await wrapKey(provider, keys.accountKey, other)),
      grantRow(spaceKey.id, stranger.id, await wrapKeyToPublicKey(provider, stranger, spaceKey)),
    ]

    const keyRing = new KeyRing(provider, rows, [keys.accountKey])
    expect(await keyRing.openKey(spaceKey.id)).toBeNull()
  })

  test('the ID that a row gives for the wrapping key does not matter: the header decides', async () => {
    const { keys, rows, spaceKey } = await accountWithSpaceKey(provider)
    rows.keyGrants[0] = { ...rows.keyGrants[0], wrappingKeyId: keys.signingKeyPair.id }

    const keyRing = new KeyRing(provider, rows, [keys.accountKey])
    expect(equalBytes((await keyRing.openKey(spaceKey.id))!.bytes, spaceKey.bytes)).toBe(true)
  })

  test('a wrap to the signing key pair is refused', async () => {
    const { keys, rows, spaceKey } = await accountWithSpaceKey(provider)
    // Make a public-key wrap whose header names the signing pair: an X-Wing pair with its UUID.
    const kem = await generateKemKeyPair(provider)
    const disguised = { ...kem, id: keys.signingKeyPair.id }
    rows.keyGrants = [grantRow(spaceKey.id, disguised.id, await wrapKeyToPublicKey(provider, disguised, spaceKey))]

    const keyRing = new KeyRing(provider, rows, [keys.accountKey])
    const error = await keyRing.openKey(spaceKey.id).catch((thrown: unknown) => thrown as { code: string; cause?: { code?: string } })
    expect(error).toMatchObject({ code: 'E_DECRYPT_FAILED', cause: { code: 'E_KEY_MISMATCH' } })
  })

  test('rows that wrap each other in a loop end as "not yet"', async () => {
    const first = generateSymmetricKey(provider)
    const second = generateSymmetricKey(provider)
    const rows = new Rows()
    rows.keyVersions.push(
      { ...spaceKeyRow(first, 1), keyDomain: 'space', parentWrap: await wrapKey(provider, second, first) },
      { ...spaceKeyRow(second, 1), keyDomain: 'drive', parentWrap: await wrapKey(provider, first, second) }
    )

    const keyRing = new KeyRing(provider, rows)
    expect(await keyRing.openKey(first.id)).toBeNull()
  })

  test('an old version opens through a chain of many rotations', async () => {
    const accountKey = generateSymmetricKey(provider)
    const versions = [generateSymmetricKey(provider)]
    const rows = new Rows()
    rows.keyVersions.push(spaceKeyRow(versions[0]!, 1))
    // More rotations than any fixed limit on the length of a chain would allow.
    for (let version = 2; version <= 200; version += 1) {
      const key = generateSymmetricKey(provider)
      rows.keyVersions.push(spaceKeyRow(key, version, await wrapKey(provider, key, versions.at(-1)!)))
      versions.push(key)
    }
    const newest = versions.at(-1)!
    rows.keyGrants = [grantRow(newest.id, accountKey.id, await wrapKey(provider, accountKey, newest))]

    const keyRing = new KeyRing(provider, rows, [accountKey])
    const oldest = await keyRing.openKey(versions[0]!.id)
    expect(equalBytes(oldest!.bytes, versions[0]!.bytes)).toBe(true)
  })

  test('forget removes every opened key', async () => {
    const { keys, rows, spaceKey } = await accountWithSpaceKey(provider)
    const keyRing = new KeyRing(provider, rows, [keys.accountKey])
    expect(await keyRing.openKey(spaceKey.id)).not.toBeNull()

    keyRing.forget()
    expect(await keyRing.openKey(spaceKey.id)).toBeNull()
    expect(await keyRing.openSecretKey(keys.encryptionKeyPair.id)).toBeNull()
  })

  test('a secret key under another account key is an error', async () => {
    const { keys, rows } = await accountWithSpaceKey(provider)
    const pair = rows.accountKeyPairs.find((row) => row.purpose === 'encryption')!
    // Sealed under an account key with the same UUID but other bytes.
    const impostor = { id: keys.accountKey.id, bytes: fixedBytes(32, 0x07) }
    pair.wrappedSecretKey = await wrapSecretKey(provider, impostor, keys.encryptionKeyPair)

    const keyRing = new KeyRing(provider, rows, [keys.accountKey])
    expect(await errorCodeOf(() => keyRing.openSecretKey(pair.id))).toBe('E_DECRYPT_FAILED')
  })
})
