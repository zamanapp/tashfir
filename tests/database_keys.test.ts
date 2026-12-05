import { describe, expect, test } from 'vitest'
import { equalBytes } from '../src/bytes.ts'
import {
  addDatabaseKeyAccount,
  databaseKeyPragma,
  forgetDatabaseKey,
  generateDatabaseKey,
  keepDatabaseKey,
  openDatabaseKey,
  removeDatabaseKeyAccount,
  type DatabaseKeyEntry,
  type DatabaseKeyHolder,
} from '../src/database_keys.ts'
import {
  IndexedDbDatabaseKeyHolder,
  IndexedDbDeviceKeyHolder,
  webCryptoDeviceWrappingKey,
} from '../src/device_holders/indexed_db.ts'
import {
  keepAccountKeyOnDevice,
  openAccountKeyOnDevice,
  rawDeviceWrappingKey,
  sealDeviceKeyEntryWith,
} from '../src/device_keys.ts'
import { fixedBytes } from './fixtures.ts'
import { providers } from './providers.ts'

const databaseName = 'locale-z-db.sqlite'
const accountId = '0192f7a0-0000-7000-8000-000000000001'
const otherAccountId = '0192f7a0-0000-7000-8000-000000000002'
const accountKey = { id: '0192f7a0-0000-7000-8000-0000000000a1', bytes: fixedBytes(32, 0x21) }
const otherAccountKey = { id: '0192f7a0-0000-7000-8000-0000000000a2', bytes: fixedBytes(32, 0x31) }

describe.each(providers)('database keys ($name)', (provider) => {
  /** A holder in memory, with a wrapping key whose bytes the test chooses. */
  function memoryHolder(wrappingKeyBytes = fixedBytes(32, 0x42)): DatabaseKeyHolder & {
    entries: Map<string, DatabaseKeyEntry>
    wrappingKeyBytes: Uint8Array
  } {
    const entries = new Map<string, DatabaseKeyEntry>()
    const holder = {
      entries,
      wrappingKeyBytes,
      wrappingKey: async () => rawDeviceWrappingKey(provider, holder.wrappingKeyBytes),
      read: async (name: string) => entries.get(name) ?? null,
      write: async (entry: DatabaseKeyEntry) => void entries.set(entry.databaseName, entry),
      delete: async (name: string) => void entries.delete(name),
    }
    return holder
  }

  test('a new key is 256 random bits, and its pragma is a raw hex key', () => {
    const key = generateDatabaseKey(provider)
    expect(key.bytes.length).toBe(32)
    expect(equalBytes(key.bytes, generateDatabaseKey(provider).bytes)).toBe(false)
    expect(databaseKeyPragma({ id: accountKey.id, bytes: fixedBytes(32, 0x00) })).toBe(
      `raw:${'000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'}`
    )
  })

  test('remember me: the key opens with the wrapping key of the device alone', async () => {
    const holder = memoryHolder()
    const databaseKey = generateDatabaseKey(provider)
    await keepDatabaseKey(provider, holder, { databaseName, databaseKey })
    expect(holder.entries.get(databaseName)?.accountWraps).toEqual([])

    const result = await openDatabaseKey(provider, holder, databaseName)
    expect(result.status).toBe('open')
    if (result.status === 'open') {
      expect(result.key.id).toBe(databaseKey.id)
      expect(equalBytes(result.key.bytes, databaseKey.bytes)).toBe(true)
    }
  })

  test('remember me: a new wrapping key, an edit or another database name gives "none"', async () => {
    const holder = memoryHolder()
    const databaseKey = generateDatabaseKey(provider)
    await keepDatabaseKey(provider, holder, { databaseName, databaseKey })
    const entry = holder.entries.get(databaseName)!

    holder.entries.set('other.sqlite', { ...entry, databaseName: 'other.sqlite' })
    expect((await openDatabaseKey(provider, holder, 'other.sqlite')).status).toBe('none')

    holder.entries.set(databaseName, { ...entry, databaseKeyId: otherAccountKey.id })
    expect((await openDatabaseKey(provider, holder, databaseName)).status).toBe('none')

    holder.entries.set(databaseName, entry)
    holder.wrappingKeyBytes = fixedBytes(32, 0x43)
    expect((await openDatabaseKey(provider, holder, databaseName)).status).toBe('none')
  })

  test('do not remember me: locked until the password opens the account key', async () => {
    const holder = memoryHolder()
    const databaseKey = generateDatabaseKey(provider)
    await keepDatabaseKey(provider, holder, { databaseName, databaseKey, accounts: [{ accountId, accountKey }] })
    expect(holder.entries.get(databaseName)?.sealed).toBeNull()

    // After a reload the account key is gone: the file stays.
    expect((await openDatabaseKey(provider, holder, databaseName)).status).toBe('locked')

    const result = await openDatabaseKey(provider, holder, databaseName, [{ accountId, accountKey }])
    expect(result.status).toBe('open')
    if (result.status === 'open') expect(equalBytes(result.key.bytes, databaseKey.bytes)).toBe(true)
  })

  test('do not remember me: another account that signs in cannot open the key', async () => {
    const holder = memoryHolder()
    const databaseKey = generateDatabaseKey(provider)
    await keepDatabaseKey(provider, holder, { databaseName, databaseKey, accounts: [{ accountId, accountKey }] })

    const result = await openDatabaseKey(provider, holder, databaseName, [
      { accountId: otherAccountId, accountKey: otherAccountKey },
    ])
    expect(result.status).toBe('none')
  })

  test('do not remember me: a new account key of the same account cannot open it', async () => {
    const holder = memoryHolder()
    const databaseKey = generateDatabaseKey(provider)
    await keepDatabaseKey(provider, holder, { databaseName, databaseKey, accounts: [{ accountId, accountKey }] })

    const afterReset = { id: '0192f7a0-0000-7000-8000-0000000000a3', bytes: fixedBytes(32, 0x51) }
    expect((await openDatabaseKey(provider, holder, databaseName, [{ accountId, accountKey: afterReset }])).status).toBe('none')
  })

  test('do not remember me: a second account gets its own wrap, and keeps it when the first signs out', async () => {
    const holder = memoryHolder()
    const databaseKey = generateDatabaseKey(provider)
    await keepDatabaseKey(provider, holder, { databaseName, databaseKey, accounts: [{ accountId, accountKey }] })
    await addDatabaseKeyAccount(provider, holder, {
      databaseName,
      databaseKey,
      accountId: otherAccountId,
      accountKey: otherAccountKey,
    })
    expect(holder.entries.get(databaseName)?.accountWraps.map((accountWrap) => accountWrap.accountId)).toEqual([
      accountId,
      otherAccountId,
    ])

    await removeDatabaseKeyAccount(holder, databaseName, accountId)
    expect((await openDatabaseKey(provider, holder, databaseName, [{ accountId, accountKey }])).status).toBe('none')
    const result = await openDatabaseKey(provider, holder, databaseName, [
      { accountId: otherAccountId, accountKey: otherAccountKey },
    ])
    expect(result.status).toBe('open')

    // The last account signs out: no wrap is left.
    await removeDatabaseKeyAccount(holder, databaseName, otherAccountId)
    expect((await openDatabaseKey(provider, holder, databaseName, [{ accountId, accountKey }])).status).toBe('none')
  })

  test('a wrap cannot be added for another database key', async () => {
    const holder = memoryHolder()
    await keepDatabaseKey(provider, holder, {
      databaseName,
      databaseKey: generateDatabaseKey(provider),
      accounts: [{ accountId, accountKey }],
    })
    const code = await addDatabaseKeyAccount(provider, holder, {
      databaseName,
      databaseKey: generateDatabaseKey(provider),
      accountId: otherAccountId,
      accountKey: otherAccountKey,
    }).catch((error: { code?: string }) => error.code)
    expect(code).toBe('E_INVALID_INPUT')
  })

  test('forget deletes the entry', async () => {
    const holder = memoryHolder()
    await keepDatabaseKey(provider, holder, { databaseName, databaseKey: generateDatabaseKey(provider) })
    await forgetDatabaseKey(holder, databaseName)
    expect((await openDatabaseKey(provider, holder, databaseName)).status).toBe('none')
  })
})

describe.runIf(typeof indexedDB !== 'undefined')('IndexedDB database key holder', () => {
  const [provider] = providers

  test('a database key and an account key share the wrapping key of the device', async () => {
    const idbName = `tashfir-database-keys-${crypto.randomUUID()}`
    const deviceHolder = new IndexedDbDeviceKeyHolder(idbName)
    const databaseHolder = new IndexedDbDatabaseKeyHolder(idbName)
    const databaseKey = generateDatabaseKey(provider)

    await keepAccountKeyOnDevice(provider, deviceHolder, { accountId, accountKey })
    await keepDatabaseKey(provider, databaseHolder, { databaseName, databaseKey })

    const result = await openDatabaseKey(provider, new IndexedDbDatabaseKeyHolder(idbName), databaseName)
    expect(result.status).toBe('open')
    if (result.status === 'open') expect(equalBytes(result.key.bytes, databaseKey.bytes)).toBe(true)
    expect((await openAccountKeyOnDevice(deviceHolder, accountId))?.id).toBe(accountKey.id)

    await forgetDatabaseKey(databaseHolder, databaseName)
    expect((await openDatabaseKey(provider, databaseHolder, databaseName)).status).toBe('none')
    indexedDB.deleteDatabase(idbName)
  })

  test('a holder of version 1 keeps its account keys after the upgrade to version 2', async () => {
    const idbName = `tashfir-upgrade-${crypto.randomUUID()}`
    // The shape and the content of version 1, as tashfir 1.4 to 1.6 made them.
    const wrappingKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
    const entry = await sealDeviceKeyEntryWith(
      webCryptoDeviceWrappingKey(wrappingKey),
      { accountId, accountKey, expiresAt: null },
      provider.randomBytes(12)
    )
    await new Promise<void>((resolve, reject) => {
      const request = indexedDB.open(idbName, 1)
      request.onupgradeneeded = () => {
        request.result.createObjectStore('entries', { keyPath: 'accountId' })
        request.result.createObjectStore('wrapping-key')
      }
      request.onsuccess = () => {
        const transaction = request.result.transaction(['entries', 'wrapping-key'], 'readwrite')
        transaction.objectStore('entries').put(entry)
        transaction.objectStore('wrapping-key').put(wrappingKey, 'device')
        transaction.oncomplete = () => {
          request.result.close()
          resolve()
        }
        transaction.onerror = () => reject(transaction.error)
      }
      request.onerror = () => reject(request.error)
    })

    const databaseKey = generateDatabaseKey(provider)
    await keepDatabaseKey(provider, new IndexedDbDatabaseKeyHolder(idbName), { databaseName, databaseKey })
    expect((await openAccountKeyOnDevice(new IndexedDbDeviceKeyHolder(idbName), accountId))?.id).toBe(accountKey.id)
    expect((await openDatabaseKey(provider, new IndexedDbDatabaseKeyHolder(idbName), databaseName)).status).toBe('open')
    indexedDB.deleteDatabase(idbName)
  })
})
