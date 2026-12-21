import { describe, expect, test } from 'vitest'
import { concatBytes } from '../src/bytes.ts'
import { generateSymmetricKey } from '../src/envelope.ts'
import { encryptFileForServerDedup } from '../src/server_dedup.ts'
import { storageKey } from '../src/storage_key.ts'
import { decryptFile, decryptFileStream, encryptFile, encryptFileStream } from '../src/stream.ts'
import { patternBytes } from './fixtures.ts'
import { providers } from './providers.ts'

const segment = 64 * 1024

async function* chunksOf(bytes: Uint8Array, size: number): AsyncGenerator<Uint8Array> {
  for (let offset = 0; offset < bytes.length; offset += size) {
    yield bytes.subarray(offset, offset + size)
  }
}

async function collect(stream: AsyncIterable<Uint8Array>): Promise<Uint8Array> {
  const chunks: Uint8Array[] = []
  for await (const chunk of stream) chunks.push(chunk)
  return concatBytes(...chunks)
}

describe.each(providers)('file streams ($name)', (provider) => {
  test('a streamed file opens with the whole-file decrypt, and the other way round', async () => {
    const key = generateSymmetricKey(provider)
    for (const length of [0, 1, segment - 1, segment, segment + 1, 2 * segment + 5]) {
      const plaintext = patternBytes(length)
      // Odd chunk sizes, so that segment edges fall inside chunks.
      const streamed = await collect(encryptFileStream(provider, key, chunksOf(plaintext, 7777)))
      expect(await decryptFile(provider, key, streamed)).toEqual(plaintext)

      const whole = await encryptFile(provider, key, plaintext)
      expect(await collect(decryptFileStream(provider, key, chunksOf(whole, 1000)))).toEqual(
        plaintext
      )
    }
  })

  test('a streamed decrypt fails on a cut file', async () => {
    const key = generateSymmetricKey(provider)
    const whole = await encryptFile(provider, key, patternBytes(2 * segment + 10))
    const cut = whole.subarray(0, 25 + segment + 16)
    await expect(collect(decryptFileStream(provider, key, chunksOf(cut, 4096)))).rejects.toMatchObject(
      { code: 'E_DECRYPT_FAILED' }
    )
  })

  test('a streamed decrypt asks for the key that the header names, once', async () => {
    const key = generateSymmetricKey(provider)
    const plaintext = patternBytes(segment + 9)
    const whole = await encryptFile(provider, key, plaintext)
    const askedFor: string[] = []
    const opened = await collect(
      decryptFileStream(
        provider,
        async (fileKeyId) => {
          askedFor.push(fileKeyId)
          return key
        },
        chunksOf(whole, 10)
      )
    )
    expect(opened).toEqual(plaintext)
    expect(askedFor).toEqual([key.id])
  })

  test('a streamed decrypt refuses a key other than the one the header names', async () => {
    const whole = await encryptFile(provider, generateSymmetricKey(provider), patternBytes(100))
    const other = generateSymmetricKey(provider)
    await expect(
      collect(decryptFileStream(provider, async () => other, chunksOf(whole, 64)))
    ).rejects.toMatchObject({ code: 'E_KEY_MISMATCH' })
  })
})

describe.each(providers)('server dedup, tier 1 only ($name)', (provider) => {
  const secret = { id: '0192f7a0-0000-7000-8000-0000000000e1', bytes: new Uint8Array(32).fill(3) }

  test('the same content under the same secret gives the same file', async () => {
    const plaintext = patternBytes(segment + 3)
    const first = await encryptFileForServerDedup(provider, secret, plaintext)
    const second = await encryptFileForServerDedup(provider, secret, plaintext)
    expect(storageKey(second.encrypted)).toBe(storageKey(first.encrypted))
    expect(second.key).toEqual(first.key)
    expect(await decryptFile(provider, first.key, first.encrypted)).toEqual(plaintext)
    // A version 8 UUID: never one of the random v7 key UUIDs.
    expect(first.key.id[14]).toBe('8')
  })

  test('another content or another secret gives another key and another file', async () => {
    const plaintext = patternBytes(100)
    const base = await encryptFileForServerDedup(provider, secret, plaintext)
    const otherContent = await encryptFileForServerDedup(provider, secret, patternBytes(101))
    const rotated = await encryptFileForServerDedup(
      provider,
      { id: '0192f7a0-0000-7000-8000-0000000000e2', bytes: secret.bytes },
      plaintext
    )
    for (const other of [otherContent, rotated]) {
      expect(other.key.bytes).not.toEqual(base.key.bytes)
      expect(storageKey(other.encrypted)).not.toBe(storageKey(base.encrypted))
    }
  })
})
