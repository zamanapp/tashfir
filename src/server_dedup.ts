import { blake3 } from '@noble/hashes/blake3.js'
import { bytesToUuid, concatBytes, expectLength, uuidToBytes } from './bytes.ts'
import { SYMMETRIC_KEY_LENGTH, type SymmetricKey } from './envelope.ts'
import { hkdf } from './hkdf.ts'
import type { CryptoProvider } from './provider.ts'
import { encryptFileWith } from './stream.ts'

/**
 * A secret of the server that derives the keys of {@link encryptFileForServerDedup}. It has a UUID,
 * so the server can rotate it: a new secret makes new keys, and files stored before stay readable
 * through the file key wraps of their rows.
 */
export interface ServerDedupSecret {
  id: string
  bytes: Uint8Array
}

const DEDUP_SALT = new TextEncoder().encode('tashfir-server-dedup-v1')
const NONCE_PREFIX_LENGTH = 7

/**
 * TIER 1 ONLY. Not end-to-end encryption.
 *
 * Content-keyed (convergent) encryption of a file whose plaintext the server already holds, as in
 * tier 1 of Zaman, where the server opens the content through the service key (encryption PRD
 * §5). The file key, its UUID and the nonce prefix all come from the content and a secret of the
 * server. The same content under the same secret gives the same encrypted file, and so the same
 * storage key: the server stores it once, scans it once, and serves every copy from it.
 *
 * What it gives up, and why it is tier 1 only:
 *
 * - Anybody who reads the stored rows can see that two copies hold the same file. They cannot
 *   open it, and cannot test a guess, without the secret.
 * - The holder of the secret can test whether a stored file is a given file. In tier 1 the
 *   server can read the content anyway; in tier 2 it must not, so tier-2 content and every file
 *   that a device encrypts use {@link encryptFile} with a random key.
 *
 * The nonce prefix is derived, not random. This is safe because the key is unique to the content:
 * one key only ever encrypts one plaintext, and so produces one ciphertext.
 *
 * The output is a normal file of {@link encryptFile}: readers open it with `decryptFile` and the
 * returned key, which the caller wraps like any file key.
 */
export async function encryptFileForServerDedup(
  provider: CryptoProvider,
  secret: ServerDedupSecret,
  plaintext: Uint8Array
): Promise<{ key: SymmetricKey; encrypted: Uint8Array }> {
  expectLength(secret.bytes, SYMMETRIC_KEY_LENGTH, 'A server dedup secret')
  const derived = await hkdf(
    provider,
    DEDUP_SALT,
    secret.bytes,
    concatBytes(uuidToBytes(secret.id), blake3(plaintext)),
    SYMMETRIC_KEY_LENGTH + 16 + NONCE_PREFIX_LENGTH
  )
  const idBytes = derived.slice(SYMMETRIC_KEY_LENGTH, SYMMETRIC_KEY_LENGTH + 16)
  // A UUID of version 8 (RFC 9562, custom), so it is never mistaken for a random v7 key UUID.
  idBytes[6] = (idBytes[6] & 0x0f) | 0x80
  idBytes[8] = (idBytes[8] & 0x3f) | 0x80
  const key = { id: bytesToUuid(idBytes), bytes: derived.slice(0, SYMMETRIC_KEY_LENGTH) }
  const encrypted = await encryptFileWith(provider, key, plaintext, {
    noncePrefix: derived.slice(SYMMETRIC_KEY_LENGTH + 16),
  })
  return { key, encrypted }
}
