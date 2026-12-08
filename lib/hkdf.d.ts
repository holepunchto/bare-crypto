import { type HashAlgorithm } from './hash'

/**
 * Derive a key from the input keying material `ikm` using HKDF (RFC 5869) with the specified
 * `digest` algorithm, `salt`, and `info`. Returns a `keylen`-byte `ArrayBuffer`. `ikm`, `salt`, and
 * `info` may be strings, `ArrayBuffer`s, or `ArrayBufferView`s.
 * @param digest - The hash algorithm, as a string or a numeric constant from `constants.hash`.
 * @param ikm - The input keying material.
 * @param salt - The salt; may be empty.
 * @param info - Context and application specific information; may be empty.
 * @param keylen - The length in bytes of the derived key; must be at most 255 times the size of
 * the `digest` output.
 * @throws {RangeError} `keylen` is out of range.
 * @throws {UNKNOWN_HASH} `digest` is a string that does not name a supported hash algorithm.
 */
declare function hkdf(
  digest: HashAlgorithm | number,
  ikm: string | ArrayBuffer | ArrayBufferView,
  salt: string | ArrayBuffer | ArrayBufferView,
  info: string | ArrayBuffer | ArrayBufferView,
  keylen: number
): ArrayBuffer

declare function hkdf(
  digest: HashAlgorithm | number,
  ikm: string | ArrayBuffer | ArrayBufferView,
  salt: string | ArrayBuffer | ArrayBufferView,
  info: string | ArrayBuffer | ArrayBufferView,
  keylen: number,
  callback: (err: Error | null, derivedKey: ArrayBuffer) => void
): void

export = hkdf
