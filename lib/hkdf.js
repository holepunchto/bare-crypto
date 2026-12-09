const assert = require('bare-assert')
const binding = require('../binding')
const constants = require('./constants')

module.exports = function hkdf(digest, ikm, salt, info, keylen, cb) {
  assert(typeof keylen === 'number' && !isNaN(keylen))

  if (!Number.isInteger(keylen) || keylen < 1 || keylen > 0x7fffffff) {
    throw new RangeError('Invalid key length')
  }

  if (typeof ikm === 'string' || ikm instanceof ArrayBuffer) ikm = Buffer.from(ikm)
  if (typeof salt === 'string' || salt instanceof ArrayBuffer) salt = Buffer.from(salt)
  if (typeof info === 'string' || info instanceof ArrayBuffer) info = Buffer.from(info)

  assert(ArrayBuffer.isView(ikm))
  assert(ArrayBuffer.isView(salt))
  assert(ArrayBuffer.isView(info))

  const buffer = binding.hkdf(
    constants.toHash(digest),
    ikm.buffer,
    ikm.byteOffset,
    ikm.byteLength,
    salt.buffer,
    salt.byteOffset,
    salt.byteLength,
    info.buffer,
    info.byteOffset,
    info.byteLength,
    keylen
  )

  if (cb) queueMicrotask(() => cb(null, buffer))
  else return buffer
}
