const errors = require('../errors')

const hashes = ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512']

exports.normalizeHash = function normalizeHash(hash) {
  if (typeof hash === 'string') hash = { name: hash }

  if (typeof hash !== 'object' || hash === null || typeof hash.name !== 'string') {
    throw new TypeError('Hash must be a string or an object with a name')
  }

  const name = hash.name.toUpperCase()

  if (hashes.includes(name) === false) {
    throw errors.NOT_SUPPORTED(`Hash '${hash.name}' is not supported`)
  }

  return { name }
}

exports.normalizeBufferSource = function normalizeBufferSource(value, name) {
  if (ArrayBuffer.isView(value)) return value

  if (value instanceof ArrayBuffer) return new Uint8Array(value)

  throw new TypeError(`${name} must be an ArrayBuffer or ArrayBufferView`)
}
