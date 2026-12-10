const crypto = require('../../..')
const errors = require('../../errors')
const { SecretKey } = require('../../key')
const CryptoKey = require('../crypto-key')

// https://w3c.github.io/webcrypto/#hkdf

// https://w3c.github.io/webcrypto/#hkdf-operations-derive-bits
exports.deriveBits = function deriveBits(algorithm, key, length) {
  if (length === undefined || length === null || length % 8) {
    throw errors.OPERATION_ERROR('Length must be multiple of 8')
  }

  if (length === 0) {
    return new ArrayBuffer(0)
  }

  let hash = algorithm.hash

  if (typeof hash === 'string') hash = { name: hash }

  const material = key._handle.export()

  try {
    return crypto.hkdf(hash.name, material, algorithm.salt, algorithm.info, length / 8)
  } catch (err) {
    if (err instanceof RangeError) throw errors.OPERATION_ERROR('Length is too large')

    throw err
  }
}

// https://w3c.github.io/webcrypto/#hkdf-operations-import-key
exports.importKey = function importKey(format, keyData, algorithm, extractable, usages) {
  if (format !== 'raw') {
    throw errors.NOT_SUPPORTED(
      `Format '${format}' cannot be used for the HKDF importKey() operation`
    )
  }

  for (const usage of usages) {
    if (usage !== 'deriveKey' && usage !== 'deriveBits') {
      throw new SyntaxError(`Invalid usage ${usage}`)
    }
  }

  if (extractable) {
    throw new SyntaxError('Extractable must be false')
  }

  return new CryptoKey(
    'secret',
    extractable,
    {
      name: 'HKDF'
    },
    usages,
    new SecretKey(keyData)
  )
}
