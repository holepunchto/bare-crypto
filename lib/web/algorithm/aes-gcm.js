const crypto = require('../../..')
const errors = require('../../errors')
const { SecretKey } = require('../../key')
const CryptoKey = require('../crypto-key')
const { normalizeBufferSource } = require('../normalize')

// https://w3c.github.io/webcrypto/#aes-gcm

// https://w3c.github.io/webcrypto/#aes-gcm-operations-encrypt
exports.encrypt = function encrypt(algorithm, key, data) {
  data = normalizeBufferSource(data, 'Data')

  const material = key._handle.export()

  try {
    const cipher = createCipher(crypto.createCipheriv, algorithm, key, material)

    cipher.update(data)

    const ciphertext = cipher.final()
    const tag = cipher.getAuthTag()

    const result = new Uint8Array(ciphertext.byteLength + tag.byteLength)

    result.set(ciphertext, 0)
    result.set(tag, ciphertext.byteLength)

    return result.buffer
  } finally {
    material.fill(0)
  }
}

// https://w3c.github.io/webcrypto/#aes-gcm-operations-decrypt
exports.decrypt = function decrypt(algorithm, key, data) {
  data = normalizeBufferSource(data, 'Data')

  const material = key._handle.export()

  try {
    const decipher = createCipher(crypto.createDecipheriv, algorithm, key, material)

    const length = data.byteLength - getTagLength(algorithm) / 8

    if (length < 0) {
      throw errors.OPERATION_ERROR('Data is shorter than the authentication tag')
    }

    const bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength)

    decipher.setAuthTag(bytes.subarray(length))
    decipher.update(bytes.subarray(0, length))

    let plaintext

    try {
      plaintext = decipher.final()
    } catch {
      throw errors.OPERATION_ERROR('Decryption failed')
    }

    return plaintext.buffer.slice(plaintext.byteOffset, plaintext.byteOffset + plaintext.byteLength)
  } finally {
    material.fill(0)
  }
}

// https://w3c.github.io/webcrypto/#aes-gcm-operations-generate-key
exports.generateKey = function generateKey(algorithm, extractable, usages) {
  validateUsages(usages)

  const length = exports.getKeyLength(algorithm)

  const key = crypto.randomBytes(length / 8)

  const handle = new SecretKey(key)

  key.fill(0)

  return new CryptoKey('secret', extractable, { name: 'AES-GCM', length }, usages, handle)
}

// https://w3c.github.io/webcrypto/#aes-gcm-operations-import-key
exports.importKey = function importKey(format, keyData, algorithm, extractable, usages) {
  validateUsages(usages)

  let data
  let owned = false

  switch (format) {
    case 'raw':
      data = keyData
      break
    case 'jwk': {
      const jwk = keyData

      if (jwk.kty !== 'oct') {
        throw errors.INVALID_DATA('JWK key must be an octet sequence')
      }

      if (typeof jwk.k !== 'string') {
        throw errors.INVALID_DATA('JWK key value must be a string')
      }

      data = Buffer.from(jwk.k, 'base64url')
      owned = true

      if ('alg' in jwk && jwk.alg !== `A${data.byteLength * 8}GCM`) {
        throw errors.INVALID_DATA('Invalid JWK key algorithm')
      }

      if (usages.length && 'use' in jwk && jwk.use !== 'enc') {
        throw errors.INVALID_DATA('JWK cannot be used for encryption')
      }

      if ('key_ops' in jwk) {
        if (!Array.isArray(jwk.key_ops) || usages.some((usage) => !jwk.key_ops.includes(usage))) {
          throw errors.INVALID_DATA('JWK key operations do not allow the requested usages')
        }
      }

      if ('ext' in jwk && jwk.ext !== extractable && extractable) {
        throw errors.INVALID_DATA('JWK is not extractable')
      }
      break
    }
    default:
      throw errors.NOT_SUPPORTED(
        `Format '${format}' cannot be used for the AES-GCM importKey() operation`
      )
  }

  try {
    const length = validateKeyLength(data.byteLength * 8, errors.INVALID_DATA)

    const handle = new SecretKey(data)

    return new CryptoKey('secret', extractable, { name: 'AES-GCM', length }, usages, handle)
  } finally {
    if (owned) data.fill(0)
  }
}

// https://w3c.github.io/webcrypto/#aes-gcm-operations-export-key
exports.exportKey = function exportKey(format, key) {
  const data = key._handle.export()

  switch (format) {
    case 'raw':
      return data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength)
    case 'jwk':
      return {
        kty: 'oct',
        k: data.toString('base64url'),
        alg: `A${key.algorithm.length}GCM`,
        key_ops: [...key.usages],
        ext: key.extractable
      }
    default:
      throw errors.NOT_SUPPORTED(
        `Format '${format}' cannot be used for the AES-GCM exportKey() operation`
      )
  }
}

// https://w3c.github.io/webcrypto/#aes-gcm-operations-get-key-length
exports.getKeyLength = function getKeyLength(algorithm) {
  return validateKeyLength(algorithm.length, errors.OPERATION_ERROR)
}

function createCipher(create, algorithm, key, material) {
  const iv = normalizeBufferSource(algorithm.iv, 'IV')

  // Only the 96 bit IV recommended by NIST SP 800-38D is supported
  if (iv.byteLength !== 12) {
    throw errors.NOT_SUPPORTED(`IV length ${iv.byteLength * 8} is not supported`)
  }

  const cipher = create(`aes-${key.algorithm.length}-gcm`, material, iv, {
    authTagLength: getTagLength(algorithm) / 8
  })

  if (algorithm.additionalData !== undefined) {
    cipher.setAAD(normalizeBufferSource(algorithm.additionalData, 'Additional data'))
  }

  return cipher
}

function getTagLength(algorithm) {
  const { tagLength = 128 } = algorithm

  switch (tagLength) {
    case 96:
    case 112:
    case 128:
      return tagLength
    case 32:
    case 64:
    case 104:
    case 120:
      throw errors.NOT_SUPPORTED(`Tag length ${tagLength} is not supported`)
    default:
      throw errors.OPERATION_ERROR(`Invalid tag length ${tagLength}`)
  }
}

function validateKeyLength(length, invalid) {
  switch (length) {
    case 128:
    case 256:
      return length
    case 192:
      throw errors.NOT_SUPPORTED('Key length 192 is not supported')
    default:
      throw invalid(`Invalid key length ${length}`)
  }
}

function validateUsages(usages) {
  for (const usage of usages) {
    if (
      usage !== 'encrypt' &&
      usage !== 'decrypt' &&
      usage !== 'wrapKey' &&
      usage !== 'unwrapKey'
    ) {
      throw new SyntaxError(`Usage '${usage}' cannot be used for AES-GCM`)
    }
  }
}
