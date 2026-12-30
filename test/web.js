const test = require('brittle')
const { webcrypto } = require('..')

test('subtle, generateKey hmac', async (t) => {
  const key = await webcrypto.subtle.generateKey(
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    true,
    ['sign']
  )

  t.is(key.type, 'secret')
  t.is(key.extractable, true)
  t.alike(key.algorithm, {
    name: 'HMAC',
    length: 256,
    hash: { name: 'SHA-256' }
  })
  t.alike(key.usages, ['sign'])

  const raw = await webcrypto.subtle.exportKey('raw', key)
  t.is(raw.byteLength, 32)
})

test('subtle, generateKey hmac, length exceeds hash output', async (t) => {
  const key = await webcrypto.subtle.generateKey(
    { name: 'HMAC', hash: 'SHA-256', length: 512 },
    true,
    ['sign']
  )

  t.is(key.algorithm.length, 512)

  const raw = await webcrypto.subtle.exportKey('raw', key)
  t.is(raw.byteLength, 64)
})

test('subtle, generateKey hmac, default length from hash', async (t) => {
  const key = await webcrypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, true, ['sign'])

  t.is(key.algorithm.length, 512)

  const raw = await webcrypto.subtle.exportKey('raw', key)
  t.is(raw.byteLength, 64)
})

test('subtle, generateKey hmac, default length from sha-384', async (t) => {
  const key = await webcrypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-384' }, true, ['sign'])

  t.is(key.algorithm.length, 1024)

  const raw = await webcrypto.subtle.exportKey('raw', key)
  t.is(raw.byteLength, 128)
})

test('subtle, generateKey hmac, hash as object', async (t) => {
  const key = await webcrypto.subtle.generateKey(
    { name: 'HMAC', hash: { name: 'SHA-256' } },
    true,
    ['sign']
  )

  t.is(key.algorithm.length, 512)

  const raw = await webcrypto.subtle.exportKey('raw', key)
  t.is(raw.byteLength, 64)
})

test('subtle, generateKey ed25519', async (t) => {
  const key = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify'])

  const { privateKey, publicKey } = key

  t.test('privateKey', (t) => {
    t.is(privateKey.type, 'private')
    t.is(privateKey.extractable, false)
    t.alike(privateKey.algorithm, { name: 'Ed25519' })
    t.alike(privateKey.usages, ['sign'])
  })

  t.test('publicKey', (t) => {
    t.is(publicKey.type, 'public')
    t.is(publicKey.extractable, true)
    t.alike(publicKey.algorithm, { name: 'Ed25519' })
    t.alike(publicKey.usages, ['verify'])
  })
})

test('subtle, importKey hmac + exportKey raw', async (t) => {
  const key = await webcrypto.subtle.generateKey(
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    true,
    ['sign']
  )

  const exportedKey = await webcrypto.subtle.exportKey('raw', key)

  t.is(exportedKey.byteLength, 32)

  const importedKey = await webcrypto.subtle.importKey(
    'raw',
    exportedKey,
    { name: 'HMAC', hash: 'SHA-256' },
    true,
    ['sign']
  )

  t.is(importedKey.type, 'secret')
  t.is(importedKey.extractable, true)
  t.alike(importedKey.algorithm, {
    name: 'HMAC',
    length: 256,
    hash: { name: 'SHA-256' }
  })
  t.alike(importedKey.usages, ['sign'])
})

test('subtle, importKey ed25519 + exportKey raw', async (t) => {
  const key = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify'])

  const exportedKey = await webcrypto.subtle.exportKey('raw', key.publicKey)

  t.is(exportedKey.byteLength, 32)

  const importedKey = await webcrypto.subtle.importKey(
    'raw',
    exportedKey,
    { name: 'Ed25519' },
    false,
    ['verify']
  )

  t.is(importedKey.type, 'public')
  t.is(importedKey.extractable, false)
  t.alike(importedKey.algorithm, { name: 'Ed25519' })
  t.alike(importedKey.usages, ['verify'])
})

test('subtle, importKey hmac + exportKey jwk', async (t) => {
  const key = await webcrypto.subtle.generateKey(
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    true,
    ['verify']
  )

  const exportedJwk = await webcrypto.subtle.exportKey('jwk', key)

  t.test('exported jwk', (t) => {
    t.is(exportedJwk.kty, 'oct')
    t.is(exportedJwk.alg, 'HS256')
    t.ok(exportedJwk.k)
    t.alike(exportedJwk.key_ops, ['verify'])
    t.is(exportedJwk.ext, true)
  })

  const importedKey = await webcrypto.subtle.importKey(
    'jwk',
    exportedJwk,
    { name: 'HMAC', hash: 'SHA-256' },
    true,
    ['verify']
  )

  t.test('imported key from jwk', (t) => {
    t.is(importedKey.type, 'secret')
    t.is(importedKey.extractable, true)
    t.alike(importedKey.algorithm, {
      name: 'HMAC',
      length: 256,
      hash: { name: 'SHA-256' }
    })
    t.alike(importedKey.usages, ['verify'])
  })
})

test('subtle, importKey ed25519 + exportKey jwk, public key', async (t) => {
  const key = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify'])

  const exportedJwk = await webcrypto.subtle.exportKey('jwk', key.publicKey)

  t.test('exported jwk', (t) => {
    t.is(exportedJwk.kty, 'OKP')
    t.is(exportedJwk.alg, 'Ed25519')
    t.is(exportedJwk.crv, 'Ed25519')
    t.ok(exportedJwk.x)
    t.alike(exportedJwk.key_ops, ['verify'])
    t.is(exportedJwk.ext, true)
  })

  const importedKey = await webcrypto.subtle.importKey(
    'jwk',
    exportedJwk,
    { name: 'Ed25519' },
    true,
    ['verify']
  )

  t.test('imported key from jwk', (t) => {
    t.is(importedKey.type, 'public')
    t.is(importedKey.extractable, true)
    t.alike(importedKey.algorithm, { name: 'Ed25519' })
    t.alike(importedKey.usages, ['verify'])
  })
})

test('subtle, importKey ed25519 + exportKey jwk, private key', async (t) => {
  const key = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])

  const exportedJwk = await webcrypto.subtle.exportKey('jwk', key.privateKey)

  t.test('exported jwk', (t) => {
    t.is(exportedJwk.kty, 'OKP')
    t.is(exportedJwk.alg, 'Ed25519')
    t.is(exportedJwk.crv, 'Ed25519')
    t.ok(exportedJwk.x)
    t.alike(exportedJwk.key_ops, ['sign'])
    t.is(exportedJwk.ext, true)
  })

  const importedKey = await webcrypto.subtle.importKey(
    'jwk',
    exportedJwk,
    { name: 'Ed25519' },
    true,
    ['sign']
  )

  t.test('imported key from jwk', (t) => {
    t.is(importedKey.type, 'private')
    t.is(importedKey.extractable, true)
    t.alike(importedKey.algorithm, { name: 'Ed25519' })
    t.alike(importedKey.usages, ['sign'])
  })
})

test('subtle, importKey ed25519 + exportKey spki', async (t) => {
  const key = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign'])

  const encodedData = await webcrypto.subtle.exportKey('spki', key.publicKey)

  t.is(encodedData.byteLength, 44)

  const importedKey = await webcrypto.subtle.importKey(
    'spki',
    encodedData,
    { name: 'Ed25519' },
    true,
    ['verify']
  )

  t.test('imported key from spki encoded data', (t) => {
    t.is(importedKey.type, 'public')
    t.is(importedKey.extractable, true)
    t.alike(importedKey.algorithm, { name: 'Ed25519' })
    t.alike(importedKey.usages, ['verify'])
  })
})

test('subtle, importKey ed25519 + exportKey pkcs8', async (t) => {
  const key = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign'])

  const encodedData = await webcrypto.subtle.exportKey('pkcs8', key.privateKey)

  t.is(encodedData.byteLength, 48)

  const importedKey = await webcrypto.subtle.importKey(
    'pkcs8',
    encodedData,
    { name: 'Ed25519' },
    true,
    ['sign']
  )

  t.test('imported key from pkcs8 encoded data', (t) => {
    t.is(importedKey.type, 'private')
    t.is(importedKey.extractable, true)
    t.alike(importedKey.algorithm, { name: 'Ed25519' })
    t.alike(importedKey.usages, ['sign'])
  })
})

test('subtle, importKey ed25519 raw, view with offset', async (t) => {
  const key = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])

  const exportedKey = Buffer.from(await webcrypto.subtle.exportKey('raw', key.publicKey))

  const keyData = new Uint8Array(64).fill(0xff)
  keyData.set(exportedKey, 16)

  const importedKey = await webcrypto.subtle.importKey(
    'raw',
    keyData.subarray(16, 48),
    { name: 'Ed25519' },
    true,
    ['verify']
  )

  t.alike(Buffer.from(await webcrypto.subtle.exportKey('raw', importedKey)), exportedKey)
})

test('subtle, importKey hmac raw, non-byte view', async (t) => {
  const keyData = new Uint16Array([0x0102, 0x0304, 0x0506, 0x0708])

  const key = await webcrypto.subtle.importKey(
    'raw',
    keyData,
    { name: 'HMAC', hash: 'SHA-256' },
    true,
    ['sign']
  )

  t.is(key.algorithm.length, 64)
  t.alike(Buffer.from(await webcrypto.subtle.exportKey('raw', key)), Buffer.from(keyData.buffer))
  t.alike(keyData, new Uint16Array([0x0102, 0x0304, 0x0506, 0x0708]))
})

test('subtle, importKey ed25519 jwk, round trip', async (t) => {
  const key = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])

  const publicJwk = await webcrypto.subtle.exportKey('jwk', key.publicKey)
  const privateJwk = await webcrypto.subtle.exportKey('jwk', key.privateKey)

  const publicKey = await webcrypto.subtle.importKey('jwk', publicJwk, { name: 'Ed25519' }, true, [
    'verify'
  ])

  const privateKey = await webcrypto.subtle.importKey(
    'jwk',
    privateJwk,
    { name: 'Ed25519' },
    true,
    ['sign']
  )

  t.is((await webcrypto.subtle.exportKey('jwk', publicKey)).x, publicJwk.x)
  t.is((await webcrypto.subtle.exportKey('jwk', privateKey)).d, privateJwk.d)

  const data = Buffer.from('hello world')
  const signature = await webcrypto.subtle.sign('Ed25519', privateKey, data)

  t.ok(await webcrypto.subtle.verify('Ed25519', publicKey, signature, data))
})

test('subtle, importKey pbkdf2, exportKey is rejected', async (t) => {
  const key = await webcrypto.subtle.importKey('raw', Buffer.from('secret'), 'PBKDF2', false, [
    'deriveKey',
    'deriveBits'
  ])

  t.is(key.type, 'secret')
  t.is(key.extractable, false)
  t.alike(key.algorithm, { name: 'PBKDF2' })
  t.alike(key.usages, ['deriveKey', 'deriveBits'])

  await t.exception(async () => webcrypto.subtle.exportKey('raw', key), /INVALID_ACCESS/)
})

test('subtle, sign + verify hmac', async (t) => {
  const key = await webcrypto.subtle.generateKey(
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    true,
    ['sign', 'verify']
  )

  const data = Buffer.from('hello world')

  const signature = await webcrypto.subtle.sign('HMAC', key, data)

  t.is(signature.byteLength, 32)

  const verified = await webcrypto.subtle.verify('HMAC', key, signature, data)

  t.is(verified, true)
})

test('subtle, sign + verify ed25519', async (t) => {
  const key = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify'])

  const data = Buffer.from('hello world')

  const signature = await webcrypto.subtle.sign('Ed25519', key.privateKey, data)

  t.is(signature.byteLength, 64)

  const verified = await webcrypto.subtle.verify('Ed25519', key.publicKey, signature, data)

  t.is(verified, true)
})

test('subtle, verify hmac, different keys', async (t) => {
  const signerKey = await webcrypto.subtle.generateKey(
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    true,
    ['sign']
  )

  const verifierKey = await webcrypto.subtle.generateKey(
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    true,
    ['verify']
  )

  const data = Buffer.from('hello world')

  const signature = await webcrypto.subtle.sign('HMAC', signerKey, data)

  const verified = await webcrypto.subtle.verify('HMAC', verifierKey, signature, data)

  t.is(verified, false)
})

test('subtle, deriveBits pbkdf2', async (t) => {
  const key = await webcrypto.subtle.importKey('raw', Buffer.from('secret'), 'PBKDF2', false, [
    'deriveBits'
  ])

  const bits = await webcrypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-512', salt: Buffer.from('salt'), iterations: 1000 },
    key,
    256
  )

  t.is(
    Buffer.from(bits).toString('hex'),
    'f76f72381b75f0deb1c339334a8c8974366cadbc6bf46460f978363de8d210db'
  )
})

test('subtle, deriveBits pbkdf2, arraybuffer salt', async (t) => {
  const key = await webcrypto.subtle.importKey('raw', Buffer.from('secret'), 'PBKDF2', false, [
    'deriveBits'
  ])

  const bits = await webcrypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      hash: 'SHA-512',
      salt: new Uint8Array(Buffer.from('salt')).buffer,
      iterations: 1000
    },
    key,
    256
  )

  t.is(
    Buffer.from(bits).toString('hex'),
    'f76f72381b75f0deb1c339334a8c8974366cadbc6bf46460f978363de8d210db'
  )
})

test('subtle, deriveBits pbkdf2, invalid parameters', async (t) => {
  const key = await webcrypto.subtle.importKey('raw', Buffer.from('secret'), 'PBKDF2', false, [
    'deriveBits'
  ])

  const algorithm = { name: 'PBKDF2', hash: 'SHA-512', salt: Buffer.from('salt'), iterations: 1000 }

  await t.exception(
    () => webcrypto.subtle.deriveBits({ ...algorithm, hash: 'MD5' }, key, 256),
    /NOT_SUPPORTED/
  )

  await t.exception.all(
    () => webcrypto.subtle.deriveBits({ ...algorithm, hash: undefined }, key, 256),
    TypeError
  )

  await t.exception.all(
    () => webcrypto.subtle.deriveBits({ ...algorithm, salt: undefined }, key, 256),
    TypeError
  )

  await t.exception.all(
    () => webcrypto.subtle.deriveBits({ ...algorithm, iterations: undefined }, key, 256),
    TypeError
  )

  await t.exception(() => webcrypto.subtle.deriveBits(algorithm, key, -8), /OPERATION_ERROR/)
})

test('subtle, deriveKey pbkdf2', async (t) => {
  const key = await webcrypto.subtle.importKey('raw', Buffer.from('secret'), 'PBKDF2', false, [
    'deriveKey'
  ])

  const derivedKey = await webcrypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-512', salt: Buffer.from('salt'), iterations: 1000 },
    key,
    { name: 'HMAC', hash: 'SHA-512' },
    true,
    ['sign']
  )

  t.is(derivedKey.type, 'secret')
  t.is(derivedKey.extractable, true)
  t.alike(derivedKey.algorithm, {
    name: 'HMAC',
    length: 1024,
    hash: { name: 'SHA-512' }
  })
  t.alike(derivedKey.usages, ['sign'])
})

test('subtle, importKey hkdf, exportKey is rejected', async (t) => {
  const key = await webcrypto.subtle.importKey('raw', Buffer.from('secret'), 'HKDF', false, [
    'deriveKey',
    'deriveBits'
  ])

  t.is(key.type, 'secret')
  t.is(key.extractable, false)
  t.alike(key.algorithm, { name: 'HKDF' })
  t.alike(key.usages, ['deriveKey', 'deriveBits'])

  await t.exception(() => webcrypto.subtle.exportKey('raw', key), /INVALID_ACCESS/)
})

test('subtle, importKey hkdf, extractable', async (t) => {
  await t.exception.all(
    () => webcrypto.subtle.importKey('raw', Buffer.from('secret'), 'HKDF', true, ['deriveBits']),
    SyntaxError
  )
})

test('subtle, importKey hkdf, invalid usage', async (t) => {
  await t.exception.all(
    () => webcrypto.subtle.importKey('raw', Buffer.from('secret'), 'HKDF', false, ['sign']),
    SyntaxError
  )
})

test('subtle, deriveBits hkdf', async (t) => {
  const key = await webcrypto.subtle.importKey('raw', Buffer.from('secret'), 'HKDF', false, [
    'deriveBits'
  ])

  const bits = await webcrypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: Buffer.from('salt'), info: Buffer.from('info') },
    key,
    256
  )

  t.is(
    Buffer.from(bits).toString('hex'),
    'f6d2fcc47cb939deafe3853a1e641a27e6924aff7a63d09cb04ccfffbe4776ef'
  )
})

test('subtle, deriveBits hkdf, zero length', async (t) => {
  const key = await webcrypto.subtle.importKey('raw', Buffer.from('secret'), 'HKDF', false, [
    'deriveBits'
  ])

  const bits = await webcrypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: Buffer.from('salt'), info: Buffer.from('info') },
    key,
    0
  )

  t.is(bits.byteLength, 0)
})

test('subtle, deriveBits hkdf, length not multiple of 8', async (t) => {
  const key = await webcrypto.subtle.importKey('raw', Buffer.from('secret'), 'HKDF', false, [
    'deriveBits'
  ])

  await t.exception(
    () =>
      webcrypto.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: Buffer.from('salt'), info: Buffer.from('info') },
        key,
        7
      ),
    /OPERATION_ERROR/
  )
})

test('subtle, deriveBits hkdf, length too large', async (t) => {
  const key = await webcrypto.subtle.importKey('raw', Buffer.from('secret'), 'HKDF', false, [
    'deriveBits'
  ])

  await t.exception(
    () =>
      webcrypto.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: Buffer.from('salt'), info: Buffer.from('info') },
        key,
        (255 * 32 + 1) * 8
      ),
    /OPERATION_ERROR/
  )
})

test('subtle, deriveBits hkdf, arraybuffer salt and info', async (t) => {
  const key = await webcrypto.subtle.importKey('raw', Buffer.from('secret'), 'HKDF', false, [
    'deriveBits'
  ])

  const bits = await webcrypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(Buffer.from('salt')).buffer,
      info: new Uint8Array(Buffer.from('info')).buffer
    },
    key,
    256
  )

  t.is(
    Buffer.from(bits).toString('hex'),
    'f6d2fcc47cb939deafe3853a1e641a27e6924aff7a63d09cb04ccfffbe4776ef'
  )
})

test('subtle, deriveBits hkdf, invalid parameters', async (t) => {
  const key = await webcrypto.subtle.importKey('raw', Buffer.from('secret'), 'HKDF', false, [
    'deriveBits'
  ])

  const algorithm = {
    name: 'HKDF',
    hash: 'SHA-256',
    salt: Buffer.from('salt'),
    info: Buffer.from('info')
  }

  await t.exception(
    () => webcrypto.subtle.deriveBits({ ...algorithm, hash: 'MD5' }, key, 256),
    /NOT_SUPPORTED/
  )

  await t.exception.all(
    () => webcrypto.subtle.deriveBits({ ...algorithm, hash: undefined }, key, 256),
    TypeError
  )

  await t.exception.all(
    () => webcrypto.subtle.deriveBits({ ...algorithm, salt: undefined }, key, 256),
    TypeError
  )

  await t.exception.all(
    () => webcrypto.subtle.deriveBits({ ...algorithm, info: undefined }, key, 256),
    TypeError
  )

  await t.exception(() => webcrypto.subtle.deriveBits(algorithm, key, -8), /OPERATION_ERROR/)
})

test('subtle, deriveKey hkdf', async (t) => {
  const key = await webcrypto.subtle.importKey('raw', Buffer.from('secret'), 'HKDF', false, [
    'deriveKey'
  ])

  const derivedKey = await webcrypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-512', salt: Buffer.from('salt'), info: Buffer.from('info') },
    key,
    { name: 'HMAC', hash: 'SHA-512' },
    true,
    ['sign']
  )

  t.is(derivedKey.type, 'secret')
  t.is(derivedKey.extractable, true)
  t.alike(derivedKey.algorithm, {
    name: 'HMAC',
    length: 1024,
    hash: { name: 'SHA-512' }
  })
  t.alike(derivedKey.usages, ['sign'])

  t.is(
    Buffer.from(await webcrypto.subtle.exportKey('raw', derivedKey)).toString('hex'),
    '90e269f053d383c4b2070be93238adf358f3d67bd7b17ca3de95f10a50a8385e66d8241c8c22c91cee75d7bda92e8111236b71b63c8f05973947428074d272f073de7d106ca1b6f5beeb22fc785a81666a9f00c675fdb5616858d14f472907a57fe282bb3832a76799fe4e1e2bda0aa33402f4d52ded8f65b91bd8248a034949'
  )
})

test('subtle, importKey raw, invalid key data', async (t) => {
  for (const keyData of [16, '16', { length: 16 }, new Array(16).fill(1), null]) {
    await t.exception.all(
      webcrypto.subtle.importKey('raw', keyData, { name: 'HMAC', hash: 'SHA-256' }, true, ['sign']),
      TypeError
    )
  }
})

test('subtle, key usages cannot be widened', async (t) => {
  const usages = ['sign']

  const key = await webcrypto.subtle.importKey(
    'raw',
    Buffer.alloc(32, 1),
    { name: 'HMAC', hash: 'SHA-256' },
    true,
    usages
  )

  usages.push('verify')

  t.alike(key.usages, ['sign'], 'caller array is copied')

  t.exception.all(() => key.usages.push('verify'), TypeError, 'usages are frozen')

  const signature = await webcrypto.subtle.sign('HMAC', key, Buffer.from('a'))

  await t.exception(
    webcrypto.subtle.verify('HMAC', key, signature, Buffer.from('a')),
    /INVALID_ACCESS/
  )
})

test('subtle, exportKey jwk, key_ops is a copy', async (t) => {
  const hmac = await webcrypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, true, ['sign'])

  const { privateKey } = await webcrypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])

  for (const key of [hmac, privateKey]) {
    const jwk = await webcrypto.subtle.exportKey('jwk', key)

    jwk.key_ops.push('verify')

    t.alike(key.usages, ['sign'])
  }
})

test('subtle, digest sha256', async (t) => {
  const digest = await webcrypto.subtle.digest('SHA-256', Buffer.from('hello world'))

  t.alike(
    Buffer.from(digest).toString('hex'),
    'b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9'
  )
})

test('subtle, destroy zeroes hmac key', async (t) => {
  const key = await webcrypto.subtle.generateKey(
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    true,
    ['sign']
  )

  const inner = key._handle

  t.is(inner.destroyed, false)
  t.ok(inner.export().some((b) => b !== 0))

  key.destroy()

  t.is(key.destroyed, true)
  t.is(inner.destroyed, true)
})

test('subtle, destroy delegates for ed25519 key', async (t) => {
  const { privateKey } = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, false, [
    'sign',
    'verify'
  ])

  const inner = privateKey._handle

  t.is(typeof inner.destroy, 'function')
  t.is(inner.destroyed, false)

  privateKey.destroy()

  t.is(privateKey.destroyed, true)
  t.is(inner.destroyed, true)
})

test('subtle, destroy is idempotent', async (t) => {
  const key = await webcrypto.subtle.generateKey(
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    true,
    ['sign']
  )

  key.destroy()
  key.destroy()

  t.is(key.destroyed, true)
})

test('subtle, using disposes key', async (t) => {
  const key = await webcrypto.subtle.generateKey(
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    true,
    ['sign']
  )

  {
    using k = key

    t.is(k.destroyed, false)
  }

  t.is(key.destroyed, true)
})

test('subtle, generateKey aes-gcm', async (t) => {
  const key = await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, [
    'encrypt',
    'decrypt'
  ])

  t.is(key.type, 'secret')
  t.is(key.extractable, true)
  t.alike(key.algorithm, { name: 'AES-GCM', length: 256 })
  t.alike(key.usages, ['encrypt', 'decrypt'])

  const raw = await webcrypto.subtle.exportKey('raw', key)

  t.is(raw.byteLength, 32)
})

test('subtle, generateKey aes-gcm, invalid length', async (t) => {
  await t.exception(
    webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 100 }, true, ['encrypt']),
    /OPERATION_ERROR/
  )

  await t.exception(
    webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 192 }, true, ['encrypt']),
    /NOT_SUPPORTED/
  )
})

test('subtle, generateKey aes-gcm, invalid usage', async (t) => {
  await t.exception.all(
    webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['sign']),
    SyntaxError
  )
})

test('subtle, importKey aes-gcm + exportKey raw', async (t) => {
  const key = await webcrypto.subtle.importKey('raw', Buffer.alloc(16, 1), 'AES-GCM', true, [
    'encrypt'
  ])

  t.is(key.type, 'secret')
  t.alike(key.algorithm, { name: 'AES-GCM', length: 128 })
  t.alike(key.usages, ['encrypt'])

  const raw = await webcrypto.subtle.exportKey('raw', key)

  t.alike(Buffer.from(raw), Buffer.alloc(16, 1))
})

test('subtle, importKey aes-gcm + exportKey jwk', async (t) => {
  const jwk = {
    kty: 'oct',
    k: 'AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE',
    alg: 'A256GCM',
    key_ops: ['encrypt', 'decrypt'],
    ext: true
  }

  const key = await webcrypto.subtle.importKey('jwk', jwk, { name: 'AES-GCM' }, true, [
    'encrypt',
    'decrypt'
  ])

  t.alike(key.algorithm, { name: 'AES-GCM', length: 256 })
  t.alike(await webcrypto.subtle.exportKey('jwk', key), jwk)
})

test('subtle, importKey aes-gcm, invalid parameters', async (t) => {
  await t.exception(
    webcrypto.subtle.importKey('raw', Buffer.alloc(15), 'AES-GCM', true, ['encrypt']),
    /INVALID_DATA/,
    'invalid length'
  )

  await t.exception(
    webcrypto.subtle.importKey('raw', Buffer.alloc(24), 'AES-GCM', true, ['encrypt']),
    /NOT_SUPPORTED/,
    '192 bit key'
  )

  await t.exception.all(
    webcrypto.subtle.importKey('raw', Buffer.alloc(16), 'AES-GCM', true, ['sign']),
    SyntaxError,
    'invalid usage'
  )

  await t.exception(
    webcrypto.subtle.importKey('spki', Buffer.alloc(16), 'AES-GCM', true, ['encrypt']),
    /NOT_SUPPORTED/,
    'invalid format'
  )

  await t.exception(
    webcrypto.subtle.importKey(
      'jwk',
      { kty: 'OKP', k: 'AQEBAQEBAQEBAQEBAQEBAQ' },
      'AES-GCM',
      true,
      ['encrypt']
    ),
    /INVALID_DATA/,
    'invalid jwk key type'
  )

  await t.exception(
    webcrypto.subtle.importKey(
      'jwk',
      { kty: 'oct', k: 'AQEBAQEBAQEBAQEBAQEBAQ', alg: 'A256GCM' },
      'AES-GCM',
      true,
      ['encrypt']
    ),
    /INVALID_DATA/,
    'invalid jwk algorithm'
  )

  await t.exception(
    webcrypto.subtle.importKey(
      'jwk',
      { kty: 'oct', k: 'AQEBAQEBAQEBAQEBAQEBAQ', use: 'sig' },
      'AES-GCM',
      true,
      ['encrypt']
    ),
    /INVALID_DATA/,
    'invalid jwk use'
  )

  await t.exception(
    webcrypto.subtle.importKey(
      'jwk',
      { kty: 'oct', k: 'AQEBAQEBAQEBAQEBAQEBAQ', ext: false },
      'AES-GCM',
      true,
      ['encrypt']
    ),
    /INVALID_DATA/,
    'jwk not extractable'
  )
})

test('subtle, exportKey aes-gcm, invalid format', async (t) => {
  const key = await webcrypto.subtle.importKey('raw', Buffer.alloc(16, 1), 'AES-GCM', true, [
    'encrypt'
  ])

  await t.exception(webcrypto.subtle.exportKey('spki', key), /NOT_SUPPORTED/)
})

test('subtle, encrypt + decrypt aes-gcm', async (t) => {
  // Expected ciphertexts come from the Node.js Web Crypto implementation
  const vectors = [
    {
      key: Buffer.alloc(16, 1),
      algorithm: { name: 'AES-GCM', iv: Buffer.alloc(12, 2) },
      expected: '3b817c0fa90e3113e58c6ad5270fc434ee0d322cdaf3df76f21c9b'
    },
    {
      key: Buffer.alloc(16, 1),
      algorithm: {
        name: 'AES-GCM',
        iv: Buffer.alloc(12, 2),
        additionalData: Buffer.from('header')
      },
      expected: '3b817c0fa90e3113e58c6ab972c318e1433632e7907e2ee53e26d4'
    },
    {
      key: Buffer.alloc(16, 1),
      algorithm: { name: 'AES-GCM', iv: Buffer.alloc(12, 2), tagLength: 96 },
      expected: '3b817c0fa90e3113e58c6ad5270fc434ee0d322cdaf3df'
    },
    {
      key: Buffer.alloc(32, 1),
      algorithm: { name: 'AES-GCM', iv: Buffer.alloc(12, 2).buffer },
      expected: '6fb3a5252577b692a1a0d8507b22f467d6d65ae461c03e7d4cb427'
    },
    {
      key: Buffer.alloc(32, 1),
      algorithm: {
        name: 'AES-GCM',
        iv: Buffer.alloc(12, 2),
        additionalData: Uint8Array.from(Buffer.from('header')).buffer,
        tagLength: 128
      },
      expected: '6fb3a5252577b692a1a0d89d753ea50e8a1feb67721d691f36cc5c'
    }
  ]

  for (const { key: material, algorithm, expected } of vectors) {
    const key = await webcrypto.subtle.importKey('raw', material, 'AES-GCM', false, [
      'encrypt',
      'decrypt'
    ])

    const ciphertext = await webcrypto.subtle.encrypt(algorithm, key, Buffer.from('hello world'))

    t.ok(ciphertext instanceof ArrayBuffer)
    t.is(Buffer.from(ciphertext).toString('hex'), expected)

    const plaintext = await webcrypto.subtle.decrypt(algorithm, key, ciphertext)

    t.ok(plaintext instanceof ArrayBuffer)
    t.is(Buffer.from(plaintext).toString(), 'hello world')
  }
})

test('subtle, encrypt + decrypt aes-gcm, empty plaintext', async (t) => {
  const key = await webcrypto.subtle.importKey('raw', Buffer.alloc(32, 1), 'AES-GCM', false, [
    'encrypt',
    'decrypt'
  ])

  const algorithm = { name: 'AES-GCM', iv: Buffer.alloc(12, 2) }

  const ciphertext = await webcrypto.subtle.encrypt(algorithm, key, new ArrayBuffer(0))

  t.is(Buffer.from(ciphertext).toString('hex'), 'b1347e98b8864e4b5d735d165dbb5c3b')

  const plaintext = await webcrypto.subtle.decrypt(algorithm, key, ciphertext)

  t.is(plaintext.byteLength, 0)
})

test('subtle, encrypt aes-gcm, invalid parameters', async (t) => {
  const key = await webcrypto.subtle.importKey('raw', Buffer.alloc(16, 1), 'AES-GCM', false, [
    'encrypt'
  ])

  const hmac = await webcrypto.subtle.importKey(
    'raw',
    Buffer.alloc(16, 1),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  )

  const data = Buffer.from('hello world')

  await t.exception(
    webcrypto.subtle.encrypt({ name: 'AES-GCM', iv: Buffer.alloc(12), tagLength: 100 }, key, data),
    /OPERATION_ERROR/,
    'invalid tag length'
  )

  await t.exception(
    webcrypto.subtle.encrypt({ name: 'AES-GCM', iv: Buffer.alloc(12), tagLength: 64 }, key, data),
    /NOT_SUPPORTED/,
    'unsupported tag length'
  )

  await t.exception(
    webcrypto.subtle.encrypt({ name: 'AES-GCM', iv: Buffer.alloc(16) }, key, data),
    /NOT_SUPPORTED/,
    'unsupported iv length'
  )

  await t.exception.all(
    webcrypto.subtle.encrypt({ name: 'AES-GCM', iv: 'iv' }, key, data),
    TypeError,
    'invalid iv'
  )

  await t.exception.all(
    webcrypto.subtle.encrypt({ name: 'AES-GCM', iv: Buffer.alloc(12) }, key, 'data'),
    TypeError,
    'invalid data'
  )

  await t.exception(
    webcrypto.subtle.encrypt({ name: 'AES-GCM', iv: Buffer.alloc(12) }, hmac, data),
    /INVALID_ACCESS/,
    'algorithm does not match key'
  )

  await t.exception(
    webcrypto.subtle.encrypt({ name: 'HMAC' }, hmac, data),
    /INVALID_ACCESS/,
    'key cannot encrypt'
  )

  await t.exception(
    webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: Buffer.alloc(12) }, key, data),
    /INVALID_ACCESS/,
    'key cannot decrypt'
  )

  await t.exception(
    webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: Buffer.alloc(12) }, hmac, data),
    /INVALID_ACCESS/,
    'algorithm does not match key on decrypt'
  )
})

test('subtle, decrypt aes-gcm, invalid ciphertext', async (t) => {
  const key = await webcrypto.subtle.importKey('raw', Buffer.alloc(16, 1), 'AES-GCM', false, [
    'encrypt',
    'decrypt'
  ])

  const algorithm = { name: 'AES-GCM', iv: Buffer.alloc(12, 2) }

  const ciphertext = Buffer.from(
    await webcrypto.subtle.encrypt(algorithm, key, Buffer.from('hello world'))
  )

  ciphertext[0] ^= 1

  await t.exception(
    webcrypto.subtle.decrypt(algorithm, key, ciphertext),
    /OPERATION_ERROR/,
    'tampered ciphertext'
  )

  ciphertext[0] ^= 1

  await t.exception(
    webcrypto.subtle.decrypt(
      { ...algorithm, additionalData: Buffer.from('other') },
      key,
      ciphertext
    ),
    /OPERATION_ERROR/,
    'different additional data'
  )

  await t.exception(
    webcrypto.subtle.decrypt(algorithm, key, Buffer.alloc(3)),
    /OPERATION_ERROR/,
    'shorter than the tag'
  )
})

test('subtle, deriveKey pbkdf2, aes-gcm', async (t) => {
  const baseKey = await webcrypto.subtle.importKey(
    'raw',
    Buffer.from('password'),
    'PBKDF2',
    false,
    ['deriveKey']
  )

  const key = await webcrypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: Buffer.from('salt'), iterations: 1 },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt']
  )

  t.alike(key.algorithm, { name: 'AES-GCM', length: 256 })
})

test('subtle, exportKey aes-gcm jwk, key_ops is a copy', async (t) => {
  const key = await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 128 }, true, [
    'encrypt'
  ])

  const jwk = await webcrypto.subtle.exportKey('jwk', key)

  jwk.key_ops.push('decrypt')

  t.alike(key.usages, ['encrypt'])
})

test('subtle, importKey aes-gcm jwk, invalid key value', async (t) => {
  for (const k of [undefined, 16, new Array(16).fill(1)]) {
    await t.exception(
      webcrypto.subtle.importKey('jwk', { kty: 'oct', k }, 'AES-GCM', true, ['encrypt']),
      /INVALID_DATA/
    )
  }
})

test('subtle, importKey aes-gcm jwk, key_ops', async (t) => {
  const k = 'AQEBAQEBAQEBAQEBAQEBAQ'

  const key = await webcrypto.subtle.importKey(
    'jwk',
    { kty: 'oct', k, key_ops: ['encrypt', 'decrypt'] },
    'AES-GCM',
    true,
    ['decrypt']
  )

  t.alike(key.usages, ['decrypt'], 'subset of key_ops')

  for (const key_ops of [['encrypt'], ['sign'], [], 'decrypt']) {
    await t.exception(
      webcrypto.subtle.importKey('jwk', { kty: 'oct', k, key_ops }, 'AES-GCM', true, ['decrypt']),
      /INVALID_DATA/
    )
  }
})
