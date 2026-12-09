const test = require('brittle')
const crypto = require('..')

test('hkdf', (t) => {
  t.is(
    Buffer.from(crypto.hkdf('sha512', 'key', 'salt', 'info', 64)).toString('hex'),
    '24156e2c35525baaf3d0fbb92b734c8032a110a3f12e2596e441e1924870d84c3a500652a723738024432451046fd237efad8392fb686c5277a59e0105391653'
  )
})

test('hkdf, returns arraybuffer', (t) => {
  const key = crypto.hkdf('sha256', 'key', 'salt', 'info', 32)

  t.ok(key instanceof ArrayBuffer)
  t.is(key.byteLength, 32)
})

test('hkdf, sync', (t) => {
  t.is(
    Buffer.from(crypto.hkdfSync('sha256', 'key', 'salt', 'info', 32)).toString('hex'),
    '9ca0d662557439e3b83365f2da4626d35da195c6d9d1779f09838cf9e408966e'
  )
})

test('hkdf, callback', (t) => {
  t.plan(2)

  crypto.hkdf('sha256', 'key', 'salt', 'info', 32, (err, key) => {
    t.absent(err)
    t.is(
      Buffer.from(key).toString('hex'),
      '9ca0d662557439e3b83365f2da4626d35da195c6d9d1779f09838cf9e408966e'
    )
  })
})

// https://datatracker.ietf.org/doc/html/rfc5869#appendix-A.1
test('hkdf, rfc 5869 test case 1', (t) => {
  const ikm = Buffer.alloc(22, 0x0b)
  const salt = Buffer.from('000102030405060708090a0b0c', 'hex')
  const info = Buffer.from('f0f1f2f3f4f5f6f7f8f9', 'hex')

  t.is(
    Buffer.from(crypto.hkdf('sha256', ikm, salt, info, 42)).toString('hex'),
    '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865'
  )
})

// https://datatracker.ietf.org/doc/html/rfc5869#appendix-A.2
test('hkdf, rfc 5869 test case 2', (t) => {
  const ikm = Buffer.alloc(80)
  const salt = Buffer.alloc(80)
  const info = Buffer.alloc(80)

  for (let i = 0; i < 80; i++) {
    ikm[i] = i
    salt[i] = 0x60 + i
    info[i] = 0xb0 + i
  }

  t.is(
    Buffer.from(crypto.hkdf('sha256', ikm, salt, info, 82)).toString('hex'),
    'b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87'
  )
})

// https://datatracker.ietf.org/doc/html/rfc5869#appendix-A.3
test('hkdf, rfc 5869 test case 3, empty salt and info', (t) => {
  const ikm = Buffer.alloc(22, 0x0b)

  t.is(
    Buffer.from(crypto.hkdf('sha256', ikm, '', '', 42)).toString('hex'),
    '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8'
  )
})

// https://datatracker.ietf.org/doc/html/rfc5869#appendix-A.4
test('hkdf, rfc 5869 test case 4', (t) => {
  const ikm = Buffer.alloc(11, 0x0b)
  const salt = Buffer.from('000102030405060708090a0b0c', 'hex')
  const info = Buffer.from('f0f1f2f3f4f5f6f7f8f9', 'hex')

  t.is(
    Buffer.from(crypto.hkdf('sha1', ikm, salt, info, 42)).toString('hex'),
    '085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896'
  )
})

test('hkdf, empty input keying material', (t) => {
  t.is(
    Buffer.from(crypto.hkdf('sha256', '', 'salt', 'info', 16)).toString('hex'),
    '7aac7b8120501c2c8e1ee50e6cde1353'
  )
})

test('hkdf, arraybuffer', (t) => {
  const ikm = new Uint8Array([0x6b, 0x65, 0x79]).buffer
  const salt = new Uint8Array([0x73, 0x61, 0x6c, 0x74]).buffer
  const info = new Uint8Array([0x69, 0x6e, 0x66, 0x6f]).buffer

  t.is(
    Buffer.from(crypto.hkdf('sha256', ikm, salt, info, 32)).toString('hex'),
    '9ca0d662557439e3b83365f2da4626d35da195c6d9d1779f09838cf9e408966e'
  )
})

test('hkdf, subview', (t) => {
  const buffer = Buffer.from('__key__salt__info__')

  const ikm = buffer.subarray(2, 5)
  const salt = buffer.subarray(7, 11)
  const info = buffer.subarray(13, 17)

  t.is(
    Buffer.from(crypto.hkdf('sha256', ikm, salt, info, 32)).toString('hex'),
    '9ca0d662557439e3b83365f2da4626d35da195c6d9d1779f09838cf9e408966e'
  )
})

test('hkdf, type guards', (t) => {
  t.plan(5)

  t.exception(() => crypto.hkdf(NaN, 'key', 'salt', 'info', 32), /AssertionError/)

  t.exception(() => crypto.hkdf('sha256', NaN, 'salt', 'info', 32), /AssertionError/)

  t.exception(() => crypto.hkdf('sha256', 'key', NaN, 'info', 32), /AssertionError/)

  t.exception(() => crypto.hkdf('sha256', 'key', 'salt', NaN, 32), /AssertionError/)

  t.exception(() => crypto.hkdf('sha256', 'key', 'salt', 'info', NaN), /AssertionError/)
})

test('hkdf, unknown digest', (t) => {
  t.exception(() => crypto.hkdf('sha3', 'key', 'salt', 'info', 32), /UNKNOWN_HASH/)
})

test('hkdf, key length out of range', (t) => {
  t.plan(6)

  t.exception.all(() => crypto.hkdf('sha256', 'key', 'salt', 'info', 0), /Invalid key length/)

  t.exception.all(() => crypto.hkdf('sha256', 'key', 'salt', 'info', -1), /Invalid key length/)

  t.exception.all(() => crypto.hkdf('sha256', 'key', 'salt', 'info', 1.5), /Invalid key length/)

  t.exception.all(
    () => crypto.hkdf('sha256', 'key', 'salt', 'info', 0x80000000),
    /Invalid key length/
  )

  t.is(crypto.hkdf('sha256', 'key', 'salt', 'info', 255 * 32).byteLength, 255 * 32)

  t.exception.all(
    () => crypto.hkdf('sha256', 'key', 'salt', 'info', 255 * 32 + 1),
    /Invalid key length/
  )
})
