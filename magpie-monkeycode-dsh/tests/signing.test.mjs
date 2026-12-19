import test from 'node:test'
import assert from 'node:assert/strict'

import {
  signingPrompt,
  gatewaySignature,
  normalizeCredential,
  credentialOf,
  isUsableCredential,
  cookieOf,
  FALLBACK_SYSTEM,
} from '../src/signing.mjs'

test('signingPrompt：system 字符串优先', () => {
  assert.equal(signingPrompt({ system: 'SYS', instructions: ['x'] }), 'SYS')
})

test('signingPrompt：system 数组取第一块 text', () => {
  assert.equal(signingPrompt({ system: [{ type: 'text', text: 'A' }, { type: 'text', text: 'B' }] }), 'A')
})

test('signingPrompt：instructions 多块按换行 join', () => {
  assert.equal(signingPrompt({ instructions: ['one', { text: 'two' }, { text: 'three' }] }), 'one\ntwo\nthree')
})

test('signingPrompt：messages 里首个 system', () => {
  const body = { messages: [{ role: 'user', content: 'hi' }, { role: 'system', content: [{ type: 'text', text: 'M-SYS' }] }] }
  assert.equal(signingPrompt(body), 'M-SYS')
})

test('signingPrompt：input 里首个 developer/system', () => {
  assert.equal(signingPrompt({ input: [{ role: 'user', content: 'u' }, { role: 'developer', content: 'D-SYS' }] }), 'D-SYS')
  assert.equal(signingPrompt({ input: [{ role: 'system', content: 'S' }] }), 'S')
})

test('signingPrompt：全部落空返回空串', () => {
  assert.equal(signingPrompt({ messages: [{ role: 'user', content: 'hi' }] }), '')
  assert.equal(signingPrompt(null), '')
  assert.equal(FALLBACK_SYSTEM.length > 0, true)
})

test('gatewaySignature：标准 HMAC-SHA256 向量', () => {
  const digest = gatewaySignature('key', 'The quick brown fox jumps over the lazy dog')
  assert.equal(digest, 'v1=f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8')
})

test('normalizeCredential：DSH 凭据 JSON / key:secret / 裸 token / 对象', () => {
  const fromJson = normalizeCredential('{"access_token":"oma_abcdefgh","signing_secret":"sec12345","session_cookie":"ck","nickname":"观猹员"}')
  assert.deepEqual(fromJson, { access_token: 'oma_abcdefgh', signing_secret: 'sec12345', session_cookie: 'ck', nickname: '观猹员' })

  assert.deepEqual(normalizeCredential('oma_abcdefgh:sec12345'), { access_token: 'oma_abcdefgh', signing_secret: 'sec12345' })
  assert.deepEqual(normalizeCredential('oma_abcdefgh'), { access_token: 'oma_abcdefgh' })
  assert.equal(normalizeCredential('中文 不是 token'), undefined)
  assert.equal(normalizeCredential(''), undefined)

  const obj = normalizeCredential({ access_token: ' oma_x ', signing_secret: ' s ', uid: 'u1', name: 'N' })
  assert.deepEqual(obj, { access_token: 'oma_x', signing_secret: 's', user_id: 'u1', nickname: 'N' })
})

test('credentialOf：oauth 存 JSON / api 存 JSON / api+metadata 三种形态', () => {
  const cred = { access_token: 'oma_aaaaaaaa', signing_secret: 'sec' }
  const text = JSON.stringify(cred)
  assert.deepEqual(credentialOf({ type: 'oauth', access: text }), cred)
  assert.deepEqual(credentialOf({ type: 'api', key: text }), cred)
  assert.deepEqual(credentialOf({ type: 'api', key: 'oma_aaaaaaaa', metadata: { signing_secret: 'sec' } }), cred)
  assert.equal(credentialOf({ type: 'api', key: 'oma_aaaaaaaa' }).signing_secret, undefined)
})

test('isUsableCredential：必须同时有 access_token 与 signing_secret', () => {
  assert.equal(isUsableCredential({ access_token: 'a', signing_secret: 'b' }), true)
  assert.equal(isUsableCredential({ access_token: 'a' }), false)
  assert.equal(isUsableCredential(undefined), false)
})

test('cookieOf：完整 cookie 串 / 裸值 / cookie: 前缀', () => {
  assert.equal(cookieOf({ session_cookie: 'a=1; monkeycode_ai_session=xyz' }), 'a=1; monkeycode_ai_session=xyz')
  assert.equal(cookieOf({ session_cookie: 'xyz' }), 'monkeycode_ai_session=xyz')
  assert.equal(cookieOf({ session_cookie: 'Cookie: monkeycode_ai_session=xyz' }), 'monkeycode_ai_session=xyz')
  assert.equal(cookieOf({}), undefined)
})
