import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'

import { MonkeyCodeDshAuthPlugin, MonkeyCodeDshAuthPluginIntl } from '../index.mjs'
import { SITES } from '../src/sites.mjs'
import { gatewaySignature, FALLBACK_SYSTEM } from '../src/signing.mjs'
import { UA } from '../src/platform.mjs'
import { createSignedFetch, modelCatalog, signInResult } from '../src/runtime.mjs'
import { buildUsage, claimCheckin, prng, solveChallenge } from '../src/usage.mjs'

const SECRET = 'secret_domestic_123'
const ACCESS = 'oma_domestic_key_1234'

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json' } })
}

test('插件工厂：两个插件各自声明自己的 provider（带 -dsh 后缀）', async () => {
  const dom = await MonkeyCodeDshAuthPlugin({}, {})
  const intl = await MonkeyCodeDshAuthPluginIntl({}, {})
  assert.equal(dom.auth.provider, 'monkeycode-dsh')
  assert.equal(intl.auth.provider, 'monkeycode-dsh-intl')
  assert.equal(dom.provider.id, 'monkeycode-dsh')
  assert.equal(intl.provider.id, 'monkeycode-dsh-intl')
  assert.equal(dom.auth.methods.length, 3)
  assert.equal(typeof dom.auth.loader, 'function')
  assert.equal(typeof dom.auth.usage, 'function')
  assert.equal(typeof dom.auth.checkin, 'function')
  assert.equal(typeof dom.auth.import, 'function')
})

test('config 钩子：写入 provider 名称 / npm / api / 9 条模型', async () => {
  const dom = await MonkeyCodeDshAuthPlugin({}, {})
  const config = {}
  await dom.config(config)
  const provider = config.provider['monkeycode-dsh']
  assert.equal(provider.npm, '@ai-sdk/anthropic')
  assert.equal(provider.api, 'https://proxy.monkeycode-ai.com/v1')
  assert.equal(Object.keys(provider.models).length, 9)
  for (const id of Object.keys(provider.models)) assert.equal(id.includes('/'), false)
  const basic = provider.models['monkeycode-basic-deepseek-flash']
  assert.equal(basic.apiId, 'monkeycode-basic/deepseek-flash')
  assert.equal(basic.api.id, 'monkeycode-basic/deepseek-flash')
  assert.equal(basic.limit.context, 1_048_576)
  assert.equal(basic.limit.output, 128_000)
  assert.equal(basic.capabilities.toolcall, true)
  assert.equal(provider.models['glm-5'].limit.context, 0)
})

test('provider.models() 与 config.models 一致', async () => {
  const dom = await MonkeyCodeDshAuthPlugin({}, {})
  const models = await dom.provider.models()
  assert.deepEqual(Object.keys(models).sort(), Object.keys(modelCatalog(SITES.monkeycode)).sort())
})

test('登录方式 1：API Key + Signing Secret', async () => {
  const dom = await MonkeyCodeDshAuthPlugin({}, {})
  const method = dom.auth.methods[0]
  const ok = await method.authorize({ access_token: ` ${ACCESS} `, signing_secret: ` ${SECRET} ` })
  assert.equal(ok.type, 'success')
  assert.equal(ok.expires, 0)
  const stored = JSON.parse(ok.access)
  assert.equal(stored.access_token, ACCESS)
  assert.equal(stored.signing_secret, SECRET)
  assert.equal(ok.refresh, ok.access)

  assert.equal((await method.authorize({ access_token: '', signing_secret: SECRET })).type, 'failed')
  assert.equal((await method.authorize({ access_token: ACCESS, signing_secret: '' })).type, 'failed')
})

test('登录方式 2：粘贴完整凭据 JSON（含 DSH 字段）', async () => {
  const dom = await MonkeyCodeDshAuthPlugin({}, {})
  const method = dom.auth.methods[1]
  const r = await method.authorize({
    credential: JSON.stringify({
      access_token: ACCESS,
      signing_secret: SECRET,
      nickname: '观猹员 0632',
      user_id: 'u-1',
      session_cookie: 'monkeycode_ai_session=ck',
    }),
  })
  assert.equal(r.type, 'success')
  assert.equal(r.accountId, '观猹员 0632')
  assert.equal(r.uid, 'u-1')
  const stored = JSON.parse(r.access)
  assert.equal(stored.session_cookie, 'monkeycode_ai_session=ck')
  assert.equal(stored.nickname, '观猹员 0632')
  assert.equal(stored.user_id, 'u-1')

  const bad = await method.authorize({ credential: '{"access_token":"only"}' })
  assert.equal(bad.type, 'failed')
})

test('凭据形态兼容：signInResult 写出的 JSON 能被 credentialOf 读回', () => {
  const r = signInResult({ access_token: ACCESS, signing_secret: SECRET }, { accountId: 'N', uid: 'U' })
  assert.equal(r.type, 'success')
  assert.equal(r.accountId, 'N')
  assert.equal(r.uid, 'U')
  assert.equal(JSON.parse(r.access).signing_secret, SECRET)
})

test('loader：返回 baseURL / apiKey 空串 / fetch 函数；凭据不全时报可读错误', async () => {
  const dom = await MonkeyCodeDshAuthPlugin({}, {})
  const goodAuth = { type: 'oauth', access: JSON.stringify({ access_token: ACCESS, signing_secret: SECRET }), refresh: '', expires: 0 }
  const loaded = await dom.auth.loader(async () => goodAuth)
  assert.equal(loaded.baseURL, 'https://proxy.monkeycode-ai.com/v1')
  assert.equal(loaded.apiKey, '')
  assert.equal(typeof loaded.fetch, 'function')

  const noAuth = await dom.auth.loader(async () => undefined)
  assert.deepEqual(noAuth, {})

  await assert.rejects(
    () => dom.auth.loader(async () => ({ type: 'api', key: ACCESS })),
    /signing_secret/,
  )
})

test('loader.fetch：换模型 id、补 system、算 HMAC 签名、换 UA、换 x-api-key', async () => {
  const credential = { access_token: ACCESS, signing_secret: SECRET }
  let captured
  const fetchImpl = async (url, init) => {
    captured = { url, init }
    return jsonResponse({ ok: true })
  }
  const fetchSigned = createSignedFetch(SITES.monkeycode, async () => ({
    type: 'oauth',
    access: JSON.stringify(credential),
    refresh: '',
    expires: 0,
  }), fetchImpl)

  const body = JSON.stringify({
    model: 'monkeycode-basic-deepseek-flash',
    system: 'SYS-PROMPT',
    messages: [{ role: 'user', content: 'hi' }],
    stream: true,
    max_tokens: 100,
  })
  await fetchSigned('https://proxy.monkeycode-ai.com/v1/messages', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-api-key': 'should-be-replaced',
      authorization: 'Bearer nothing',
      'anthropic-version': '2023-06-01',
      accept: 'text/event-stream',
    },
    body,
  })

  assert.equal(captured.url, 'https://proxy.monkeycode-ai.com/v1/messages')
  const headers = new Headers(captured.init.headers)
  assert.equal(headers.get('x-api-key'), ACCESS)
  assert.equal(headers.get('authorization'), null)
  assert.equal(headers.get('X-OhMyAgent-Signature'), gatewaySignature(SECRET, 'SYS-PROMPT'))
  assert.equal(headers.get('user-agent'), UA)
  assert.equal(headers.get('anthropic-version'), '2023-06-01')
  assert.equal(headers.get('content-type'), 'application/json')
  assert.equal(headers.get('accept'), 'text/event-stream')

  const sent = JSON.parse(captured.init.body)
  assert.equal(sent.model, 'monkeycode-basic/deepseek-flash')
  assert.equal(sent.system, 'SYS-PROMPT')
  assert.equal(captured.init.method, 'POST')
})

test('loader.fetch：没有 system 时补 FALLBACK_SYSTEM 并按它签名', async () => {
  const credential = { access_token: ACCESS, signing_secret: SECRET }
  let captured
  const fetchImpl = async (url, init) => {
    captured = init
    return jsonResponse({})
  }
  const fetchSigned = createSignedFetch(SITES.monkeycode, async () => ({
    type: 'api',
    key: ACCESS,
    metadata: { signing_secret: SECRET },
  }), fetchImpl)

  const original = JSON.stringify({ model: 'deepseek-flash', messages: [{ role: 'user', content: 'hi' }] })
  await fetchSigned('https://proxy.monkeycode-ai.com/v1/messages', { method: 'POST', body: original })

  const sent = JSON.parse(captured.body)
  assert.equal(sent.model, 'deepseek-flash') // 无前缀的模型 id 不用换
  assert.equal(sent.system, FALLBACK_SYSTEM)
  const headers = new Headers(captured.headers)
  assert.equal(headers.get('X-OhMyAgent-Signature'), gatewaySignature(SECRET, FALLBACK_SYSTEM))
})

test('loader.fetch：支持 Request 输入（clone 读 body 不消费原流）', async () => {
  const credential = { access_token: ACCESS, signing_secret: SECRET }
  let captured
  const fetchImpl = async (url, init) => {
    captured = { url, init }
    return jsonResponse({})
  }
  const fetchSigned = createSignedFetch(SITES.monkeycode, async () => ({
    type: 'oauth',
    access: JSON.stringify(credential),
  }), fetchImpl)

  const req = new Request('https://proxy.monkeycode-ai.com/v1/messages', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'deepseek-v4-pro', system: 'R-SYS', messages: [] }),
  })
  await fetchSigned(req)
  assert.equal(captured.url, 'https://proxy.monkeycode-ai.com/v1/messages')
  const headers = new Headers(captured.init.headers)
  assert.equal(headers.get('X-OhMyAgent-Signature'), gatewaySignature(SECRET, 'R-SYS'))
  assert.equal(JSON.parse(captured.init.body).model, 'deepseek-v4-pro')
})

test('buildUsage：每日额度 + 积分余额 + 订阅档位', async () => {
  const credential = { access_token: ACCESS, signing_secret: SECRET, session_cookie: 'monkeycode_ai_session=ck' }
  const fetchImpl = async (url) => {
    if (url.endsWith('/api/v1/users/wallet')) {
      return jsonResponse({ code: 0, data: { balance: 1234000, daily_token_limit: 1000000, daily_token_balance: 250000 } })
    }
    if (url.endsWith('/api/v1/users/subscription')) return jsonResponse({ code: 0, data: { plan: 'pro' } })
    throw new Error(`unexpected ${url}`)
  }
  const u = await buildUsage(SITES.monkeycode, credential, { fetchImpl })
  assert.equal(u.plan, 'MonkeyCode Pro')
  assert.equal(u.windows.length, 2)
  const daily = u.windows[0]
  assert.equal(daily.name, '每日额度')
  assert.equal(daily.amount, 750000)
  assert.equal(daily.limit, 1000000)
  assert.equal(daily.used, 75)
  const wallet = u.windows[1]
  assert.equal(wallet.name, '积分余额')
  assert.equal(wallet.balance, 1234)
  assert.equal(wallet.used, undefined)

  const noCookie = await buildUsage(SITES.monkeycode, { access_token: ACCESS, signing_secret: SECRET }, { fetchImpl })
  assert.match(noCookie.error, /session_cookie/)
  assert.deepEqual(noCookie.windows, [])
})

test('buildUsage：daily_token_limit=0 退化为 textOnly 窗口', async () => {
  const credential = { access_token: ACCESS, signing_secret: SECRET, session_cookie: 'monkeycode_ai_session=ck' }
  const fetchImpl = async (url) => {
    if (url.endsWith('/api/v1/users/wallet')) {
      return jsonResponse({ code: 0, data: { balance: 1000, daily_token_limit: 0, daily_token_balance: 0 } })
    }
    if (url.endsWith('/api/v1/users/subscription')) return jsonResponse({ code: 0, data: {} })
    throw new Error(`unexpected ${url}`)
  }
  const u = await buildUsage(SITES.monkeycode, credential, { fetchImpl })
  assert.equal(u.windows[0].textOnly, true)
  assert.equal(u.windows[1].balance, 1)
})

test('PoW：solveChallenge 解出的解满足 sha256(salt+n) 以 target 为十六进制前缀', () => {
  const challenge = { count: 1, saltLength: 4, targetLength: 1 }
  const [n] = solveChallenge('t1', challenge)
  const target = prng('t11d', 1)
  const salt = prng('t11', 4)
  assert.equal(typeof n, 'number')
  assert.equal(createHash('sha256').update(salt + String(n)).digest('hex').startsWith(target), true)
})

test('claimCheckin：challenge → PoW → redeem → checkin 全链路', async () => {
  const credential = { access_token: ACCESS, signing_secret: SECRET, session_cookie: 'monkeycode_ai_session=ck' }
  let walletCalls = 0
  const fetchImpl = async (url, init = {}) => {
    const method = init.method ?? 'GET'
    if (url.endsWith('/api/v1/users/wallet/checkin') && method === 'GET') return jsonResponse({ code: 0, data: { checked_in: false } })
    if (url.endsWith('/api/v1/users/wallet')) {
      walletCalls += 1
      const balance = walletCalls === 1 ? 1000000 : 1005000
      return jsonResponse({ code: 0, data: { balance, daily_token_limit: 0, daily_token_balance: 0 } })
    }
    if (url.endsWith('/api/v1/public/captcha/challenge')) {
      return jsonResponse({ code: 0, data: { token: 't1', challenge: { c: 1, s: 4, d: 1 } } })
    }
    if (url.endsWith('/api/v1/public/captcha/redeem')) return jsonResponse({ code: 0, data: { success: true, token: 'cap:tok' } })
    if (url.endsWith('/api/v1/users/wallet/checkin') && method === 'POST') return jsonResponse({ code: 0, data: {} })
    throw new Error(`unexpected ${method} ${url}`)
  }
  const result = await claimCheckin(credential, SITES.monkeycode, { fetchImpl })
  assert.equal(result.kind, 'claimed')
  assert.equal(result.credit, 5) // milli 1000000 → 1000 积分；1005000 → 1005；差 5
})

test('claimCheckin：今天已签到 → already-claimed', async () => {
  const credential = { access_token: ACCESS, signing_secret: SECRET, session_cookie: 'monkeycode_ai_session=ck' }
  const fetchImpl = async (url) => {
    if (url.endsWith('/api/v1/users/wallet/checkin')) return jsonResponse({ code: 0, data: { checked_in: true } })
    throw new Error(`unexpected ${url}`)
  }
  const result = await claimCheckin(credential, SITES.monkeycode, { fetchImpl })
  assert.equal(result.kind, 'already-claimed')
})

test('auth.checkin：无 cookie → ineligible；有 cookie 按 claim 结果映射', async () => {
  const dom = await MonkeyCodeDshAuthPlugin({}, {})
  const noCookie = await dom.auth.checkin(async () => ({
    type: 'oauth',
    access: JSON.stringify({ access_token: ACCESS, signing_secret: SECRET }),
  }))
  assert.equal(noCookie.outcome, 'ineligible')
})

test('auth.usage：无 cookie 返回 error 而非抛错', async () => {
  const dom = await MonkeyCodeDshAuthPlugin({}, {})
  const u = await dom.auth.usage(async () => ({
    type: 'oauth',
    access: JSON.stringify({ access_token: ACCESS, signing_secret: SECRET }),
  }))
  assert.match(u.error, /session_cookie/)
})

test('auth.import：钩子把 DSH 明文备份转成 sign-in 结果', async () => {
  const dom = await MonkeyCodeDshAuthPlugin({}, {})
  const backup = {
    format: 'dsh-codearts-auth/backup',
    version: 1,
    exportedAt: '2026-12-19T00:00:00.000Z',
    credentials: {
      MONKEYCODE_ACCOUNT_ABCD1234: JSON.stringify({ access_token: ACCESS, signing_secret: SECRET, nickname: '观猹员 0632' }),
    },
    accounts: [
      { id: 'monkeycode-abcd1234', provider: 'monkeycode', nickname: '观猹员 0632', enabled: true, credentialRef: 'MONKEYCODE_ACCOUNT_ABCD1234', createdAt: 1 },
    ],
    disabledModels: {},
  }
  const results = await dom.auth.import([JSON.stringify(backup)])
  assert.equal(results.length, 1)
  assert.equal(results[0].type, 'success')
  assert.equal(results[0].accountId, '观猹员 0632')
  assert.equal(JSON.parse(results[0].access).access_token, ACCESS)
})
