// MonkeyCode 平台侧的账号资料 / 钱包 / 订阅档位 / 签到（全部只认网页 Cookie）。

import { createHash } from 'node:crypto'

import { cookieOf } from './signing.mjs'
import { platformRequest, readNumber, unwrapEnvelope } from './platform.mjs'

/** 读平台用户资料：GET /api/v1/users/status → data.user.{id, name|nickname}。失败不抛。 */
export async function fetchProfile(cookie, site, { fetchImpl = fetch, timeoutMs = 30_000 } = {}) {
  const normalized = cookieOf({ session_cookie: cookie }, site.sessionCookie)
  if (normalized === undefined) return undefined
  const response = await platformRequest(normalized, `${site.platformBaseUrl}/api/v1/users/status`, { method: 'GET', fetchImpl, timeoutMs })
  if (!response.ok) return undefined
  const unwrapped = unwrapEnvelope(response.data)
  if (!unwrapped.ok) return undefined
  const user = unwrapped.value.user
  if (user === null || typeof user !== 'object') return {}
  const userId = typeof user.id === 'string' && user.id.trim().length > 0 ? user.id.trim() : undefined
  const nickname = ['nickname', 'name', 'display_name', 'username']
    .map((key) => user[key])
    .find((value) => typeof value === 'string' && value.trim().length > 0)
    ?.trim()
  return {
    ...(userId === undefined ? {} : { userId }),
    ...(nickname === undefined ? {} : { nickname }),
  }
}

/** 用网页会话 Cookie 换一对网关凭据：POST /api/v1/users/ohmyagent/api-keys（body {}）→ {api_key, signing_secret}。 */
export async function exchangeSessionForKey(cookie, site, { fetchImpl = fetch, timeoutMs = 30_000 } = {}) {
  const normalized = cookieOf({ session_cookie: cookie }, site.sessionCookie)
  if (normalized === undefined) return { ok: false, error: '未提供网页会话 cookie' }
  const response = await platformRequest(normalized, `${site.platformBaseUrl}/api/v1/users/ohmyagent/api-keys`, {
    method: 'POST',
    body: {},
    fetchImpl,
    timeoutMs,
  })
  if (!response.ok) return { ok: false, error: response.error }
  const unwrapped = unwrapEnvelope(response.data)
  if (!unwrapped.ok) return { ok: false, error: unwrapped.error }
  const readText = (value) => (typeof value === 'string' ? value.trim() : '')
  const apiKey = readText(unwrapped.value.api_key)
  const signingSecret = readText(unwrapped.value.signing_secret)
  if (apiKey.length === 0 || signingSecret.length === 0) {
    return { ok: false, error: '平台未返回 api_key / signing_secret（上游形态可能已变）' }
  }
  return { ok: true, apiKey, signingSecret }
}

/** 读钱包：GET /api/v1/users/wallet。balance 单位千分之一积分；缺失判失败，不回落 0。 */
export async function fetchWallet(cookie, site, { fetchImpl = fetch, timeoutMs = 10_000 } = {}) {
  const normalized = cookieOf({ session_cookie: cookie }, site.sessionCookie)
  if (normalized === undefined) {
    return { ok: false, error: '未配置会话（session_cookie）—— 余额 / 额度 / 签到接口只认网页登录态' }
  }
  const response = await platformRequest(normalized, `${site.platformBaseUrl}/api/v1/users/wallet`, { method: 'GET', fetchImpl, timeoutMs })
  if (!response.ok) return { ok: false, error: response.error }
  const unwrapped = unwrapEnvelope(response.data)
  if (!unwrapped.ok) return { ok: false, error: unwrapped.error }
  const raw = unwrapped.value
  const milli = readNumber(raw.balance)
  if (milli === undefined) return { ok: false, error: '钱包报文里没有 balance 字段（上游形态可能已变）' }
  const dailyTokenBalance = readNumber(raw.daily_token_balance)
  const dailyTokenLimit = readNumber(raw.daily_token_limit)
  return {
    ok: true,
    balance: Math.round(milli) / 1000,
    ...(dailyTokenBalance === undefined ? {} : { dailyTokenBalance }),
    ...(dailyTokenLimit === undefined ? {} : { dailyTokenLimit }),
  }
}

/** 读订阅档位：GET /api/v1/users/subscription。辅助读数，失败返回 undefined。 */
export async function fetchPlan(cookie, site, { fetchImpl = fetch, timeoutMs = 10_000 } = {}) {
  const normalized = cookieOf({ session_cookie: cookie }, site.sessionCookie)
  if (normalized === undefined) return undefined
  const response = await platformRequest(normalized, `${site.platformBaseUrl}/api/v1/users/subscription`, { method: 'GET', fetchImpl, timeoutMs })
  if (!response.ok) return undefined
  const unwrapped = unwrapEnvelope(response.data)
  if (!unwrapped.ok) return undefined
  const plan = typeof unwrapped.value.plan === 'string' ? unwrapped.value.plan.trim().toLowerCase() : ''
  return plan === 'basic' || plan === 'pro' || plan === 'ultra' ? plan : undefined
}

/** 读签到状态：GET /api/v1/users/wallet/checkin → { checked_in: boolean }。 */
export async function fetchCheckinStatus(cookie, site, { fetchImpl = fetch, timeoutMs = 10_000 } = {}) {
  const normalized = cookieOf({ session_cookie: cookie }, site.sessionCookie)
  if (normalized === undefined) return null
  const response = await platformRequest(normalized, `${site.platformBaseUrl}/api/v1/users/wallet/checkin`, { method: 'GET', fetchImpl, timeoutMs })
  if (!response.ok) return null
  const unwrapped = unwrapEnvelope(response.data)
  if (!unwrapped.ok) return null
  return { todayCheckedIn: unwrapped.value.checked_in === true }
}

// ── 签到验证题（PoW）─────────────────────────────────────────────────

const MAX_POW_ATTEMPTS_PER_QUESTION = 20_000_000
const MAX_POW_ATTEMPTS_TOTAL = 5_000_000

function fnv1a32(data) {
  let hash = 2166136261
  for (let index = 0; index < data.length; index += 1) {
    hash ^= data.charCodeAt(index)
    hash = Math.imul(hash, 16777619) >>> 0
  }
  return hash >>> 0
}

/** 平台的 xorshift32 派生：FNV-1a(seed) → 逐轮 8 位 hex 拼够 length。 */
export function prng(seed, length) {
  let state = fnv1a32(seed)
  let out = ''
  while (out.length < length) {
    state = (state ^ ((state << 13) >>> 0)) >>> 0
    state = (state ^ (state >>> 17)) >>> 0
    state = (state ^ ((state << 5) >>> 0)) >>> 0
    out += state.toString(16).padStart(8, '0')
  }
  return out.slice(0, length)
}

function solveOne(salt, target, budget) {
  for (let n = 0; n < MAX_POW_ATTEMPTS_PER_QUESTION; n += 1) {
    budget.remaining -= 1
    if (budget.remaining < 0) {
      throw new Error(`签到验证题累计求解超过 ${MAX_POW_ATTEMPTS_TOTAL} 次（target=${target}，上游可能提高了难度）`)
    }
    const digest = createHash('sha256').update(salt + String(n)).digest('hex')
    if (digest.startsWith(target)) return n
  }
  throw new Error(`签到验证题求解超过 ${MAX_POW_ATTEMPTS_PER_QUESTION} 次仍未命中（target=${target}，上游可能提高了难度）`)
}

/** 解整个挑战：返回 count 个解（顺序不能改）。 */
export function solveChallenge(token, challenge, budget = { remaining: MAX_POW_ATTEMPTS_TOTAL }) {
  const solutions = []
  for (let index = 0; index < challenge.count; index += 1) {
    const ordinal = index + 1
    const target = prng(`${token}${ordinal}d`, challenge.targetLength)
    const salt = prng(`${token}${ordinal}`, challenge.saltLength)
    solutions.push(solveOne(salt, target, budget))
  }
  return solutions
}

/** 同 solveChallenge，每解完一题让出一次事件循环。 */
export async function solveChallengeYielding(token, challenge, budget = { remaining: MAX_POW_ATTEMPTS_TOTAL }) {
  const solutions = []
  for (let index = 0; index < challenge.count; index += 1) {
    const ordinal = index + 1
    const target = prng(`${token}${ordinal}d`, challenge.targetLength)
    const salt = prng(`${token}${ordinal}`, challenge.saltLength)
    solutions.push(solveOne(salt, target, budget))
    await new Promise((resolve) => setImmediate(resolve))
  }
  return solutions
}

function readChallenge(data) {
  if (data === null || typeof data !== 'object') return { error: '签到验证题报文不是对象（上游形态可能已变）' }
  const token = typeof data.token === 'string' ? data.token.trim() : ''
  if (token.length === 0) return { error: '签到验证题报文里没有 token（上游形态可能已变）' }
  const challenge = data.challenge
  if (challenge === null || typeof challenge !== 'object') return { error: '签到验证题报文里没有 challenge（上游形态可能已变）' }
  const count = readNumber(challenge.c)
  const saltLength = readNumber(challenge.s)
  const targetLength = readNumber(challenge.d)
  if (count === undefined || saltLength === undefined || targetLength === undefined) {
    return { error: '签到验证题的 c/s/d 字段缺失或不是数字（上游形态可能已变）' }
  }
  if (count < 1 || count > 500 || saltLength < 1 || saltLength > 256 || targetLength < 1 || targetLength > 16) {
    return { error: `签到验证题参数超出合理范围（c=${count}, s=${saltLength}, d=${targetLength}）` }
  }
  return { token, challenge: { count: Math.floor(count), saltLength: Math.floor(saltLength), targetLength: Math.floor(targetLength) } }
}

function readCaptchaToken(data) {
  if (data === null || typeof data !== 'object') return undefined
  if (data.success === false) return undefined
  const token = typeof data.token === 'string' ? data.token.trim() : ''
  return token.length === 0 ? undefined : token
}

function readRewardedCredit(data) {
  if (data === null || typeof data !== 'object') return undefined
  for (const key of ['credit', 'credits', 'reward', 'reward_credit', 'amount', 'points']) {
    const value = readNumber(data[key])
    if (value !== undefined && value > 0) return value
  }
  return undefined
}

/**
 * 一键签到：GET 状态 → POST 取题 → 本地解 PoW → POST redeem → POST checkin。
 * 返回 { kind: 'claimed' | 'already-claimed' | 'captcha' | 'failed', message?, credit? }。
 */
export async function claimCheckin(credential, site, options = {}) {
  const cookie = cookieOf(credential, site.sessionCookie)
  if (cookie === undefined) {
    return { kind: 'failed', message: '未配置会话（session_cookie）—— 签到接口只认网页登录态' }
  }
  const base = site.platformBaseUrl
  const fetchImpl = options.fetchImpl ?? fetch
  const timeoutMs = options.timeoutMs ?? 10_000
  try {
    const status = await fetchCheckinStatus(cookie, site, { fetchImpl, timeoutMs })
    if (status !== null && status.todayCheckedIn) {
      return { kind: 'already-claimed', message: '今天已经签到过了' }
    }
    const walletBefore = await fetchWallet(cookie, site, { fetchImpl, timeoutMs })

    const challengeResult = await platformRequest(cookie, `${base}/api/v1/public/captcha/challenge`, { method: 'POST', body: {}, fetchImpl, timeoutMs })
    if (!challengeResult.ok) return { kind: 'failed', message: `获取签到验证题失败：${challengeResult.error}` }
    const challengeEnvelope = unwrapEnvelope(challengeResult.data)
    if (!challengeEnvelope.ok) return { kind: 'failed', message: `获取签到验证题失败：${challengeEnvelope.error}` }
    const challenge = readChallenge(challengeEnvelope.value)
    if ('error' in challenge) return { kind: 'captcha', message: challenge.error }

    let solutions
    try {
      solutions = await solveChallengeYielding(challenge.token, challenge.challenge)
    } catch (error) {
      return { kind: 'captcha', message: error instanceof Error ? error.message : String(error) }
    }

    const redeemResult = await platformRequest(cookie, `${base}/api/v1/public/captcha/redeem`, {
      method: 'POST',
      body: { token: challenge.token, solutions },
      fetchImpl,
      timeoutMs,
    })
    if (!redeemResult.ok) return { kind: 'failed', message: `提交签到验证答案失败：${redeemResult.error}` }
    const redeemEnvelope = unwrapEnvelope(redeemResult.data)
    if (!redeemEnvelope.ok) return { kind: 'failed', message: `提交签到验证答案失败：${redeemEnvelope.error}` }
    const captchaToken = readCaptchaToken(redeemEnvelope.value)
    if (captchaToken === undefined) {
      return { kind: 'captcha', message: '签到验证没有通过（redeem 响应里没有 token）—— 可能是验证题已过期，请重试一次' }
    }

    const checkinResult = await platformRequest(cookie, `${base}/api/v1/users/wallet/checkin`, {
      method: 'POST',
      body: { captcha_token: captchaToken },
      fetchImpl,
      timeoutMs,
    })
    if (!checkinResult.ok) return { kind: 'failed', message: `签到失败：${checkinResult.error}` }
    const checkinEnvelope = unwrapEnvelope(checkinResult.data)
    const responseCredit = checkinEnvelope.ok ? readRewardedCredit(checkinEnvelope.value) : undefined
    let measuredCredit
    if (responseCredit === undefined && walletBefore.ok) {
      const walletAfter = await fetchWallet(cookie, site, { fetchImpl, timeoutMs })
      if (walletAfter.ok) {
        const delta = walletAfter.balance - walletBefore.balance
        const normalized = Math.round(delta * 1000) / 1000
        if (normalized > 0) measuredCredit = normalized
      }
    }
    const credited = responseCredit ?? measuredCredit
    if (credited !== undefined) return { kind: 'claimed', credit: credited }
    return { kind: 'claimed', message: '签到成功（上游不返回积分数量，请查看刷新后的余额）' }
  } catch (error) {
    return { kind: 'failed', message: error instanceof Error ? error.message : String(error) }
  }
}

const PLAN_LABELS = { basic: 'Basic', pro: 'Pro', ultra: 'Ultra' }

/** 构造 magpie 的 usage 返回值（每日额度 + 积分余额 + 订阅档位）。 */
export async function buildUsage(site, credential, { fetchImpl = fetch } = {}) {
  const cookie = cookieOf(credential, site.sessionCookie)
  if (cookie === undefined) {
    return {
      error: '未配置网页会话（session_cookie）—— 推理可用，但额度 / 积分 / 签到只认网页登录态。可用「用平台会话 Cookie 换 Key」或「完整凭据 JSON」补充。',
      windows: [],
    }
  }
  const wallet = await fetchWallet(cookie, site, { fetchImpl })
  if (!wallet.ok) return { error: wallet.error, windows: [] }
  const plan = await fetchPlan(cookie, site, { fetchImpl }).catch(() => undefined)

  const windows = []
  if (wallet.dailyTokenLimit !== undefined && wallet.dailyTokenBalance !== undefined) {
    if (wallet.dailyTokenLimit > 0) {
      const amount = Math.max(0, wallet.dailyTokenLimit - wallet.dailyTokenBalance)
      windows.push({
        name: '每日额度',
        amount,
        limit: wallet.dailyTokenLimit,
        used: Math.round((amount / wallet.dailyTokenLimit) * 10000) / 100,
        unit: '计费 token',
        span: 86_400,
      })
    } else {
      windows.push({
        name: '每日额度',
        textOnly: true,
        display: '平台未发放（基础用户自 2026-11-11 起无每日赠送额度）',
      })
    }
  }
  const negative = wallet.balance < 0
  windows.push({
    name: '积分余额',
    balance: negative ? 0 : wallet.balance,
    unit: '积分',
    ...(negative ? { display: `${wallet.balance} 积分（已透支）` } : {}),
  })
  return {
    ...(plan === undefined ? {} : { plan: `MonkeyCode ${PLAN_LABELS[plan]}` }),
    windows,
  }
}
