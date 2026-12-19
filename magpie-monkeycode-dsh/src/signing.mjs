// MonkeyCode 网关协议原语（纯函数，不发请求）。
//
// 签名：X-OhMyAgent-Signature: v1=hex(HMAC-SHA256(signing_secret, prompt))
// 签名覆盖的是 **prompt 文本**（不是整个请求体），所以每次改完 body 都要重算。
// prompt 取值优先级与 DSH 的 monkeycodeSigningPrompt / 上游 ohmyagent_prompt.go 一致。

import { createHmac } from 'node:crypto'

function textOfBlock(block) {
  if (typeof block === 'string') return block
  if (typeof block !== 'object' || block === null) return undefined
  const text = block.text
  return typeof text === 'string' ? text : undefined
}

function firstTextOfContent(content) {
  if (typeof content === 'string') return content
  if (!Array.isArray(content)) return undefined
  for (const block of content) {
    const text = textOfBlock(block)
    if (text !== undefined) return text
  }
  return undefined
}

/**
 * 取签名用的 prompt。顺序（服务端同款，不能改）：
 * 1. 顶层 system（string，或 [{type:'text',text}] 数组取第一块 text）；
 * 2. 顶层 instructions 数组，多块按 \n join；
 * 3. messages 里首个 role === 'system' 的消息内容；
 * 4. input 里首个 role === 'developer' | 'system' 的消息内容。
 * 全部落空返回空串。
 */
export function signingPrompt(payload) {
  if (typeof payload !== 'object' || payload === null) return ''
  const body = payload

  const system = body.system
  if (typeof system === 'string' && system.length > 0) return system
  if (Array.isArray(system)) {
    const text = firstTextOfContent(system)
    if (text !== undefined) return text
  }

  const instructions = body.instructions
  if (Array.isArray(instructions)) {
    const parts = instructions
      .map((block) => firstTextOfContent(block) ?? textOfBlock(block) ?? '')
      .filter((part) => part.length > 0)
    if (parts.length > 0) return parts.join('\n')
  }

  const messages = body.messages
  if (Array.isArray(messages)) {
    for (const message of messages) {
      if (typeof message !== 'object' || message === null) continue
      if (message.role !== 'system') continue
      const text = firstTextOfContent(message.content)
      if (text !== undefined) return text
    }
  }

  const input = body.input
  if (Array.isArray(input)) {
    for (const message of input) {
      if (typeof message !== 'object' || message === null) continue
      if (message.role !== 'developer' && message.role !== 'system') continue
      const text = firstTextOfContent(message.content)
      if (text !== undefined) return text
    }
  }

  return ''
}

/**
 * 网关要求被签名的 prompt 非空：没有 system 的请求一律 403 invalid ohmyagent request
 * （上游实测）。magpie 直接对话时经常不发 system —— loader 会补这一句再签名。
 */
export const FALLBACK_SYSTEM = 'You are a helpful assistant.'

/** 网关签名：v1=<hex HMAC-SHA256(signing_secret, prompt)>。 */
export function gatewaySignature(signingSecret, prompt) {
  const digest = createHmac('sha256', signingSecret).update(prompt, 'utf8').digest('hex')
  return `v1=${digest}`
}

/** 安静解析已序列化的 body；失败返回 undefined。 */
export function parseBodyQuietly(body) {
  try {
    return JSON.parse(body)
  } catch {
    return undefined
  }
}

/** 看起来像 token 的裸值（不含空白 / 控制字符）。 */
const TOKEN = /^[A-Za-z0-9_.\-/+=]{8,}$/

/**
 * 把任何形态的凭据归一成对象：
 * - 对象（DSH 的 MonkeycodeCredential / magpie 的 metadata）
 * - JSON 字符串（{"access_token":"oma_…","signing_secret":"…"}）
 * - `oma_…:secret` / `oma_… secret` 一行
 * - 裸 token
 * 没带 access_token、但带 session_cookie 的也放行（只能查额度 / 签到，不能推理）。
 */
export function normalizeCredential(value) {
  if (value === null || value === undefined) return undefined
  if (typeof value === 'object') {
    const out = {}
    const copy = (key, alias) => {
      const v = value[key] ?? (alias ? value[alias] : undefined)
      if (typeof v === 'string' && v.trim().length > 0) out[key] = v.trim()
    }
    copy('access_token')
    copy('signing_secret')
    copy('session_cookie')
    copy('user_id', 'uid')
    copy('nickname', 'name')
    if (out.access_token === undefined && out.session_cookie === undefined) return undefined
    return out
  }
  if (typeof value !== 'string') return undefined
  const text = value.trim()
  if (text.length === 0) return undefined
  if (text.startsWith('{')) {
    try {
      const parsed = JSON.parse(text)
      if (typeof parsed !== 'object' || parsed === null) return undefined
      return normalizeCredential(parsed)
    } catch {
      return undefined
    }
  }
  const pair = text.match(/^([^\s:]+)[\s:]+([^\s:]+)$/)
  if (pair && TOKEN.test(pair[1]) && TOKEN.test(pair[2])) {
    return { access_token: pair[1], signing_secret: pair[2] }
  }
  if (TOKEN.test(text)) return { access_token: text }
  return undefined
}

/** 能不能用于推理：access_token + signing_secret 都要有。 */
export function isUsableCredential(credential) {
  return Boolean(
    credential
    && typeof credential.access_token === 'string' && credential.access_token.length > 0
    && typeof credential.signing_secret === 'string' && credential.signing_secret.length > 0,
  )
}

/** 从 magpie 的 auth 记录里取归一化凭据（兼容 oauth 存 JSON、api+metadata 两种形态）。 */
export function credentialOf(auth) {
  if (!auth || typeof auth !== 'object') return undefined
  if (auth.type === 'oauth' || typeof auth.access === 'string') {
    const fromAccess = normalizeCredential(auth.access)
    if (fromAccess) return fromAccess
  }
  if (auth.type === 'api') {
    if (typeof auth.key === 'string' && auth.key.trim().startsWith('{')) {
      const fromKey = normalizeCredential(auth.key)
      if (fromKey) return fromKey
    }
    const meta = auth.metadata && typeof auth.metadata === 'object' ? auth.metadata : {}
    const merged = normalizeCredential({
      ...meta,
      ...(typeof auth.key === 'string' ? { access_token: auth.key } : {}),
    })
    if (merged) return merged
  }
  if (auth.metadata && typeof auth.metadata === 'object') return normalizeCredential(auth.metadata)
  return undefined
}

/** 从凭据里取归一化 cookie（接受完整 cookie 串 / 裸值 / `cookie:` 前缀副本）。 */
export function cookieOf(credential, cookieName = 'monkeycode_ai_session') {
  const raw = credential?.session_cookie
  if (typeof raw !== 'string') return undefined
  let text = raw.trim()
  if (text.length === 0) return undefined
  text = text.replace(/^cookie\s*:\s*/i, '').trim()
  if (text.length === 0) return undefined
  if (/^[A-Za-z_][A-Za-z0-9_.-]*=/.test(text)) return text
  const value = text.replace(/[\r\n]/g, '').trim()
  return value.length === 0 ? undefined : `${cookieName}=${value}`
}
