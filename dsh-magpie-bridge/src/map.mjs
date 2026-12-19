// DSH 备份 ↔ Magpie plugin-auth.json 的字段映射（纯函数，不碰磁盘）。
//
// 只处理 MonkeyCode 的两个 DSH provider：
//   monkeycode      ↔ monkeycode-dsh       前缀 MONKEYCODE_ACCOUNT_
//   monkeycodeintl  ↔ monkeycode-dsh-intl  前缀 MONKEYCODEINTL_ACCOUNT_
//
// 账号 id / 凭据 ref 的派生规则逐字照抄 DSH src/monkeycode-rpc.ts 的 monkeycodeSlotNamesOf：
//   tail   = access_token 末 8 位
//   id     = `${product.id}-${tail 小写}`
//   ref    = 尾段全为 [A-Za-z0-9_] 时  `${PRODUCT}_ACCOUNT_${尾段大写}`
//            否则                    `${PRODUCT}_ACCOUNT_${去掉非法字符的尾段大写}_${sha256(key) 前 8 位大写}`
//
// Magpie 侧（internal/plugin/host.js 的 save()）：
//   { type: 'oauth', refresh, access, expires, accountId?, uid? }
// 其中 access / refresh 都放整份凭据 JSON 文本，expires: 0 表示永不过期。
// 凭据 JSON 的字段名与 DSH 的 MonkeycodeCredential 完全同名：
//   access_token, signing_secret?, session_cookie?, nickname?, user_id?

import { createHash } from 'node:crypto'

export const DSH_BACKUP_FORMAT = 'dsh-codearts-auth/backup'
export const DSH_BACKUP_VERSION = 1

/** 两个 MonkeyCode 站点。`id` 同时是 DSH 的 provider 名和 ref / 账号 id 前缀。 */
export const PRODUCTS = Object.freeze([
  Object.freeze({
    id: 'monkeycode',
    dshProvider: 'monkeycode',
    magpieProvider: 'monkeycode-dsh',
    label: 'MonkeyCode 国内站',
  }),
  Object.freeze({
    id: 'monkeycodeintl',
    dshProvider: 'monkeycodeintl',
    magpieProvider: 'monkeycode-dsh-intl',
    label: 'MonkeyCode 国际站',
  }),
])

export const PRODUCT_BY_DSH = new Map(PRODUCTS.map((p) => [p.dshProvider, p]))
export const PRODUCT_BY_MAGPIE = new Map(PRODUCTS.map((p) => [p.magpieProvider, p]))

/** ref 前缀（`<PRODUCT>_ACCOUNT_`）。 */
export function refPrefixOf(product) {
  return `${product.id.toUpperCase()}_ACCOUNT_`
}

const PROVIDER_ALIASES = new Map([
  ['monkeycode', 'monkeycode'],
  ['monkeycode-dsh', 'monkeycode'],
  ['cn', 'monkeycode'],
  ['monkeycodeintl', 'monkeycodeintl'],
  ['monkeycode-dsh-intl', 'monkeycodeintl'],
  ['intl', 'monkeycodeintl'],
])

/**
 * 解析 `--providers` 过滤串（逗号分隔；国内/国际均可，接受 DSH 或 Magpie 的 id）。
 * 空 / undefined → 两个都要。
 */
export function parseProvidersFilter(text) {
  if (text === undefined || text === null || String(text).trim() === '') return new Set(PRODUCTS.map((p) => p.id))
  const out = new Set()
  for (const part of String(text).split(/[,，\s]+/).filter(Boolean)) {
    const id = PROVIDER_ALIASES.get(part.toLowerCase())
    if (!id) throw new Error(`不认识的 provider：${part}（可用：monkeycode, monkeycodeintl）`)
    out.add(id)
  }
  if (out.size === 0) throw new Error('--providers 不能为空')
  return out
}

/** 把任意形态的凭据归一成对象；只保留非空字符串字段。没有 access_token 视为无效。 */
export function normalizeCredential(raw) {
  let value = raw
  if (typeof value === 'string') {
    try {
      value = JSON.parse(value)
    } catch {
      return undefined
    }
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return undefined
  const out = {}
  const copy = (key, alias) => {
    const v = value[key] ?? (alias ? value[alias] : undefined)
    if (typeof v === 'string' && v.trim().length > 0) out[key] = v.trim()
  }
  copy('access_token')
  copy('signing_secret')
  copy('session_cookie')
  copy('nickname', 'name')
  copy('user_id', 'uid')
  if (!out.access_token) return undefined
  return out
}

/** Magpie plugin-auth.json 条目 → 归一化凭据（兼容 oauth 形态与 api 形态）。 */
export function credentialFromAuthEntry(entry) {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return undefined
  if (entry.type === 'api') {
    const metadata = entry.metadata && typeof entry.metadata === 'object' && !Array.isArray(entry.metadata) ? entry.metadata : {}
    return normalizeCredential({ ...metadata, access_token: entry.key ?? metadata.access_token })
  }
  // oauth：access / refresh 都是整份凭据 JSON 文本（host 的 save() 同款）
  const parsed = normalizeCredential(entry.access)
    ?? normalizeCredential(entry.refresh)
    ?? normalizeCredential(entry)
  return parsed
}

/** 凭据对象 → 存进 magpie 的 JSON 文本（字段顺序固定：access_token, signing_secret, session_cookie?, nickname?, user_id?）。 */
export function storedCredentialText(credential) {
  const stored = {}
  for (const key of ['access_token', 'signing_secret', 'session_cookie', 'nickname', 'user_id']) {
    if (typeof credential[key] === 'string' && credential[key].length > 0) stored[key] = credential[key]
  }
  return JSON.stringify(stored)
}

/**
 * DSH 的 monkeycodeSlotNamesOf：由 API Key 派生账号 id 与凭据 ref。
 * @param {string} apiKey access_token
 * @param {{id: string}} product PRODUCTS 里的一个站点
 */
export function slotNamesOf(apiKey, product) {
  const tail = apiKey.slice(-8)
  const upper = tail.toUpperCase()
  const prefix = refPrefixOf(product)
  const refName = /^[A-Z0-9_]+$/.test(upper)
    ? `${prefix}${upper}`
    : `${prefix}${upper.replace(/[^A-Z0-9_]/g, '')}_${createHash('sha256').update(apiKey).digest('hex').slice(0, 8).toUpperCase()}`
  return { id: `${product.id}-${tail.toLowerCase()}`, refName }
}

/**
 * 一条 DSH 账号 + 凭据 → Magpie plugin-auth.json 的 oauth 条目。
 * 与插件运行时 signInResult() 的输出同形。
 */
export function dshAccountToAuthEntry(entry, credential) {
  const text = storedCredentialText(credential)
  const accountId = (typeof entry.nickname === 'string' && entry.nickname.trim())
    || credential.nickname
    || (typeof entry.id === 'string' ? entry.id : '')
  const uid = credential.user_id || (typeof entry.id === 'string' ? entry.id : '')
  return {
    type: 'oauth',
    refresh: text,
    access: text,
    expires: 0,
    ...(accountId ? { accountId } : {}),
    ...(uid ? { uid } : {}),
  }
}

/** provider 在 plugin-auth.json 里的全部 key（`provider` 在前，`provider#slot` 按字典序）。 */
export function keysOfProvider(all, provider) {
  return Object.keys(all)
    .filter((k) => k === provider || k.startsWith(`${provider}#`))
    .sort((a, b) => (a === provider ? -1 : b === provider ? 1 : a < b ? -1 : a > b ? 1 : 0))
}

/** 默认的 #slot 随机后缀（与 magpie 的 freshKey 同款：6 位 base36）。 */
export function defaultSlot() {
  return Math.random().toString(36).slice(2, 8)
}

function uniqueSlotKey(existing, provider, slot) {
  for (let i = 0; i < 10000; i++) {
    const s = String(slot()).replace(/[^a-z0-9]/gi, '').toLowerCase().slice(0, 8)
    const key = `${provider}#${s.length >= 4 ? s : defaultSlot()}`
    if (!(key in existing)) return key
  }
  throw new Error('生成账号 key 失败：随机后缀连续冲突')
}

/**
 * 计算 import-dsh 的改动计划（不改入参）。
 *
 * @param {Record<string, any>} existingAll 现有 plugin-auth.json 内容
 * @param {object} payload DSH 明文备份载荷
 * @param {{products?: Set<string>, ids?: string[], slot?: () => string}} [options]
 * @returns {{next: Record<string, any>, changed: boolean, added: Array, updated: Array, skipped: Array, filtered: number}}
 */
export function planImport(existingAll, payload, options = {}) {
  const products = options.products ?? new Set(PRODUCTS.map((p) => p.id))
  const slot = options.slot ?? defaultSlot
  const idFilter = Array.isArray(options.ids) && options.ids.length > 0
    ? new Set(options.ids.map((s) => String(s).trim()).filter(Boolean))
    : undefined
  const next = structuredClone(existingAll && typeof existingAll === 'object' && !Array.isArray(existingAll) ? existingAll : {})
  const added = []
  const updated = []
  const skipped = []
  let filtered = 0

  const credentials = isPlainObject(payload.credentials) ? payload.credentials : {}
  const accounts = Array.isArray(payload.accounts) ? payload.accounts : []
  const seenTokens = new Set()

  for (const entry of accounts) {
    if (!isPlainObject(entry)) { skipped.push({ id: '', label: '（非法条目）', reason: '账号条目不是对象' }); continue }
    const product = PRODUCT_BY_DSH.get(entry.provider)
    if (!product || !products.has(product.id)) continue
    const label = (typeof entry.nickname === 'string' && entry.nickname.trim()) || (typeof entry.id === 'string' ? entry.id : '未命名账号')

    if (idFilter) {
      const ref = typeof entry.credentialRef === 'string' ? entry.credentialRef : ''
      const hit = (typeof entry.id === 'string' && idFilter.has(entry.id))
        || (ref && idFilter.has(ref))
        || (typeof entry.nickname === 'string' && idFilter.has(entry.nickname))
        || (typeof entry.id === 'string' && idFilter.has(entry.id.split('-').slice(1).join('-')))
      if (!hit) { filtered++; continue }
    }

    const ref = typeof entry.credentialRef === 'string' ? entry.credentialRef : ''
    const raw = ref.length > 0 ? credentials[ref] : undefined
    if (typeof raw !== 'string' || raw.trim().length === 0) {
      skipped.push({ id: entry.id ?? '', label, provider: product.dshProvider, reason: `备份里缺少凭据（${ref || '无 credentialRef'}）` })
      continue
    }
    let parsed
    try {
      parsed = JSON.parse(raw)
    } catch {
      skipped.push({ id: entry.id ?? '', label, provider: product.dshProvider, reason: `凭据 ${ref} 不是合法 JSON` })
      continue
    }
    const credential = normalizeCredential(parsed)
    if (!credential || typeof credential.signing_secret !== 'string' || credential.signing_secret.length === 0) {
      skipped.push({ id: entry.id ?? '', label, provider: product.dshProvider, reason: `凭据 ${ref} 缺 access_token 或 signing_secret（Magpie 插件必须有签名密钥）` })
      continue
    }
    if (seenTokens.has(`${product.dshProvider}\u0000${credential.access_token}`)) {
      skipped.push({ id: entry.id ?? '', label, provider: product.dshProvider, reason: '备份里重复的账号（access_token 与前面某条相同）' })
      continue
    }
    seenTokens.add(`${product.dshProvider}\u0000${credential.access_token}`)

    const incoming = dshAccountToAuthEntry(entry, credential)
    const provider = product.magpieProvider
    const sameTokenKey = keysOfProvider(next, provider).find((k) => {
      const existingCred = credentialFromAuthEntry(next[k])
      return existingCred && existingCred.access_token === credential.access_token
    })

    if (sameTokenKey) {
      // 同一个 access_token 已在 Magpie 里：只补缺失字段，不覆盖已有值（避免旧备份盖掉新 cookie / 新密钥）。
      const old = next[sameTokenKey]
      const oldCred = credentialFromAuthEntry(old) ?? {}
      const merged = { ...oldCred }
      const filled = []
      for (const field of ['signing_secret', 'session_cookie', 'nickname', 'user_id']) {
        if (!merged[field] && credential[field]) {
          merged[field] = credential[field]
          filled.push(field)
        }
      }
      const text = storedCredentialText(merged)
      const replacement = {
        type: 'oauth',
        refresh: text,
        access: text,
        expires: typeof old.expires === 'number' ? old.expires : 0,
        ...(old.accountId || incoming.accountId ? { accountId: old.accountId || incoming.accountId } : {}),
        ...(old.uid || incoming.uid ? { uid: old.uid || incoming.uid } : {}),
        ...Object.fromEntries(Object.entries(old).filter(([k]) => !['type', 'refresh', 'access', 'expires', 'accountId', 'uid'].includes(k))),
      }
      const metaChanged = JSON.stringify(replacement) !== JSON.stringify(old)
      if (metaChanged) {
        next[sameTokenKey] = replacement
        updated.push({ key: sameTokenKey, id: entry.id ?? '', label, provider: product.dshProvider, fields: filled.length > 0 ? filled : ['shape'] })
      } else {
        skipped.push({ key: sameTokenKey, id: entry.id ?? '', label, provider: product.dshProvider, reason: '已在 Magpie 中（access_token 相同，字段齐全）' })
      }
      continue
    }

    const key = !(provider in next) ? provider : uniqueSlotKey(next, provider, slot)
    next[key] = incoming
    added.push({ key, id: entry.id ?? '', label, provider: product.dshProvider })
  }

  return { next, changed: added.length > 0 || updated.length > 0, added, updated, skipped, filtered }
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * 读 Magpie plugin-auth.json（对象）→ 生成 DSH BackupPayload v1（纯函数）。
 *
 * @param {Record<string, any>} authAll plugin-auth.json 内容
 * @param {{products?: Set<string>, now?: number}} [options]
 * @returns {{payload: object, exported: Array, skipped: Array, warnings: string[]}}
 */
export function buildDshBackupPayload(authAll, options = {}) {
  const products = options.products ?? new Set(PRODUCTS.map((p) => p.id))
  const now = typeof options.now === 'number' ? options.now : Date.now()
  const all = isPlainObject(authAll) ? authAll : {}
  const exported = []
  const skipped = []
  const warnings = []

  const chosen = PRODUCTS.filter((p) => products.has(p.id))
  const credentials = {}
  const accounts = []
  const usedRefs = new Set()
  const usedIds = new Set()
  const seenTokens = new Set()

  for (const product of chosen) {
    for (const key of keysOfProvider(all, product.magpieProvider)) {
      const value = all[key]
      const credential = credentialFromAuthEntry(value)
      if (!credential) {
        skipped.push({ key, label: key, reason: '凭据无法解析（既不是 oauth 的 JSON 文本也不是 api 形态）' })
        continue
      }
      if (typeof credential.signing_secret !== 'string' || credential.signing_secret.length === 0) {
        warnings.push(`${key}：凭据里没有 signing_secret（导入 DSH 后网关请求会 403，需要到 DSH 重新登录补全）`)
      }
      const tokenKey = `${product.id}\u0000${credential.access_token}`
      if (seenTokens.has(tokenKey)) {
        skipped.push({ key, label: key, reason: '与前面某条账号的 access_token 相同（重复账号）' })
        continue
      }
      seenTokens.add(tokenKey)

      let { id, refName } = slotNamesOf(credential.access_token, product)
      if (usedRefs.has(refName) || usedIds.has(id)) {
        // 两把 Key 恰好同尾 8 位：给 ref / id 加 Key 的 hash 后缀，保证唯一（DSH 的 ACCOUNT_REF_RE 认这种形态）。
        const hash8 = createHash('sha256').update(credential.access_token).digest('hex').slice(0, 8)
        refName = `${refPrefixOf(product)}${credential.access_token.slice(-8).toUpperCase().replace(/[^A-Z0-9_]/g, '')}_${hash8.toUpperCase()}`
        id = `${product.id}-${credential.access_token.slice(-8).toLowerCase()}-${hash8.toLowerCase()}`
      }
      usedRefs.add(refName)
      usedIds.add(id)

      const nickname = (typeof value?.accountId === 'string' && value.accountId.trim())
        || credential.nickname
        || credential.user_id
        || key
      const raw = storedCredentialText(credential)
      credentials[refName] = raw
      accounts.push({
        id,
        provider: product.dshProvider,
        nickname,
        enabled: true,
        credentialRef: refName,
        createdAt: now,
        refreshable: false,
      })
      exported.push({ key, id, nickname, provider: product.dshProvider, ref: refName, credential })
    }
  }

  const payload = {
    format: DSH_BACKUP_FORMAT,
    version: DSH_BACKUP_VERSION,
    exportedAt: new Date(now).toISOString(),
    credentials,
    accounts,
    disabledModels: {},
    permanentLocks: {},
    loomyPermanentLocked: false,
  }
  return { payload, exported, skipped, warnings }
}

/** 密钥遮罩：`oma_…` + 末 4 位（永不输出完整密钥）。 */
export function maskKey(key) {
  if (typeof key !== 'string' || key.length === 0) return '(无)'
  const tail = key.slice(-4)
  return key.startsWith('oma_') ? `oma_…${tail}` : `…${tail}`
}
