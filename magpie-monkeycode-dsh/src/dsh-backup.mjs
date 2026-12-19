// DSH（dsh-providers-hub / Jet Hub）账号备份的读取 —— 供 magpie 插件的「从文件导入账号」用。
//
// DSH 明文备份载荷（format: 'dsh-codearts-auth/backup', version: 1）：
// {
//   format, version, exportedAt,
//   credentials: { [ref]: "<凭据 JSON 原文>" },
//   accounts: [{ id, provider, nickname, enabled, credentialRef, createdAt, ... }],
//   disabledModels, permanentLocks?, loomyPermanentLocked?
// }
// 加密壳（'dsh-codearts-auth/backup.encrypted'）需要口令，插件里无法提问 → 明确报错，
// 让用户改用明文导出或使用 dsh-magpie-bridge 工具解密/导入。

import { normalizeCredential } from './signing.mjs'

export const DSH_BACKUP_FORMAT = 'dsh-codearts-auth/backup'
export const DSH_BACKUP_ENCRYPTED = 'dsh-codearts-auth/backup.encrypted'
export const DSH_BACKUP_VERSION = 1

/** 是否是 DSH 的加密备份壳。 */
export function isEncryptedBackup(value) {
  return Boolean(value && typeof value === 'object' && typeof value.ciphertext === 'string' && typeof value.kdf === 'string')
}

/** 是否是 DSH 的明文备份载荷。 */
export function isDshBackupPayload(value) {
  return Boolean(value && typeof value === 'object' && value.format === DSH_BACKUP_FORMAT)
}

/**
 * 从 DSH 备份载荷里取出「属于某个 DSH provider」的账号（凭据已解析、已归一并校验）。
 * @returns {{ accounts: Array<{entry: object, credential: object}>, skipped: Array<{entry: object, reason: string}> }}
 */
export function accountsForProvider(payload, dshProvider) {
  const accounts = []
  const skipped = []
  if (!isDshBackupPayload(payload)) return { accounts, skipped }
  const list = Array.isArray(payload.accounts) ? payload.accounts : []
  const credentials = payload.credentials && typeof payload.credentials === 'object' ? payload.credentials : {}
  for (const entry of list) {
    if (!entry || typeof entry !== 'object' || entry.provider !== dshProvider) continue
    const ref = typeof entry.credentialRef === 'string' ? entry.credentialRef : ''
    const raw = ref.length > 0 ? credentials[ref] : undefined
    if (typeof raw !== 'string' || raw.trim().length === 0) {
      skipped.push({ entry, reason: `备份里缺少凭据（${ref || '无 credentialRef'}）` })
      continue
    }
    let parsed
    try {
      parsed = JSON.parse(raw)
    } catch {
      skipped.push({ entry, reason: `凭据 ${ref} 不是合法 JSON` })
      continue
    }
    const credential = normalizeCredential(parsed)
    if (!credential || typeof credential.access_token !== 'string' || typeof credential.signing_secret !== 'string') {
      skipped.push({ entry, reason: `凭据 ${ref} 缺少 access_token 或 signing_secret` })
      continue
    }
    accounts.push({ entry, credential })
  }
  return { accounts, skipped }
}

/**
 * 把一条 DSH 账号 + 凭据转成 magpie 的「登录成功」结果（存成 oauth 形态的 JSON，见 credential.mjs 说明）。
 */
export function credentialToSignIn(credential, { accountId, uid } = {}) {
  const stored = {
    access_token: credential.access_token,
    signing_secret: credential.signing_secret,
    ...(typeof credential.session_cookie === 'string' && credential.session_cookie.length > 0 ? { session_cookie: credential.session_cookie } : {}),
    ...(typeof credential.nickname === 'string' && credential.nickname.length > 0 ? { nickname: credential.nickname } : {}),
    ...(typeof credential.user_id === 'string' && credential.user_id.length > 0 ? { user_id: credential.user_id } : {}),
  }
  const text = JSON.stringify(stored)
  return {
    type: 'success',
    access: text,
    refresh: text,
    expires: 0,
    ...(typeof accountId === 'string' && accountId.length > 0 ? { accountId } : {}),
    ...(typeof uid === 'string' && uid.length > 0 ? { uid } : {}),
  }
}

/**
 * magpie 的 auth.import(texts, {signal})：逐个文件文本尝试当 DSH 备份（或单条凭据 JSON）解析。
 * 返回 sign-in 结果数组 —— 成功的成功、失败的原样报错，不中断别的文件。
 */
export function signInResultsFromImportTexts(texts, site) {
  const results = []
  const list = Array.isArray(texts) ? texts : []
  if (list.length === 0) return [{ type: 'failed', error: '没有读到文件内容' }]
  for (const text of list) {
    if (typeof text !== 'string' || text.trim().length === 0) {
      results.push({ type: 'failed', error: '文件是空的' })
      continue
    }
    let parsed
    try {
      parsed = JSON.parse(text)
    } catch {
      results.push({ type: 'failed', error: '不是合法的 JSON 文件' })
      continue
    }
    if (isEncryptedBackup(parsed)) {
      results.push({
        type: 'failed',
        error: '这是 DSH 的加密备份（backup.encrypted）：插件拿不到口令。请改用明文备份导入，或用 dsh-magpie-bridge 工具解密后再导入。',
      })
      continue
    }
    if (isDshBackupPayload(parsed)) {
      const { accounts, skipped } = accountsForProvider(parsed, site.dshProvider)
      for (const { entry, credential } of accounts) {
        const accountId = (typeof entry.nickname === 'string' && entry.nickname.trim())
          || credential.nickname
          || (typeof entry.id === 'string' ? entry.id : '')
        const uid = credential.user_id || (typeof entry.id === 'string' ? entry.id : '')
        results.push(credentialToSignIn(credential, { accountId, uid }))
      }
      for (const { entry, reason } of skipped) {
        results.push({ type: 'failed', error: `${entry.nickname || entry.id || '未命名账号'}：${reason}`, accountId: entry.nickname || entry.id || '' })
      }
      if (accounts.length === 0 && skipped.length === 0) {
        results.push({ type: 'failed', error: `备份里没有 ${site.dshProvider} 的账号` })
      }
      continue
    }
    // 单条凭据 JSON（{"access_token":"…","signing_secret":"…"}）
    const credential = normalizeCredential(parsed)
    if (credential && typeof credential.access_token === 'string' && typeof credential.signing_secret === 'string') {
      const accountId = credential.nickname || credential.user_id || ''
      results.push(credentialToSignIn(credential, { accountId, uid: credential.user_id || '' }))
      continue
    }
    results.push({ type: 'failed', error: '认不出这个文件：既不是 DSH 备份（dsh-codearts-auth/backup），也不是 MonkeyCode 凭据 JSON' })
  }
  return results
}
