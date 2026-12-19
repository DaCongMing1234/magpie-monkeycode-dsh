// DSH（dsh-providers-hub / Jet Hub）账号备份的格式校验与加解密。
//
// 明文载荷（format: 'dsh-codearts-auth/backup', version: 1）：
//   { format, version, exportedAt, credentials: { [ref]: "<凭据 JSON 原文>" },
//     accounts: ProviderAccountEntry[], disabledModels, permanentLocks?, loomyPermanentLocked? }
//
// 加密壳（format: 'dsh-codearts-auth/backup.encrypted'）：
//   { format, kdf: 'PBKDF2', hash: 'SHA-256', iterations: 310000,
//     salt: base64(16B), iv: base64(12B), ciphertext: base64(AES-256-GCM 密文||tag) }
//
// 算法与 DSH 前端 plugin-src/client/backup-crypto.js 逐字节一致（WebCrypto）：
// PBKDF2-SHA256(口令, salt, iterations) → AES-GCM 256；salt 16B、iv 12B。

import { webcrypto } from 'node:crypto'

export const DSH_BACKUP_FORMAT = 'dsh-codearts-auth/backup'
export const DSH_BACKUP_ENCRYPTED = 'dsh-codearts-auth/backup.encrypted'
export const DSH_BACKUP_VERSION = 1
export const KDF_ITERATIONS = 310000
export const SALT_BYTES = 16
export const IV_BYTES = 12

const subtle = globalThis.crypto?.subtle ?? webcrypto.subtle

/** 备份文件格式不合法。 */
export class BackupFormatError extends Error {
  constructor(message) {
    super(message)
    this.name = 'BackupFormatError'
  }
}

/** 加密备份但没给口令。 */
export class PassphraseRequiredError extends Error {
  constructor(message = '这是加密备份（backup.encrypted），需要口令：请加 --pass <口令> 或设置环境变量 DSH_BACKUP_PASSPHRASE') {
    super(message)
    this.name = 'PassphraseRequiredError'
  }
}

/** 是否是 DSH 的加密备份壳（与 DSH isEncryptedBackup 同判据）。 */
export function isEncryptedBackup(value) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value)
    && typeof value.kdf === 'string' && typeof value.ciphertext === 'string')
}

/** 是否是明文备份载荷（只看 format）。 */
export function isBackupPayload(value) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value) && value.format === DSH_BACKUP_FORMAT)
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * 与 DSH `assertBackupPayload` 同一套规则（消息文案也保持一致）。
 * 校验在前、写入在后 —— 不合法就抛 BackupFormatError。
 */
export function assertBackupPayload(value) {
  if (!isPlainObject(value)) throw new BackupFormatError('备份内容不是对象')
  if (value.format !== DSH_BACKUP_FORMAT) {
    throw new BackupFormatError(`不是 ${DSH_BACKUP_FORMAT} 备份文件（format=${String(value.format)}）`)
  }
  if (value.version !== DSH_BACKUP_VERSION) {
    throw new BackupFormatError(`不支持的备份版本：${String(value.version)}（当前支持 v${DSH_BACKUP_VERSION}）`)
  }
  if (typeof value.exportedAt !== 'string') throw new BackupFormatError('备份缺少 exportedAt 字段')
  if (!isPlainObject(value.credentials)) throw new BackupFormatError('备份 credentials 字段无效')
  if (!Array.isArray(value.accounts)) throw new BackupFormatError('备份 accounts 字段无效')
  if (value.accounts.some((entry) => entry === null || Array.isArray(entry))) {
    throw new BackupFormatError('备份 accounts 含非法条目（不能是 null 或数组）')
  }
  if (!isPlainObject(value.disabledModels)) throw new BackupFormatError('备份 disabledModels 字段无效')
  if (value.permanentLocks !== undefined && (typeof value.permanentLocks !== 'object' || value.permanentLocks === null || Array.isArray(value.permanentLocks))) {
    throw new BackupFormatError('备份 permanentLocks 字段无效')
  }
}

function toBase64(bytes) {
  return Buffer.from(bytes).toString('base64')
}

function fromBase64(text) {
  if (typeof text !== 'string' || text.length === 0) throw new BackupFormatError('加密备份缺少 base64 字段（salt / iv / ciphertext）')
  return new Uint8Array(Buffer.from(text, 'base64'))
}

async function deriveKey(passphrase, salt, iterations, usage) {
  const material = await subtle.importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey'])
  return subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  )
}

/**
 * 按 DSH 加密壳加密一份明文备份载荷。
 * @param {object} payload 明文 BackupPayload
 * @param {string} passphrase 口令（非空）
 * @param {{iterations?: number, salt?: Uint8Array, iv?: Uint8Array}} [options] 测试可固定 salt/iv
 */
export async function encryptBackup(payload, passphrase, options = {}) {
  if (typeof passphrase !== 'string' || passphrase.length === 0) throw new Error('加密口令不能为空')
  const iterations = Number.isSafeInteger(options.iterations) && options.iterations > 0 ? options.iterations : KDF_ITERATIONS
  const salt = options.salt ?? webcrypto.getRandomValues(new Uint8Array(SALT_BYTES))
  const iv = options.iv ?? webcrypto.getRandomValues(new Uint8Array(IV_BYTES))
  if (salt.length !== SALT_BYTES) throw new Error(`salt 必须 ${SALT_BYTES} 字节`)
  if (iv.length !== IV_BYTES) throw new Error(`iv 必须 ${IV_BYTES} 字节`)
  const key = await deriveKey(passphrase, salt, iterations, 'encrypt')
  const plaintext = new TextEncoder().encode(JSON.stringify(payload))
  const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext)
  return {
    format: DSH_BACKUP_ENCRYPTED,
    kdf: 'PBKDF2',
    hash: 'SHA-256',
    iterations,
    salt: toBase64(salt),
    iv: toBase64(iv),
    ciphertext: toBase64(new Uint8Array(ciphertext)),
  }
}

/**
 * 解密 DSH 加密备份壳，返回解析后的明文载荷（未做 assertBackupPayload，调用方自行校验）。
 * 口令不对 / 数据被篡改 → AES-GCM 认证失败，抛可读错误。
 */
export async function decryptBackup(container, passphrase) {
  if (!isEncryptedBackup(container)) throw new BackupFormatError('不是 DSH 加密备份文件（缺 kdf / ciphertext）')
  if (typeof passphrase !== 'string' || passphrase.length === 0) throw new PassphraseRequiredError()
  const salt = fromBase64(container.salt)
  const iv = fromBase64(container.iv)
  const ciphertext = fromBase64(container.ciphertext)
  const iterations = Number.isSafeInteger(container.iterations) && container.iterations > 0 ? container.iterations : KDF_ITERATIONS
  const key = await deriveKey(passphrase, salt, iterations, 'decrypt')
  let plaintext
  try {
    plaintext = await subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext)
  } catch {
    throw new Error('解密失败：口令不对，或文件被改动过（AES-GCM 校验不通过）')
  }
  try {
    return JSON.parse(new TextDecoder().decode(plaintext))
  } catch {
    throw new BackupFormatError('解密结果不是合法的 JSON')
  }
}

/**
 * 解析一份备份文件文本：自动识别明文 / 加密壳，校验后返回 { payload, encrypted }。
 * @param {string} text 文件内容
 * @param {string|undefined} passphrase 加密备份用的口令
 */
export async function parseBackupText(text, passphrase) {
  if (typeof text !== 'string' || text.trim().length === 0) throw new BackupFormatError('备份文件是空的')
  let parsed
  try {
    parsed = JSON.parse(text)
  } catch {
    throw new BackupFormatError('备份文件不是合法的 JSON')
  }
  if (isEncryptedBackup(parsed)) {
    if (typeof passphrase !== 'string' || passphrase.length === 0) throw new PassphraseRequiredError()
    const payload = await decryptBackup(parsed, passphrase)
    assertBackupPayload(payload)
    return { payload, encrypted: true }
  }
  assertBackupPayload(parsed)
  return { payload: parsed, encrypted: false }
}

/** 取加密壳里的迭代次数（给「耗时提示」用）。 */
export function iterationCountOf(container) {
  return isEncryptedBackup(container) && Number.isSafeInteger(container.iterations) && container.iterations > 0
    ? container.iterations
    : KDF_ITERATIONS
}
