import test from 'node:test'
import assert from 'node:assert/strict'
import { createCipheriv, pbkdf2Sync } from 'node:crypto'

import {
  encryptBackup,
  decryptBackup,
  parseBackupText,
  assertBackupPayload,
  isEncryptedBackup,
  iterationCountOf,
  BackupFormatError,
  PassphraseRequiredError,
  DSH_BACKUP_ENCRYPTED,
  KDF_ITERATIONS,
} from '../src/dsh-backup.mjs'

const sample = {
  format: 'dsh-codearts-auth/backup',
  version: 1,
  exportedAt: '2026-12-19T06:00:00.000Z',
  credentials: {
    MONKEYCODE_ACCOUNT_KEY_9999: '{"access_token":"oma_imported_key_9999","signing_secret":"s"}',
  },
  accounts: [
    { id: 'monkeycode-key_9999', provider: 'monkeycode', nickname: '观猹员 9999', enabled: true, credentialRef: 'MONKEYCODE_ACCOUNT_KEY_9999', createdAt: 1766100000000, refreshable: false },
  ],
  disabledModels: {},
  permanentLocks: {},
  loomyPermanentLocked: false,
}

test('encryptBackup 产出 DSH 加密壳的形状（KDF/迭代/长度）', async () => {
  const container = await encryptBackup(sample, 'p@ss word')
  assert.equal(container.format, DSH_BACKUP_ENCRYPTED)
  assert.equal(container.kdf, 'PBKDF2')
  assert.equal(container.hash, 'SHA-256')
  assert.equal(container.iterations, KDF_ITERATIONS)
  assert.equal(Buffer.from(container.salt, 'base64').length, 16)
  assert.equal(Buffer.from(container.iv, 'base64').length, 12)
  const ctBytes = Buffer.from(container.ciphertext, 'base64').length
  const plainBytes = Buffer.byteLength(JSON.stringify(sample), 'utf8')
  assert.equal(ctBytes, plainBytes + 16) // AES-GCM 密文 + 16 字节 tag（WebCrypto 拼在尾部）
  assert.equal(isEncryptedBackup(container), true)
  assert.equal(iterationCountOf(container), 310000)
})

test('encryptBackup → decryptBackup 往返一致（含中文与特殊字符）', async () => {
  const payload = structuredClone(sample)
  payload.accounts[0].nickname = '观猹员 9999 🎉 "quoted"'
  const container = await encryptBackup(payload, '口令 with space & 符号')
  const out = await decryptBackup(container, '口令 with space & 符号')
  assert.deepEqual(out, payload)
})

test('与 DSH 前端（WebCrypto）同算法：能解开用 node:crypto 独立算出的固定向量', async () => {
  // 用 node:crypto 的 createCipheriv 独立实现同一容器：PBKDF2-SHA256 → AES-256-GCM，密文后拼 16 字节 tag
  const salt = Buffer.alloc(16, 7)
  const iv = Buffer.alloc(12, 9)
  const iterations = 1000
  const key = pbkdf2Sync('vector-pass', salt, iterations, 32, 'sha256')
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  const ct = Buffer.concat([cipher.update(JSON.stringify(sample), 'utf8'), cipher.final()])
  const tag = cipher.getAuthTag()
  const container = {
    format: DSH_BACKUP_ENCRYPTED,
    kdf: 'PBKDF2',
    hash: 'SHA-256',
    iterations,
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    ciphertext: Buffer.concat([ct, tag]).toString('base64'),
  }
  const out = await decryptBackup(container, 'vector-pass')
  assert.deepEqual(out, sample)
})

test('口令错误 / 密文被改动 → 解密失败（AES-GCM 校验）', async () => {
  const container = await encryptBackup(sample, 'right-pass', { iterations: 1000 })
  await assert.rejects(() => decryptBackup(container, 'wrong-pass'), /解密失败/)
  const bytes = Buffer.from(container.ciphertext, 'base64')
  bytes[0] ^= 0x01
  await assert.rejects(() => decryptBackup({ ...container, ciphertext: bytes.toString('base64') }, 'right-pass'), /解密失败/)
})

test('decryptBackup 参数校验：非加密壳 / 空口令', async () => {
  await assert.rejects(() => decryptBackup(sample, 'x'), BackupFormatError)
  const container = await encryptBackup(sample, 'x', { iterations: 1000 })
  await assert.rejects(() => decryptBackup(container, ''), PassphraseRequiredError)
})

test('parseBackupText 自动识别明文 / 加密，并按需索要口令', async () => {
  const plain = await parseBackupText(JSON.stringify(sample), undefined)
  assert.equal(plain.encrypted, false)
  assert.deepEqual(plain.payload, sample)

  const container = await encryptBackup(sample, 'pw', { iterations: 1000 })
  await assert.rejects(() => parseBackupText(JSON.stringify(container), undefined), PassphraseRequiredError)
  const enc = await parseBackupText(JSON.stringify(container), 'pw')
  assert.equal(enc.encrypted, true)
  assert.deepEqual(enc.payload, sample)

  await assert.rejects(() => parseBackupText('', undefined), BackupFormatError)
  await assert.rejects(() => parseBackupText('not json', undefined), BackupFormatError)
  await assert.rejects(() => parseBackupText('[]', undefined), BackupFormatError)
})

test('assertBackupPayload 与 DSH 同规则：坏格式 / 坏版本 / null 条目 / 数组 permanentLocks 全拒', () => {
  assert.doesNotThrow(() => assertBackupPayload(sample))
  const noLocks = structuredClone(sample)
  delete noLocks.permanentLocks
  delete noLocks.loomyPermanentLocked
  assert.doesNotThrow(() => assertBackupPayload(noLocks))

  const cases = [
    [null, /不是对象/],
    [[], /不是对象/],
    [{ ...sample, format: 'x' }, /不是 dsh-codearts-auth\/backup/],
    [{ ...sample, version: 2 }, /不支持的备份版本/],
    [{ ...sample, exportedAt: 1 }, /exportedAt/],
    [{ ...sample, credentials: [] }, /credentials/],
    [{ ...sample, accounts: {} }, /accounts 字段无效/],
    [{ ...sample, accounts: [null] }, /非法条目/],
    [{ ...sample, accounts: [[]] }, /非法条目/],
    [{ ...sample, disabledModels: null }, /disabledModels/],
    [{ ...sample, permanentLocks: [] }, /permanentLocks/],
  ]
  for (const [value, re] of cases) {
    assert.throws(() => assertBackupPayload(value), (e) => e instanceof BackupFormatError && re.test(e.message), `应拒绝：${JSON.stringify(value)?.slice(0, 60)}`)
  }
})
