import test from 'node:test'
import assert from 'node:assert/strict'

import { SITES } from '../src/sites.mjs'
import {
  accountsForProvider,
  isDshBackupPayload,
  signInResultsFromImportTexts,
  DSH_BACKUP_FORMAT,
} from '../src/dsh-backup.mjs'

export function makeDshBackup() {
  return {
    format: DSH_BACKUP_FORMAT,
    version: 1,
    exportedAt: '2026-12-19T06:00:00.000Z',
    credentials: {
      MONKEYCODE_ACCOUNT_ABCD1234: JSON.stringify({
        access_token: 'oma_domestic_key_1234',
        signing_secret: 'secret_domestic',
        nickname: '观猹员 0632',
        session_cookie: 'monkeycode_ai_session=dom-cookie',
      }),
      MONKEYCODEINTL_ACCOUNT_WXYZ9876: JSON.stringify({
        access_token: 'oma_intl_key_9876',
        signing_secret: 'secret_intl',
      }),
      CODEARTS_ACCOUNT_11112222: JSON.stringify({ access_token: 'ca-token' }),
    },
    accounts: [
      { id: 'monkeycode-abcd1234', provider: 'monkeycode', nickname: '观猹员 0632', enabled: true, credentialRef: 'MONKEYCODE_ACCOUNT_ABCD1234', createdAt: 1766100000000 },
      { id: 'monkeycodeintl-wxyz9876', provider: 'monkeycodeintl', nickname: 'intl-user', enabled: true, credentialRef: 'MONKEYCODEINTL_ACCOUNT_WXYZ9876', createdAt: 1766100000000 },
      { id: 'codearts-11112222', provider: 'codearts', nickname: 'hw', enabled: true, credentialRef: 'CODEARTS_ACCOUNT_11112222', createdAt: 1766100000000 },
    ],
    disabledModels: {},
    permanentLocks: {},
  }
}

test('isDshBackupPayload / accountsForProvider 只挑出本站账号', () => {
  const payload = makeDshBackup()
  assert.equal(isDshBackupPayload(payload), true)
  const { accounts, skipped } = accountsForProvider(payload, SITES.monkeycode.dshProvider)
  assert.equal(accounts.length, 1)
  assert.equal(skipped.length, 0)
  assert.equal(accounts[0].credential.access_token, 'oma_domestic_key_1234')
  assert.equal(accounts[0].credential.session_cookie, 'monkeycode_ai_session=dom-cookie')

  const intl = accountsForProvider(payload, SITES.monkeycodeintl.dshProvider)
  assert.equal(intl.accounts.length, 1)
  assert.equal(intl.accounts[0].credential.access_token, 'oma_intl_key_9876')
})

test('缺凭据的账号进 skipped，不崩', () => {
  const payload = makeDshBackup()
  payload.accounts.push({ id: 'monkeycode-deadbeef', provider: 'monkeycode', nickname: 'x', enabled: true, credentialRef: 'MONKEYCODE_ACCOUNT_DEADBEEF' })
  const { accounts, skipped } = accountsForProvider(payload, 'monkeycode')
  assert.equal(accounts.length, 1)
  assert.equal(skipped.length, 1)
  assert.match(skipped[0].reason, /缺少凭据/)
})

test('import hook：DSH 备份 → magpie 的 sign-in 结果（access/refresh 是同一份 JSON）', () => {
  const results = signInResultsFromImportTexts([JSON.stringify(makeDshBackup())], SITES.monkeycode)
  assert.equal(results.length, 1)
  const r = results[0]
  assert.equal(r.type, 'success')
  assert.equal(r.accountId, '观猹员 0632')
  assert.equal(r.uid, 'monkeycode-abcd1234')
  const stored = JSON.parse(r.access)
  assert.equal(stored.access_token, 'oma_domestic_key_1234')
  assert.equal(stored.signing_secret, 'secret_domestic')
  assert.equal(stored.session_cookie, 'monkeycode_ai_session=dom-cookie')
  assert.equal(r.refresh, r.access)
  assert.equal(r.expires, 0)
})

test('import hook：国际站只取 international 的账号', () => {
  const results = signInResultsFromImportTexts([JSON.stringify(makeDshBackup())], SITES.monkeycodeintl)
  assert.equal(results.length, 1)
  assert.equal(results[0].accountId, 'intl-user')
  assert.equal(JSON.parse(results[0].access).access_token, 'oma_intl_key_9876')
})

test('import hook：加密备份给出明确报错', () => {
  const encrypted = { format: 'dsh-codearts-auth/backup.encrypted', kdf: 'PBKDF2', ciphertext: 'AAAA', salt: 'x', iv: 'y' }
  const results = signInResultsFromImportTexts([JSON.stringify(encrypted)], SITES.monkeycode)
  assert.equal(results.length, 1)
  assert.equal(results[0].type, 'failed')
  assert.match(results[0].error, /加密备份/)
})

test('import hook：单条凭据 JSON 也能导入', () => {
  const text = JSON.stringify({ access_token: 'oma_single_key_01', signing_secret: 'single_secret' })
  const results = signInResultsFromImportTexts([text], SITES.monkeycode)
  assert.equal(results.length, 1)
  assert.equal(results[0].type, 'success')
  assert.equal(JSON.parse(results[0].access).signing_secret, 'single_secret')
})

test('import hook：坏文件 / 空内容 / 无关文件给出 failed', () => {
  assert.equal(signInResultsFromImportTexts(['{oops'], SITES.monkeycode)[0].type, 'failed')
  assert.equal(signInResultsFromImportTexts([''], SITES.monkeycode)[0].type, 'failed')
  assert.equal(signInResultsFromImportTexts([JSON.stringify({ hello: 1 })], SITES.monkeycode)[0].type, 'failed')
})
