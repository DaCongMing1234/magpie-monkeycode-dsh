import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'

import {
  PRODUCTS,
  PRODUCT_BY_DSH,
  refPrefixOf,
  parseProvidersFilter,
  normalizeCredential,
  credentialFromAuthEntry,
  storedCredentialText,
  slotNamesOf,
  dshAccountToAuthEntry,
  keysOfProvider,
  planImport,
  buildDshBackupPayload,
  maskKey,
} from '../src/map.mjs'
import { assertBackupPayload } from '../src/dsh-backup.mjs'

const [CN, INTL] = PRODUCTS

function fixture() {
  return {
    format: 'dsh-codearts-auth/backup',
    version: 1,
    exportedAt: '2026-12-19T06:00:00.000Z',
    credentials: {
      MONKEYCODE_ACCOUNT_ZZZ99999: JSON.stringify({
        access_token: 'oma_imported_key_9999',
        signing_secret: 'secret_imported_9999',
        nickname: '观猹员 9999',
        session_cookie: 'monkeycode_ai_session=imp-cookie',
      }),
      MONKEYCODEINTL_ACCOUNT_AAA11111: JSON.stringify({
        access_token: 'oma_intl_key_1111',
        signing_secret: 'secret_intl_1111',
        nickname: 'intl-user',
      }),
    },
    accounts: [
      { id: 'monkeycode-zzz99999', provider: 'monkeycode', nickname: '观猹员 9999', enabled: true, credentialRef: 'MONKEYCODE_ACCOUNT_ZZZ99999', createdAt: 1766100000000 },
      { id: 'monkeycodeintl-aaa11111', provider: 'monkeycodeintl', nickname: 'intl-user', enabled: true, credentialRef: 'MONKEYCODEINTL_ACCOUNT_AAA11111', createdAt: 1766100000000 },
    ],
    disabledModels: {},
  }
}

test('slotNamesOf 与 DSH monkeycodeSlotNamesOf 的派生规则一致', () => {
  assert.deepEqual(slotNamesOf('oma_imported_key_9999', CN), { id: 'monkeycode-key_9999', refName: 'MONKEYCODE_ACCOUNT_KEY_9999' })
  assert.deepEqual(slotNamesOf('oma_intl_key_1111', INTL), { id: 'monkeycodeintl-key_1111', refName: 'MONKEYCODEINTL_ACCOUNT_KEY_1111' })
  assert.deepEqual(slotNamesOf('oma_ABCDEFGH_12345678', CN), { id: 'monkeycode-12345678', refName: 'MONKEYCODE_ACCOUNT_12345678' })
  // 尾段合法但含下划线：直接走合法分支（不追加 hash）
  assert.deepEqual(slotNamesOf('oma_xxxxxxxxab_cd_12', CN), { id: 'monkeycode-ab_cd_12', refName: 'MONKEYCODE_ACCOUNT_AB_CD_12' })

  // 尾段含非法字符（'-'）：剔掉后追加 sha256(key) 前 8 位大写
  const hash1 = createHash('sha256').update('oma_X-ab-cd123').digest('hex').slice(0, 8).toUpperCase()
  assert.equal(hash1, '70B7F74D')
  assert.deepEqual(slotNamesOf('oma_X-ab-cd123', CN), { id: 'monkeycode-ab-cd123', refName: 'MONKEYCODE_ACCOUNT_ABCD123_70B7F74D' })

  // 尾段全是非法字符：剥完为空 → 形如 PREFIX__HASH（DSH 的 ACCOUNT_REF_RE 第三条分支认这种形态）
  const hash2 = createHash('sha256').update('oma_key_--------').digest('hex').slice(0, 8).toUpperCase()
  assert.equal(hash2, '8EA3C8ED')
  const weird = slotNamesOf('oma_key_--------', INTL)
  assert.equal(weird.refName, 'MONKEYCODEINTL_ACCOUNT__8EA3C8ED')
  assert.match(weird.refName, /^MONKEYCODEINTL_ACCOUNT_([0-9A-Za-z_]{6,}|[0-9A-Za-z]*_[0-9A-Fa-f]{8})$/)
})

test('parseProvidersFilter 接受 DSH / Magpie 两种 id，拒绝未知值', () => {
  assert.deepEqual([...parseProvidersFilter('monkeycode')], ['monkeycode'])
  assert.deepEqual([...parseProvidersFilter('monkeycodeintl,monkeycode-dsh')], ['monkeycodeintl', 'monkeycode'])
  assert.deepEqual([...parseProvidersFilter('')], ['monkeycode', 'monkeycodeintl'])
  assert.deepEqual([...parseProvidersFilter(undefined)], ['monkeycode', 'monkeycodeintl'])
  assert.throws(() => parseProvidersFilter('cline'), /不认识的 provider/)
})

test('normalizeCredential / storedCredentialText：字段名与 DSH MonkeycodeCredential 对齐', () => {
  assert.deepEqual(normalizeCredential('{"access_token":" oma_1 ","signing_secret":"s","uid":"u1","name":"昵称"}'), {
    access_token: 'oma_1', signing_secret: 's', user_id: 'u1', nickname: '昵称',
  })
  assert.equal(normalizeCredential({ signing_secret: 's' }), undefined)
  assert.equal(normalizeCredential('not json'), undefined)
  assert.equal(storedCredentialText({ access_token: 'a', signing_secret: 's', session_cookie: '', nickname: 'n', user_id: '' }),
    '{"access_token":"a","signing_secret":"s","nickname":"n"}')
})

test('dshAccountToAuthEntry：oauth 形态，access/refresh 同文本，accountId/uid 顶层', () => {
  const entry = { id: 'monkeycode-zzz99999', nickname: '观猹员 9999' }
  const credential = { access_token: 'oma_x', signing_secret: 's', session_cookie: 'c', nickname: 'other', user_id: 'u1' }
  const value = dshAccountToAuthEntry(entry, credential)
  assert.equal(value.type, 'oauth')
  assert.equal(value.expires, 0)
  assert.equal(value.access, value.refresh)
  assert.equal(value.accountId, '观猹员 9999')
  assert.equal(value.uid, 'u1')
  assert.deepEqual(JSON.parse(value.access), { access_token: 'oma_x', signing_secret: 's', session_cookie: 'c', nickname: 'other', user_id: 'u1' })
  // 没有 nickname / user_id 时退回 entry.id
  const bare = dshAccountToAuthEntry(entry, { access_token: 'oma_x', signing_secret: 's' })
  assert.equal(bare.accountId, '观猹员 9999')
  assert.equal(bare.uid, 'monkeycode-zzz99999')
})

test('credentialFromAuthEntry：oauth 与 api 两种形态都能读', () => {
  const oauth = dshAccountToAuthEntry({ id: 'monkeycode-1', nickname: 'n' }, { access_token: 'oma_a', signing_secret: 's' })
  assert.deepEqual(credentialFromAuthEntry(oauth), { access_token: 'oma_a', signing_secret: 's' })
  const api = { type: 'api', key: 'oma_b', metadata: { signing_secret: 's2', session_cookie: 'monkeycode_ai_session=x' } }
  assert.deepEqual(credentialFromAuthEntry(api), { access_token: 'oma_b', signing_secret: 's2', session_cookie: 'monkeycode_ai_session=x' })
  assert.equal(credentialFromAuthEntry({ type: 'oauth', access: 'garbage' }), undefined)
  assert.equal(credentialFromAuthEntry(null), undefined)
})

test('planImport：写入两个 provider 的条目，保留其他插件条目，形状与插件运行时一致', () => {
  const existing = {
    'other-plugin': { type: 'api', key: 'k' },
    'monkeycode-other': { type: 'oauth', access: '{}' },
  }
  const plan = planImport(existing, fixture())
  assert.equal(plan.changed, true)
  assert.equal(plan.added.length, 2)
  assert.equal(plan.updated.length, 0)
  assert.equal(plan.skipped.length, 0)
  assert.deepEqual(plan.next['other-plugin'], { type: 'api', key: 'k' })
  assert.deepEqual(plan.next['monkeycode-other'], { type: 'oauth', access: '{}' })

  assert.deepEqual(Object.keys(plan.next), ['other-plugin', 'monkeycode-other', 'monkeycode-dsh', 'monkeycode-dsh-intl'])
  const cn = plan.next['monkeycode-dsh']
  assert.equal(cn.type, 'oauth')
  assert.equal(cn.refresh, cn.access)
  assert.equal(cn.expires, 0)
  assert.equal(cn.accountId, '观猹员 9999')
  assert.equal(cn.uid, 'monkeycode-zzz99999')
  assert.deepEqual(JSON.parse(cn.access), {
    access_token: 'oma_imported_key_9999',
    signing_secret: 'secret_imported_9999',
    session_cookie: 'monkeycode_ai_session=imp-cookie',
    nickname: '观猹员 9999',
  })
  const intl = plan.next['monkeycode-dsh-intl']
  assert.equal(intl.accountId, 'intl-user')
  assert.equal(intl.uid, 'monkeycodeintl-aaa11111')
  // 原对象没被改
  assert.equal('monkeycode-dsh' in existing, false)
})

test('planImport 幂等：同一份备份再导一次不产生改动', () => {
  const first = planImport({}, fixture())
  const second = planImport(first.next, fixture())
  assert.equal(second.changed, false)
  assert.equal(second.added.length, 0)
  assert.equal(second.skipped.length, 2)
  assert.deepEqual(second.next, first.next)
})

test('planImport 同 access_token：只补缺失字段（如后来补了 session_cookie），不覆盖已有值', () => {
  const before = { 'monkeycode-dsh': dshAccountToAuthEntry({ id: 'monkeycode-1', nickname: '观猹员 9999' }, { access_token: 'oma_imported_key_9999', signing_secret: 'old-secret' }) }
  const payload = fixture()
  // 备份里带了 cookie 而 Magpie 里没有 → 补上 cookie；signing_secret 保留已有的 old-secret
  const plan = planImport(before, payload)
  assert.equal(plan.changed, true)
  assert.equal(plan.updated.length, 1)
  assert.deepEqual(plan.updated[0].fields, ['session_cookie', 'nickname'])
  assert.equal(plan.updated[0].key, 'monkeycode-dsh')
  const cred = credentialFromAuthEntry(plan.next['monkeycode-dsh'])
  assert.equal(cred.signing_secret, 'old-secret')
  assert.equal(cred.session_cookie, 'monkeycode_ai_session=imp-cookie')
  assert.equal(cred.nickname, '观猹员 9999')
})

test('planImport 同 provider 第二个账号落到 provider#slot（slot 可注入以便测试）', () => {
  const existing = { 'monkeycode-dsh': dshAccountToAuthEntry({ id: 'monkeycode-1', nickname: 'A' }, { access_token: 'oma_first_key_0000', signing_secret: 's1' }) }
  const payload = {
    format: 'dsh-codearts-auth/backup', version: 1, exportedAt: '2026-12-19T06:00:00.000Z',
    credentials: { MONKEYCODE_ACCOUNT_KEY_2222: JSON.stringify({ access_token: 'oma_second_key_2222', signing_secret: 's2' }) },
    accounts: [{ id: 'monkeycode-2222', provider: 'monkeycode', nickname: 'B', enabled: true, credentialRef: 'MONKEYCODE_ACCOUNT_KEY_2222', createdAt: 1 }],
    disabledModels: {},
  }
  const plan = planImport(existing, payload, { slot: () => 'abc123' })
  assert.deepEqual(plan.added.map((a) => a.key), ['monkeycode-dsh#abc123'])
  assert.equal(plan.next['monkeycode-dsh#abc123'].accountId, 'B')
  // 同一份备份再导：同一 token 已被认出 → 去重跳过，不会再加一条
  const plan2 = planImport(plan.next, payload, { slot: () => 'abc123' })
  assert.equal(plan2.changed, false)
})

test('planImport 撞 key 时换槽位', () => {
  const existing = {
    'monkeycode-dsh': dshAccountToAuthEntry({ id: 'monkeycode-1', nickname: 'A' }, { access_token: 'oma_first_key_0000', signing_secret: 's1' }),
    'monkeycode-dsh#abc123': dshAccountToAuthEntry({ id: 'monkeycode-2', nickname: 'B' }, { access_token: 'oma_second_key_2222', signing_secret: 's2' }),
  }
  const payload = {
    format: 'dsh-codearts-auth/backup', version: 1, exportedAt: 'x',
    credentials: { MONKEYCODE_ACCOUNT_KEY_3333: JSON.stringify({ access_token: 'oma_third_key_3333', signing_secret: 's3' }) },
    accounts: [{ id: 'monkeycode-3333', provider: 'monkeycode', nickname: 'C', enabled: true, credentialRef: 'MONKEYCODE_ACCOUNT_KEY_3333', createdAt: 1 }],
    disabledModels: {},
  }
  const slots = ['abc123', 'xyz789']
  let i = 0
  const plan = planImport(existing, payload, { slot: () => slots[i++] })
  assert.equal(plan.added[0].key, 'monkeycode-dsh#xyz789')
})

test('planImport：--providers / --ids 过滤，坏凭据与重复账号跳过并说明原因', () => {
  const intlOnly = planImport({}, fixture(), { products: parseProvidersFilter('monkeycodeintl') })
  assert.deepEqual(Object.keys(intlOnly.next), ['monkeycode-dsh-intl'])

  const byId = planImport({}, fixture(), { ids: ['monkeycode-zzz99999'] })
  assert.deepEqual(Object.keys(byId.next), ['monkeycode-dsh'])
  assert.equal(byId.filtered, 1)

  const payload = fixture()
  payload.credentials.MONKEYCODE_ACCOUNT_NOSECRET = JSON.stringify({ access_token: 'oma_no_secret_7777' })
  payload.accounts.push(
    { id: 'monkeycode-nosecret', provider: 'monkeycode', nickname: '缺密钥', enabled: true, credentialRef: 'MONKEYCODE_ACCOUNT_NOSECRET', createdAt: 1 },
    { id: 'monkeycode-missing', provider: 'monkeycode', nickname: '缺凭据', enabled: true, credentialRef: 'MONKEYCODE_ACCOUNT_MISSING', createdAt: 1 },
    { id: 'monkeycode-dup', provider: 'monkeycode', nickname: '重复', enabled: true, credentialRef: 'MONKEYCODE_ACCOUNT_ZZZ99999', createdAt: 1 },
    null,
  )
  const plan = planImport({}, payload)
  assert.equal(plan.added.length, 2)
  const reasons = plan.skipped.map((s) => s.reason).join('\n')
  assert.match(reasons, /缺 access_token 或 signing_secret/)
  assert.match(reasons, /备份里缺少凭据/)
  assert.match(reasons, /重复的账号/)
  assert.match(reasons, /不是对象/)
})

test('buildDshBackupPayload：Magpie 条目 → DSH BackupPayload v1（通过 DSH 校验，字段齐全）', () => {
  const imported = planImport({ 'other-plugin': { type: 'api', key: 'k' } }, fixture()).next
  const now = 1766200000000
  const { payload, exported, skipped, warnings } = buildDshBackupPayload(imported, { now })
  assert.doesNotThrow(() => assertBackupPayload(payload))
  assert.deepEqual(skipped, [])
  assert.deepEqual(warnings, [])
  assert.equal(exported.length, 2)
  assert.equal(payload.format, 'dsh-codearts-auth/backup')
  assert.equal(payload.version, 1)
  assert.equal(payload.exportedAt, new Date(now).toISOString())
  assert.deepEqual(payload.disabledModels, {})
  assert.deepEqual(payload.permanentLocks, {})
  assert.equal(payload.loomyPermanentLocked, false)
  assert.equal('other-plugin' in payload.credentials, false)

  const cn = payload.accounts.find((a) => a.provider === 'monkeycode')
  assert.equal(cn.id, 'monkeycode-key_9999')
  assert.equal(cn.credentialRef, 'MONKEYCODE_ACCOUNT_KEY_9999')
  assert.equal(cn.nickname, '观猹员 9999')
  assert.equal(cn.enabled, true)
  assert.equal(cn.refreshable, false)
  assert.equal(cn.createdAt, now)
  assert.match(cn.credentialRef, /^MONKEYCODE_ACCOUNT_[0-9A-Za-z_]{6,}$/)
  const cnCred = JSON.parse(payload.credentials[cn.credentialRef])
  assert.deepEqual(cnCred, {
    access_token: 'oma_imported_key_9999',
    signing_secret: 'secret_imported_9999',
    session_cookie: 'monkeycode_ai_session=imp-cookie',
    nickname: '观猹员 9999',
  })
  const intl = payload.accounts.find((a) => a.provider === 'monkeycodeintl')
  assert.equal(intl.id, 'monkeycodeintl-key_1111')
  assert.equal(intl.credentialRef, 'MONKEYCODEINTL_ACCOUNT_KEY_1111')
  assert.equal('session_cookie' in JSON.parse(payload.credentials[intl.credentialRef]), false)
})

test('buildDshBackupPayload：支持 api 形态条目、多账号、缺 signing_secret 给警告', () => {
  const auth = {
    'monkeycode-dsh': { type: 'api', key: 'oma_api_key_12345678', metadata: { signing_secret: 'sec', nickname: 'api 用户' } },
    'monkeycode-dsh#one': dshAccountToAuthEntry({ id: 'm', nickname: '二号' }, { access_token: 'oma_second_key_87654321', signing_secret: 's2' }),
    'monkeycode-dsh#nosec': dshAccountToAuthEntry({ id: 'm', nickname: '无密钥' }, { access_token: 'oma_nosec_key_11112222' }),
    'monkeycode-dsh#broken': { type: 'oauth', access: 'not-json' },
    'monkeycode-dsh#dup': dshAccountToAuthEntry({ id: 'm', nickname: '重复' }, { access_token: 'oma_api_key_12345678', signing_secret: 'sec' }),
  }
  const { payload, exported, skipped, warnings } = buildDshBackupPayload(auth, { now: 1 })
  assert.equal(exported.length, 3)
  assert.equal(payload.accounts.length, 3)
  // 同 provider：裸 key 在前，其余按 key 字典序（与 host 的 accountsOf 排序一致）
  assert.deepEqual(exported.map((e) => e.id), ['monkeycode-12345678', 'monkeycode-11112222', 'monkeycode-87654321'])
  assert.deepEqual(skipped.map((s) => s.key).sort(), ['monkeycode-dsh#broken', 'monkeycode-dsh#dup'])
  assert.equal(warnings.length, 1)
  assert.match(warnings[0], /没有 signing_secret/)
  // 非 MonkeyCode 的 provider key 不导出
  assert.equal(buildDshBackupPayload({ 'monkeycode-community': { type: 'api', key: 'x' } }).exported.length, 0)
})

test('buildDshBackupPayload：两把 Key 尾 8 位相同时，ref / id 加 hash 后缀保证唯一', () => {
  const auth = {
    'monkeycode-dsh': dshAccountToAuthEntry({ id: 'a', nickname: 'A' }, { access_token: 'oma_aaaa12345678', signing_secret: 's1' }),
    'monkeycode-dsh#b': dshAccountToAuthEntry({ id: 'b', nickname: 'B' }, { access_token: 'oma_bbbb12345678', signing_secret: 's2' }),
  }
  const { payload, exported } = buildDshBackupPayload(auth, { now: 1 })
  assert.equal(payload.accounts.length, 2)
  assert.equal(exported[0].id, 'monkeycode-12345678')
  assert.equal(exported[0].ref, 'MONKEYCODE_ACCOUNT_12345678')
  const hash = createHash('sha256').update('oma_bbbb12345678').digest('hex').slice(0, 8)
  assert.equal(exported[1].ref, `MONKEYCODE_ACCOUNT_12345678_${hash.toUpperCase()}`)
  assert.equal(exported[1].id, `monkeycode-12345678-${hash}`)
  assert.notEqual(new Set(payload.accounts.map((a) => a.id)).size, 1)
})

test('往返：DSH 备份 → Magpie → DSH 备份，凭据与账号内容不丢', () => {
  const imported = planImport({}, fixture()).next
  const exported = buildDshBackupPayload(imported, { now: 1766200000000 })
  const reimported = planImport({}, exported.payload).next
  const a = credentialFromAuthEntry(imported['monkeycode-dsh'])
  const b = credentialFromAuthEntry(reimported['monkeycode-dsh'])
  assert.deepEqual(b, a)
  assert.equal(reimported['monkeycode-dsh'].accountId, imported['monkeycode-dsh'].accountId)
  assert.deepEqual(credentialFromAuthEntry(reimported['monkeycode-dsh-intl']), credentialFromAuthEntry(imported['monkeycode-dsh-intl']))
  assert.equal(exported.payload.accounts[0].nickname, imported['monkeycode-dsh'].accountId)
  assert.equal(imported['monkeycode-dsh-intl'].accountId, reimported['monkeycode-dsh-intl'].accountId)
})

test('maskKey 永不返回完整密钥', () => {
  assert.equal(maskKey('oma_imported_key_9999'), 'oma_…9999')
  assert.equal(maskKey('sk-12345678'), '…5678')
  assert.equal(maskKey(''), '(无)')
})

test('refPrefixOf / PRODUCT_BY_DSH 常量', () => {
  assert.equal(refPrefixOf(CN), 'MONKEYCODE_ACCOUNT_')
  assert.equal(refPrefixOf(INTL), 'MONKEYCODEINTL_ACCOUNT_')
  assert.equal(PRODUCT_BY_DSH.get('monkeycodeintl'), INTL)
  assert.deepEqual(keysOfProvider({ b: {}, 'p#z': {}, 'p#a': {}, p: {}, px: {} }, 'p'), ['p', 'p#a', 'p#z'])
})
