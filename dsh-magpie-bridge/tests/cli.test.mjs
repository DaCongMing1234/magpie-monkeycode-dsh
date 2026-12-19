import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

import { assertBackupPayload } from '../src/dsh-backup.mjs'

const BIN = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'dsh-magpie-bridge.mjs')

function tmpDir(prefix = 'dsh-magpie-bridge-cli-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix))
}

function run(args, { cwd, env, input } = {}) {
  const res = spawnSync(process.execPath, [BIN, ...args], {
    cwd: cwd ?? process.cwd(),
    env: { ...process.env, XDG_CONFIG_HOME: '', DSH_BACKUP_PASSPHRASE: '', ...(env ?? {}) },
    input: input ?? '',
    encoding: 'utf8',
  })
  return { code: res.status, stdout: res.stdout, stderr: res.stderr }
}

function fixturePath(dir) {
  const payload = {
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
      CLINE_ACCOUNT_X: JSON.stringify({ refresh_token: 'r' }),
    },
    accounts: [
      { id: 'monkeycode-zzz99999', provider: 'monkeycode', nickname: '观猹员 9999', enabled: true, credentialRef: 'MONKEYCODE_ACCOUNT_ZZZ99999', createdAt: 1766100000000 },
      { id: 'monkeycodeintl-aaa11111', provider: 'monkeycodeintl', nickname: 'intl-user', enabled: true, credentialRef: 'MONKEYCODEINTL_ACCOUNT_AAA11111', createdAt: 1766100000000 },
      { id: 'cline-x', provider: 'cline', nickname: 'Cline 用户', enabled: true, credentialRef: 'CLINE_ACCOUNT_X', createdAt: 1766100000000 },
    ],
    disabledModels: {},
  }
  const file = path.join(dir, 'dsh-backup.json')
  fs.writeFileSync(file, JSON.stringify(payload, null, 2))
  return file
}

test('inspect：自动识别明文，密钥只显示末 4 位，绝不输出完整密钥 / cookie', () => {
  const dir = tmpDir()
  const file = fixturePath(dir)
  const res = run(['inspect', file])
  assert.equal(res.code, 0, res.stderr)
  assert.match(res.stdout, /明文 JSON/)
  assert.match(res.stdout, /monkeycode × 1/)
  assert.match(res.stdout, /monkeycodeintl × 1/)
  assert.match(res.stdout, /cline × 1（不处理）/)
  assert.match(res.stdout, /观猹员 9999（monkeycode-zzz99999）/)
  assert.match(res.stdout, /Key oma_…9999/)
  assert.match(res.stdout, /Key oma_…1111/)
  assert.doesNotMatch(res.stdout, /oma_imported_key_9999/)
  assert.doesNotMatch(res.stdout, /oma_intl_key_1111/)
  assert.doesNotMatch(res.stdout, /secret_imported_9999/)
  assert.doesNotMatch(res.stdout, /imp-cookie/)

  const j = run(['inspect', file, '--json'])
  assert.equal(j.code, 0)
  const parsed = JSON.parse(j.stdout)
  assert.equal(parsed.ok, true)
  assert.equal(parsed.encrypted, false)
  assert.equal(parsed.monkeycode.length, 2)
  assert.equal(parsed.monkeycode[0].keyMask, 'oma_…9999')
  assert.equal(parsed.monkeycode[0].hasSessionCookie, true)
  assert.equal(parsed.monkeycode[1].hasSessionCookie, false)
  assert.equal(JSON.stringify(parsed).includes('oma_imported_key_9999'), false)
  assert.equal(JSON.stringify(parsed).includes('secret_imported_9999'), false)
})

test('import-dsh --dry-run 不写盘；真导入新建 plugin-auth.json（0600），再次导入无变化', () => {
  const dir = tmpDir()
  const backup = fixturePath(dir)
  const cfg = path.join(dir, 'magpie')

  const dry = run(['import-dsh', backup, '--to', cfg, '--dry-run'])
  assert.equal(dry.code, 0, dry.stderr)
  assert.match(dry.stdout, /预演/)
  assert.match(dry.stdout, /新增 观猹员 9999/)
  assert.equal(fs.existsSync(cfg), false)

  const real = run(['import-dsh', backup, '--to', cfg])
  assert.equal(real.code, 0, real.stderr)
  const authFile = path.join(cfg, 'plugin-auth.json')
  assert.equal(fs.existsSync(authFile), true)
  if (process.platform !== 'win32') assert.equal(fs.statSync(authFile).mode & 0o777, 0o600) // Windows 不保留 POSIX 权限位
  const all = JSON.parse(fs.readFileSync(authFile, 'utf8'))
  assert.deepEqual(Object.keys(all), ['monkeycode-dsh', 'monkeycode-dsh-intl'])
  assert.equal(all['monkeycode-dsh'].type, 'oauth')
  assert.equal(all['monkeycode-dsh'].expires, 0)
  assert.equal(all['monkeycode-dsh'].accountId, '观猹员 9999')
  assert.deepEqual(JSON.parse(all['monkeycode-dsh'].access), {
    access_token: 'oma_imported_key_9999',
    signing_secret: 'secret_imported_9999',
    session_cookie: 'monkeycode_ai_session=imp-cookie',
    nickname: '观猹员 9999',
  })
  // cline 账号不会被写进来
  assert.equal(JSON.stringify(all).includes('Cline'), false)

  const before = fs.readFileSync(authFile)
  const again = run(['import-dsh', backup, '--to', cfg, '--json'])
  assert.equal(again.code, 0)
  const j = JSON.parse(again.stdout)
  assert.equal(j.changed, false)
  assert.equal(j.added.length, 0)
  assert.equal(j.skipped.length, 2)
  assert.deepEqual(fs.readFileSync(authFile), before)
})

test('import-dsh 保留其他插件条目并生成 .bak；同 token 只补缺失字段', () => {
  const dir = tmpDir()
  const backup = fixturePath(dir)
  const cfg = path.join(dir, 'magpie')
  fs.mkdirSync(cfg)
  const authFile = path.join(cfg, 'plugin-auth.json')
  const original = {
    'other-plugin': { type: 'api', key: 'other-key', metadata: { email: 'a@b.c' } },
    'monkeycode-dsh': {
      type: 'oauth',
      access: JSON.stringify({ access_token: 'oma_imported_key_9999', signing_secret: 'existing-secret' }),
      refresh: JSON.stringify({ access_token: 'oma_imported_key_9999', signing_secret: 'existing-secret' }),
      expires: 0,
    },
  }
  fs.writeFileSync(authFile, `${JSON.stringify(original, null, 2)}\n`)

  const res = run(['import-dsh', backup, '--to', cfg, '--json'])
  assert.equal(res.code, 0, res.stderr || res.stdout)
  const j = JSON.parse(res.stdout)
  assert.equal(j.changed, true)
  assert.equal(j.added.length, 1) // intl 新账号
  assert.equal(j.updated.length, 1) // 国内账号补字段
  assert.equal(j.updated[0].key, 'monkeycode-dsh')
  assert.deepEqual(j.updated[0].fields.sort(), ['nickname', 'session_cookie'])

  const all = JSON.parse(fs.readFileSync(authFile, 'utf8'))
  assert.deepEqual(all['other-plugin'], original['other-plugin'])
  const cn = JSON.parse(all['monkeycode-dsh'].access)
  assert.equal(cn.signing_secret, 'existing-secret') // 已有值不被旧备份覆盖
  assert.equal(cn.session_cookie, 'monkeycode_ai_session=imp-cookie') // 缺的补上
  assert.equal(cn.nickname, '观猹员 9999')
  // .bak 是导入前的内容
  assert.deepEqual(JSON.parse(fs.readFileSync(`${authFile}.bak`, 'utf8')), original)
  assert.deepEqual(fs.readdirSync(cfg).filter((n) => n.endsWith('.lock') || n.includes('.tmp-')), [])
})

test('import-dsh --providers / --ids 过滤', () => {
  const dir = tmpDir()
  const backup = fixturePath(dir)
  const cfg = path.join(dir, 'magpie')
  const onlyIntl = run(['import-dsh', backup, '--to', cfg, '--providers', 'monkeycodeintl', '--json'])
  assert.equal(onlyIntl.code, 0, onlyIntl.stderr)
  assert.deepEqual(Object.keys(JSON.parse(fs.readFileSync(path.join(cfg, 'plugin-auth.json'), 'utf8'))), ['monkeycode-dsh-intl'])

  const cfg2 = path.join(dir, 'magpie2')
  const byId = run(['import-dsh', backup, '--to', cfg2, '--ids', 'monkeycodeintl-aaa11111', '--json'])
  assert.equal(byId.code, 0, byId.stderr)
  const all = JSON.parse(fs.readFileSync(path.join(cfg2, 'plugin-auth.json'), 'utf8'))
  assert.deepEqual(Object.keys(all), ['monkeycode-dsh-intl'])
  assert.equal(JSON.parse(byId.stdout).filtered, 1)
})

test('import-dsh 默认目录：从 XDG_CONFIG_HOME 下找 magpie；找不到就报错提示 --to', () => {
  const dir = tmpDir()
  const backup = fixturePath(dir)
  const missing = run(['import-dsh', backup], { env: { XDG_CONFIG_HOME: path.join(dir, 'xdg-empty') } })
  assert.equal(missing.code, 1)
  assert.match(missing.stderr, /找不到 Magpie 配置目录/)
  assert.match(missing.stderr, /--to/)

  const xdg = path.join(dir, 'xdg')
  const cfg = path.join(xdg, 'magpie')
  fs.mkdirSync(cfg, { recursive: true })
  fs.writeFileSync(path.join(cfg, 'plugin-auth.json'), '{}\n')
  const ok = run(['import-dsh', backup], { env: { XDG_CONFIG_HOME: xdg } })
  assert.equal(ok.code, 0, ok.stderr)
  assert.equal(Object.keys(JSON.parse(fs.readFileSync(path.join(cfg, 'plugin-auth.json'), 'utf8'))).length, 2)
})

test('export-dsh 明文 → verify 通过；默认文件名 dsh-codearts-backup-<时间>.json；再 import 回 Magpie 往返一致', () => {
  const dir = tmpDir()
  const backup = fixturePath(dir)
  const cfg = path.join(dir, 'magpie')
  assert.equal(run(['import-dsh', backup, '--to', cfg]).code, 0)

  const outDir = path.join(dir, 'out')
  fs.mkdirSync(outDir)
  const exp = run(['export-dsh', '--from', cfg, '--json'], { cwd: outDir })
  assert.equal(exp.code, 0, exp.stderr || exp.stdout)
  const j = JSON.parse(exp.stdout)
  assert.equal(j.encrypted, false)
  assert.equal(j.exported.length, 2)
  const base = path.basename(j.out)
  assert.match(base, /^dsh-codearts-backup-\d{8}-\d{6}\.json$/)
  if (process.platform !== 'win32') assert.equal(fs.statSync(j.out).mode & 0o777, 0o600) // Windows 不保留 POSIX 权限位

  const payload = JSON.parse(fs.readFileSync(j.out, 'utf8'))
  assert.doesNotThrow(() => assertBackupPayload(payload))
  assert.equal(payload.accounts.length, 2)
  assert.equal(payload.accounts[0].provider, 'monkeycode')
  assert.equal(payload.accounts[0].credentialRef, 'MONKEYCODE_ACCOUNT_KEY_9999')
  assert.equal(payload.accounts[1].provider, 'monkeycodeintl')
  assert.equal(payload.accounts[1].credentialRef, 'MONKEYCODEINTL_ACCOUNT_KEY_1111')
  assert.equal(payload.loomyPermanentLocked, false)
  assert.deepEqual(JSON.parse(payload.credentials.MONKEYCODE_ACCOUNT_KEY_9999).access_token, 'oma_imported_key_9999')

  const ver = run(['verify', j.out])
  assert.equal(ver.code, 0, ver.stdout + ver.stderr)
  assert.match(ver.stdout, /格式与一致性校验通过/)

  // 回灌到新的 Magpie 目录：凭据内容一致
  const cfg2 = path.join(dir, 'magpie2')
  const back = run(['import-dsh', j.out, '--to', cfg2, '--json'])
  assert.equal(back.code, 0, back.stderr || back.stdout)
  const a = JSON.parse(fs.readFileSync(path.join(cfg, 'plugin-auth.json'), 'utf8'))
  const b = JSON.parse(fs.readFileSync(path.join(cfg2, 'plugin-auth.json'), 'utf8'))
  assert.deepEqual(JSON.parse(b['monkeycode-dsh'].access), JSON.parse(a['monkeycode-dsh'].access))
  assert.deepEqual(JSON.parse(b['monkeycode-dsh-intl'].access), JSON.parse(a['monkeycode-dsh-intl'].access))
  assert.equal(b['monkeycode-dsh'].accountId, a['monkeycode-dsh'].accountId)
  assert.equal(b['monkeycode-dsh-intl'].accountId, a['monkeycode-dsh-intl'].accountId)
})

test('export-dsh --pass：DSH 加密壳（可 --pass - 从 stdin 读口令）；verify 错口令失败；import 回 Magpie 往返一致', () => {
  const dir = tmpDir()
  const backup = fixturePath(dir)
  const cfg = path.join(dir, 'magpie')
  assert.equal(run(['import-dsh', backup, '--to', cfg]).code, 0)

  const encFile = path.join(dir, 'out.enc.json')
  const exp = run(['export-dsh', '--from', cfg, '--pass', 'p@ss word', '-o', encFile])
  assert.equal(exp.code, 0, exp.stderr)
  const container = JSON.parse(fs.readFileSync(encFile, 'utf8'))
  assert.equal(container.format, 'dsh-codearts-auth/backup.encrypted')
  assert.equal(container.kdf, 'PBKDF2')
  assert.equal(container.hash, 'SHA-256')
  assert.equal(container.iterations, 310000)
  assert.equal(Buffer.from(container.salt, 'base64').length, 16)
  assert.equal(Buffer.from(container.iv, 'base64').length, 12)
  assert.equal(fs.readFileSync(encFile, 'utf8').includes('oma_imported_key_9999'), false)

  // 无口令 verify：非交互（stdin 不是 TTY）→ 报错要 --pass
  const noPass = run(['verify', encFile])
  assert.equal(noPass.code, 1)
  assert.match(noPass.stderr, /加密备份/)
  assert.match(noPass.stderr, /--pass/)

  const good = run(['verify', encFile, '--pass', 'p@ss word'])
  assert.equal(good.code, 0, good.stdout + good.stderr)
  assert.match(good.stdout, /加密/)

  const bad = run(['verify', encFile, '--pass', 'wrong'])
  assert.equal(bad.code, 1)
  assert.match(bad.stderr, /解密失败/)

  // 错口令导入：报错，目标目录一点都不动
  const cfgBad = path.join(dir, 'magpie-bad')
  const badImport = run(['import-dsh', encFile, '--pass', 'wrong', '--to', cfgBad])
  assert.equal(badImport.code, 1)
  assert.equal(fs.existsSync(cfgBad), false)

  // 正确口令导入
  const cfg2 = path.join(dir, 'magpie2')
  const imp = run(['import-dsh', encFile, '--pass', 'p@ss word', '--to', cfg2, '--json'])
  assert.equal(imp.code, 0, imp.stderr || imp.stdout)
  const a = JSON.parse(fs.readFileSync(path.join(cfg, 'plugin-auth.json'), 'utf8'))
  const b = JSON.parse(fs.readFileSync(path.join(cfg2, 'plugin-auth.json'), 'utf8'))
  assert.deepEqual(JSON.parse(b['monkeycode-dsh'].access), JSON.parse(a['monkeycode-dsh'].access))
  assert.deepEqual(JSON.parse(b['monkeycode-dsh-intl'].access), JSON.parse(a['monkeycode-dsh-intl'].access))

  // --pass - 从 stdin 读口令
  const piped = path.join(dir, 'piped.enc.json')
  const p = run(['export-dsh', '--from', cfg, '--pass', '-', '-o', piped], { input: 'stdin-pass\n' })
  assert.equal(p.code, 0, p.stderr)
  assert.equal(run(['verify', piped, '--pass', 'stdin-pass']).code, 0)
  // 环境变量 DSH_BACKUP_PASSPHRASE 也能给口令
  const viaEnv = run(['inspect', piped], { env: { DSH_BACKUP_PASSPHRASE: 'stdin-pass' } })
  assert.equal(viaEnv.code, 0, viaEnv.stderr)
  assert.match(viaEnv.stdout, /加密/)

  // inspect --json 也不泄露密钥
  const inj = run(['inspect', encFile, '--pass', 'p@ss word', '--json'])
  assert.equal(inj.code, 0)
  assert.equal(inj.stdout.includes('oma_imported_key_9999'), false)
  assert.equal(inj.stdout.includes('secret_imported_9999'), false)
})

test('export-dsh：没有 plugin-auth.json / 空账号 / 只有其他插件账号', () => {
  const dir = tmpDir()
  const cfg = path.join(dir, 'empty-magpie')
  fs.mkdirSync(cfg)
  const noFile = run(['export-dsh', '--from', cfg])
  assert.equal(noFile.code, 1)
  assert.match(noFile.stderr, /找不到/)

  fs.writeFileSync(path.join(cfg, 'plugin-auth.json'), JSON.stringify({ 'other-plugin': { type: 'api', key: 'k' } }))
  const out = path.join(dir, 'empty-out.json')
  const res = run(['export-dsh', '--from', cfg, '-o', out])
  assert.equal(res.code, 0, res.stderr)
  assert.match(res.stdout, /没有导出任何 MonkeyCode 账号/)
  const payload = JSON.parse(fs.readFileSync(out, 'utf8'))
  assert.doesNotThrow(() => assertBackupPayload(payload))
  assert.deepEqual(payload.accounts, [])
  assert.deepEqual(payload.credentials, {})
  const ver = run(['verify', out, '--json'])
  assert.equal(ver.code, 0)
  assert.equal(JSON.parse(ver.stdout).totalAccounts, 0)
})

test('verify：能揪出缺凭据 / ref 不符合规则 / 重复 id', () => {
  const dir = tmpDir()
  const bad = path.join(dir, 'bad.json')
  const payload = {
    format: 'dsh-codearts-auth/backup',
    version: 1,
    exportedAt: 'x',
    credentials: { MONKEYCODE_ACCOUNT_KEY_9999: JSON.stringify({ access_token: 'oma_x' }) },
    accounts: [
      { id: 'monkeycode-key_9999', provider: 'monkeycode', nickname: 'n', enabled: true, credentialRef: 'MONKEYCODE_ACCOUNT_KEY_9999', createdAt: 1 },
      { id: 'monkeycode-key_9999', provider: 'monkeycode', nickname: 'n2', enabled: true, credentialRef: 'MONKEYCODE_ACCOUNT_OTHER_123', createdAt: 1 },
      { id: 'monkeycode-badref', provider: 'monkeycode', nickname: 'n3', enabled: true, credentialRef: 'BAD_REF', createdAt: 1 },
      { id: 'monkeycode-nocred', provider: 'monkeycode', nickname: 'n4', enabled: true, credentialRef: 'MONKEYCODE_ACCOUNT_KEY_0000', createdAt: 1 },
    ],
    disabledModels: {},
  }
  fs.writeFileSync(bad, JSON.stringify(payload))
  const res = run(['verify', bad, '--json'])
  assert.equal(res.code, 1)
  const j = JSON.parse(res.stdout)
  assert.equal(j.ok, false)
  const errs = j.errors.join('\n')
  assert.match(errs, /id 重复/)
  assert.match(errs, /不符合 DSH 规则/)
  assert.match(errs, /credentials 里没有 MONKEYCODE_ACCOUNT_KEY_0000/)
  assert.match(j.warnings.join('\n'), /缺 signing_secret/)

  // 非 DSH 文件直接按格式错误拒掉
  const notBackup = path.join(dir, 'x.json')
  fs.writeFileSync(notBackup, '{"hello":1}')
  const r2 = run(['verify', notBackup])
  assert.equal(r2.code, 1)
  assert.match(r2.stderr, /不是 dsh-codearts-auth\/backup 备份文件/)
})

test('CLI 其它：--help / --version / 未知子命令 / --json 错误输出', () => {
  assert.equal(run(['--help']).code, 0)
  assert.match(run(['--help']).stdout, /import-dsh/)
  assert.match(run(['--version']).stdout.trim(), /^\d+\.\d+\.\d+$/)
  const unk = run(['nope'])
  assert.equal(unk.code, 1)
  assert.match(unk.stderr, /不认识的子命令/)
  const j = run(['nope', '--json'])
  assert.equal(j.code, 1)
  assert.equal(JSON.parse(j.stdout).ok, false)
  const missing = run(['inspect'])
  assert.equal(missing.code, 1)
  assert.match(missing.stderr, /缺少备份文件路径/)
  const noFile = run(['inspect', '/definitely/not/here.json'])
  assert.equal(noFile.code, 1)
  assert.match(noFile.stderr, /找不到备份文件/)
})
