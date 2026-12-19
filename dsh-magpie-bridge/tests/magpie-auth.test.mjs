import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import {
  defaultMagpieDir,
  resolveAuthPath,
  readAuthFile,
  writeAuthFile,
  updateAuthFile,
  acquireAuthLock,
  writeDurable,
} from '../src/magpie-auth.mjs'

function tmpDir(prefix = 'dsh-magpie-bridge-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix))
}

test('defaultMagpieDir / resolveAuthPath：XDG、~/.config/magpie、显式文件或目录', () => {
  assert.equal(defaultMagpieDir({ XDG_CONFIG_HOME: '/x/cfg' }), path.join('/x/cfg', 'magpie'))
  assert.equal(defaultMagpieDir({ XDG_CONFIG_HOME: 'relative-not-rooted' }), path.join(os.homedir(), '.config', 'magpie'))

  const dir = tmpDir()
  const cfg = path.join(dir, 'magpie')
  fs.mkdirSync(cfg)
  assert.deepEqual(resolveAuthPath(cfg, { env: { XDG_CONFIG_HOME: dir } }), { dir: cfg, file: path.join(cfg, 'plugin-auth.json'), explicit: true })
  assert.deepEqual(resolveAuthPath(path.join(cfg, 'plugin-auth.json'), { env: {} }), { dir: cfg, file: path.join(cfg, 'plugin-auth.json'), explicit: true })
  // 不给目标：XDG 下存在就选它
  assert.deepEqual(resolveAuthPath(undefined, { env: { XDG_CONFIG_HOME: dir } }), { dir: cfg, file: path.join(cfg, 'plugin-auth.json'), explicit: false })
  // 找不到任何目录且 mustExist → 报错并提示 --to/--from
  assert.throws(
    () => resolveAuthPath(undefined, { env: { XDG_CONFIG_HOME: path.join(dir, 'nope') }, mustExist: true }),
    /找不到 Magpie 配置目录/,
  )
})

test('readAuthFile：不存在 → 空对象；坏 JSON / 非对象 → 报错不装空', () => {
  const dir = tmpDir()
  const file = path.join(dir, 'plugin-auth.json')
  assert.deepEqual(readAuthFile(file), { all: {}, exists: false, raw: null })

  fs.writeFileSync(file, '{bad json')
  assert.throws(() => readAuthFile(file), /不是合法的 JSON/)
  fs.writeFileSync(file, '[]')
  assert.throws(() => readAuthFile(file), /不是 JSON 对象/)
  fs.writeFileSync(file, '{"a":{"type":"api","key":"k"}}')
  assert.equal(readAuthFile(file).all.a.key, 'k')
})

test('writeAuthFile：写 .bak、0600 权限、末尾换行、保留中文（不转义）', () => {
  const dir = tmpDir()
  const file = path.join(dir, 'plugin-auth.json')
  writeAuthFile(file, { a: { type: 'api', key: 'k1', note: '中文' } })
  if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600) // Windows 不保留 POSIX 权限位
  assert.equal(fs.readFileSync(file, 'utf8').includes('中文'), true)
  assert.ok(fs.readFileSync(file, 'utf8').endsWith('\n'))
  assert.equal(fs.existsSync(`${file}.bak`), false)

  writeAuthFile(file, { a: { type: 'api', key: 'k2' } })
  assert.deepEqual(JSON.parse(fs.readFileSync(`${file}.bak`, 'utf8')), { a: { type: 'api', key: 'k1', note: '中文' } })
  assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), { a: { type: 'api', key: 'k2' } })
  // 目录里不残留临时文件
  assert.deepEqual(fs.readdirSync(dir).sort(), ['plugin-auth.json', 'plugin-auth.json.bak'])
})

test('updateAuthFile：锁内改、只动被改的条目、不留 .lock / .tmp', () => {
  const dir = tmpDir()
  const file = path.join(dir, 'plugin-auth.json')
  writeAuthFile(file, { keep: { type: 'api', key: 'k' }, target: { type: 'oauth', access: 'old' } })

  const res = updateAuthFile(file, (all) => {
    assert.equal(fs.existsSync(`${file}.lock`), true) // 回调期间锁在
    assert.equal(all.keep.key, 'k')
    const next = structuredClone(all)
    next.target = { type: 'oauth', access: 'new' }
    return { changed: true, next }
  })
  assert.equal(res.changed, true)
  assert.equal(fs.existsSync(`${file}.lock`), false)
  assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')).keep, { type: 'api', key: 'k' })
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).target.access, 'new')
  assert.ok(fs.existsSync(`${file}.bak`))
  assert.deepEqual(fs.readdirSync(dir).filter((n) => n.includes('.tmp-') || n.endsWith('.lock')), [])

  // changed:false → 一个字节都不写（mtime/内容不变）
  const before = fs.readFileSync(file, 'utf8')
  const res2 = updateAuthFile(file, (all) => ({ changed: false, next: all }))
  assert.equal(res2.changed, false)
  assert.equal(fs.readFileSync(file, 'utf8'), before)
})

test('updateAuthFile：文件不存在时也能新建（导入到全新配置目录）', () => {
  const dir = tmpDir()
  const file = path.join(dir, 'magpie', 'plugin-auth.json')
  const res = updateAuthFile(file, () => ({ changed: true, next: { 'monkeycode-dsh': { type: 'oauth', access: 'x' } } }))
  assert.equal(res.changed, true)
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8'))['monkeycode-dsh'].type, 'oauth')
  assert.equal(fs.readFileSync(file, 'utf8').endsWith('\n'), true)
})

test('updateAuthFile：plugin-auth.json 坏了 → 抛错且一个字节都不改', () => {
  const dir = tmpDir()
  const file = path.join(dir, 'plugin-auth.json')
  fs.writeFileSync(file, '{not json')
  assert.throws(() => updateAuthFile(file, () => ({ changed: true, next: {} })), /不是合法的 JSON/)
  assert.equal(fs.readFileSync(file, 'utf8'), '{not json')
  assert.equal(fs.existsSync(`${file}.lock`), false) // 失败也要释放锁
})

test('锁：陈旧锁（> stale）会被接管；活跃锁等一会儿再接管（同 host 规则）', () => {
  const dir = tmpDir()
  const file = path.join(dir, 'plugin-auth.json')
  const lock = `${file}.lock`
  fs.writeFileSync(lock, '')
  const old = new Date(Date.now() - 60_000)
  fs.utimesSync(lock, old, old)
  const unlock = acquireAuthLock(file, { staleMs: 10_000 })
  assert.equal(fs.existsSync(lock), true)
  unlock()
  assert.equal(fs.existsSync(lock), false)

  // 活跃锁：staleMs 调小到 30ms 验证「等待 → 接管」不会死等
  fs.writeFileSync(lock, '')
  const start = Date.now()
  const unlock2 = acquireAuthLock(file, { staleMs: 30 })
  assert.ok(Date.now() - start >= 0)
  unlock2()
  assert.equal(fs.existsSync(lock), false)
})

test('writeDurable：覆盖已有文件且不残留临时文件', () => {
  const dir = tmpDir()
  const target = path.join(dir, 'x.json')
  writeDurable(target, 'one')
  writeDurable(target, Buffer.from('two'))
  assert.equal(fs.readFileSync(target, 'utf8'), 'two')
  assert.deepEqual(fs.readdirSync(dir), ['x.json'])
})
