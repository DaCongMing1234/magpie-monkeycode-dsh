// Magpie 的 plugin-auth.json 读写：目录解析、文件锁、.bak 备份、原子写。
//
// 约定照抄 magpie host（internal/plugin/host.js）：
//   · 位置：$XDG_CONFIG_HOME/magpie/plugin-auth.json 或 ~/.config/magpie/plugin-auth.json
//     （portable 版在安装目录；用 --to / --from 直接指定即可）
//   · 写之前拿 `<auth>.lock`（O_EXCL 创建；超过 10 秒视为陈旧锁，与 host 的 AUTH_LOCK_STALE 一致）
//   · 写之前把旧的可读文件复制成 plugin-auth.json.bak
//   · 临时文件 fsync 后 rename 覆盖（同 host 的 writeDurable），失败不留半截文件
//   · 只改 MonkeyCode 的条目，其他插件的条目原样保留

import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

export const AUTH_LOCK_STALE_MS = 10_000

const SLEEP_CELL = new Int32Array(new SharedArrayBuffer(4))
function sleepSync(ms) {
  Atomics.wait(SLEEP_CELL, 0, 0, ms)
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** 默认的 Magpie 配置目录（与 magpie appdir.Config 同规则）。 */
export function defaultMagpieDir(env = process.env) {
  const xdg = env.XDG_CONFIG_HOME
  if (typeof xdg === 'string' && xdg.length > 0 && path.isAbsolute(xdg)) return path.join(xdg, 'magpie')
  return path.join(os.homedir(), '.config', 'magpie')
}

/** 备选目录（给「默认目录不存在」时的兜底探测；Windows 上有些安装会落在 %APPDATA%\magpie）。 */
function candidateDirs(env = process.env) {
  const dirs = [defaultMagpieDir(env)]
  if (process.platform === 'win32' && typeof env.APPDATA === 'string' && env.APPDATA.length > 0) {
    dirs.push(path.join(env.APPDATA, 'magpie'))
  }
  const portable = env.MAGPIE_HOME
  if (typeof portable === 'string' && portable.length > 0) dirs.push(portable)
  return [...new Set(dirs)]
}

/** 把用户给的 --to / --from（配置目录或 plugin-auth.json 文件路径）解析成 {dir, file}。 */
export function resolveAuthPath(target, { env = process.env, mustExist = false } = {}) {
  if (typeof target === 'string' && target.length > 0) {
    const abs = path.resolve(target)
    let stat
    try { stat = fs.statSync(abs) } catch { stat = undefined }
    if (stat?.isFile() || /\.json$/i.test(abs)) return { dir: path.dirname(abs), file: abs, explicit: true }
    return { dir: abs, file: path.join(abs, 'plugin-auth.json'), explicit: true }
  }
  const dirs = candidateDirs(env)
  // 先找有 plugin-auth.json 的；再找存在的目录
  for (const dir of dirs) {
    const file = path.join(dir, 'plugin-auth.json')
    if (fs.existsSync(file)) return { dir, file, explicit: false }
  }
  for (const dir of dirs) {
    if (fs.existsSync(dir)) return { dir, file: path.join(dir, 'plugin-auth.json'), explicit: false }
  }
  if (mustExist) {
    throw new Error(`找不到 Magpie 配置目录（试过：${dirs.join('、')}）。请确认已经用过 Magpie，或用 --to / --from 指定配置目录（通常是 ~/.config/magpie）。`)
  }
  return { dir: dirs[0], file: path.join(dirs[0], 'plugin-auth.json'), explicit: false }
}

/**
 * 读 plugin-auth.json。
 * @returns {{all: Record<string, any>, exists: boolean, raw: Buffer|null}}
 * 文件不存在 → 空对象；存在但不是合法 JSON 对象 → 抛错（绝不把坏文件当空文件覆盖）。
 */
export function readAuthFile(authPath) {
  let buf
  try {
    buf = fs.readFileSync(authPath)
  } catch (error) {
    if (error?.code === 'ENOENT') return { all: {}, exists: false, raw: null }
    throw error
  }
  const text = buf.toString('utf8')
  let parsed
  try {
    parsed = JSON.parse(text)
  } catch (error) {
    throw new Error(`${authPath} 不是合法的 JSON（${error instanceof Error ? error.message : String(error)}）。为避免覆盖坏文件，未做任何写入。`)
  }
  if (!isPlainObject(parsed)) {
    throw new Error(`${authPath} 的内容不是 JSON 对象。为避免覆盖，未做任何写入。`)
  }
  return { all: parsed, exists: true, raw: buf }
}

/** 同 host 的 writeDurable：临时文件 → fsync → rename（Windows 上短暂 EPERM/EBUSY 重试）。 */
export function writeDurable(targetPath, data) {
  const tmp = `${targetPath}.tmp-${process.pid}-${Math.random().toString(36).slice(2, 10)}`
  let fd
  try {
    fd = fs.openSync(tmp, 'w', 0o600)
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data)
    for (let off = 0; off < buf.length;) off += fs.writeSync(fd, buf, off, buf.length - off)
    fs.fsyncSync(fd)
    fs.closeSync(fd)
    fd = undefined
    for (let i = 0; ; i++) {
      try {
        fs.renameSync(tmp, targetPath)
        return
      } catch (error) {
        if (i >= 50 || !['EPERM', 'EACCES', 'EBUSY'].includes(error?.code)) throw error
        sleepSync(10)
      }
    }
  } catch (error) {
    if (fd !== undefined) {
      try { fs.closeSync(fd) } catch { /* ignore */ }
    }
    try { fs.unlinkSync(tmp) } catch { /* ignore */ }
    throw error
  }
}

function stampOf(d = new Date()) {
  const p = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`
}

/** 写之前保留旧文件：可读的 → plugin-auth.json.bak；读不了的 → plugin-auth.json.bad-<时间>。 */
function keepAuth(authPath) {
  let buf
  try {
    buf = fs.readFileSync(authPath)
  } catch (error) {
    if (error?.code === 'ENOENT') return
    throw error
  }
  let valid = false
  try {
    const parsed = JSON.parse(buf.toString('utf8'))
    valid = isPlainObject(parsed)
  } catch { valid = false }
  if (!valid) {
    const base = `${authPath}.bad-${stampOf()}`
    for (let i = 1; i < 1000; i++) {
      const name = i > 1 ? `${base}-${i}` : base
      try {
        fs.copyFileSync(authPath, name, fs.constants.COPYFILE_EXCL)
        try { fs.chmodSync(name, 0o600) } catch { /* ignore */ }
        return
      } catch (error) {
        if (error?.code !== 'EEXIST') throw error
      }
    }
    return
  }
  const bak = `${authPath}.bak`
  let old = null
  try { old = fs.readFileSync(bak) } catch { /* 没有旧 bak */ }
  if (!old || !old.equals(buf)) writeDurable(bak, buf)
}

/** 写 plugin-auth.json（先 .bak，再原子写；格式同 host：2 空格缩进 + 末尾换行）。 */
export function writeAuthFile(authPath, all) {
  if (!isPlainObject(all)) throw new Error('writeAuthFile：内容必须是对象')
  fs.mkdirSync(path.dirname(authPath), { recursive: true })
  keepAuth(authPath)
  writeDurable(authPath, Buffer.from(`${JSON.stringify(all, null, 2)}\n`))
}

/**
 * 拿 `<auth>.lock`（与 host 的 lockAuth 同规则）：O_EXCL 创建；锁超过 staleMs 视为
 * 上一个主人已死；等了超过 2×staleMs 也强行接管；轮询间隔 5→50ms 退避。
 */
export function acquireAuthLock(authPath, { staleMs = AUTH_LOCK_STALE_MS } = {}) {
  const lock = `${authPath}.lock`
  fs.mkdirSync(path.dirname(lock), { recursive: true })
  let tries = 0
  for (const start = Date.now();;) {
    try {
      const fd = fs.openSync(lock, 'wx', 0o600)
      fs.closeSync(fd)
      return () => {
        try { fs.unlinkSync(lock) } catch { /* ignore */ }
      }
    } catch (error) {
      if (!['EEXIST', 'EPERM', 'EACCES'].includes(error?.code)) throw error
    }
    let old = false
    try { old = Date.now() - fs.statSync(lock).mtimeMs > staleMs } catch { /* 刚被释放 */ }
    if (old || Date.now() - start > 2 * staleMs) {
      try { fs.unlinkSync(lock) } catch { /* ignore */ }
    }
    sleepSync(Math.min(50, 5 + 5 * tries++))
  }
}

/**
 * 在锁内读最新 plugin-auth.json → mutate(all) → 有改动才写回。
 * mutate(all) 返回 { changed: boolean, next?: object }；不写回时保持文件不动。
 * @returns {{changed: boolean, result: any}}
 */
export function updateAuthFile(authPath, mutate, options = {}) {
  const unlock = acquireAuthLock(authPath, options)
  try {
    const fresh = readAuthFile(authPath)
    const outcome = mutate(fresh.all)
    if (!outcome || !outcome.changed) return { changed: false, result: outcome?.result }
    writeAuthFile(authPath, outcome.next)
    return { changed: true, result: outcome.result }
  } finally {
    unlock()
  }
}

/** 写导出文件（0600，原子写）。 */
export function writeSecretFile(filePath, text) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true })
  writeDurable(filePath, Buffer.from(text))
}
