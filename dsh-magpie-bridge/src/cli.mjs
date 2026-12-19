// dsh-magpie-bridge 的命令行实现（bin 只是薄壳）。
// 子命令：inspect / import-dsh / export-dsh / verify / help

import fs from 'node:fs'
import path from 'node:path'
import readline from 'node:readline'
import { fileURLToPath } from 'node:url'

import {
  assertBackupPayload,
  isEncryptedBackup,
  parseBackupText,
  encryptBackup,
  iterationCountOf,
  PassphraseRequiredError,
} from './dsh-backup.mjs'
import {
  resolveAuthPath,
  readAuthFile,
  updateAuthFile,
  writeSecretFile,
} from './magpie-auth.mjs'
import {
  PRODUCTS,
  PRODUCT_BY_DSH,
  planImport,
  buildDshBackupPayload,
  parseProvidersFilter,
  normalizeCredential,
  maskKey,
  refPrefixOf,
} from './map.mjs'

export const VERSION = '0.1.0'

class UserError extends Error {}

const HELP = `dsh-magpie-bridge ${VERSION} —— DSH 账号备份 ↔ Magpie 的 MonkeyCode 账号（plugin-auth.json）

用法：
  dsh-magpie-bridge inspect <备份.json|.enc.json> [--pass <口令>] [--json]
      看备份里有什么（自动识别明文 / 加密；密钥只显示末 4 位，绝不打印完整密钥）

  dsh-magpie-bridge import-dsh <备份> [--pass <口令>] [--to <Magpie 配置目录|plugin-auth.json>]
                              [--ids <id,id>] [--providers monkeycode,monkeycodeintl]
                              [--dry-run] [--json]
      把 DSH 备份里的 MonkeyCode 账号写进 Magpie 的 plugin-auth.json
      （按 access_token 去重；保留其他插件条目；写前 .bak、锁、原子写）

  dsh-magpie-bridge export-dsh [--from <Magpie 配置目录|plugin-auth.json>] [--pass <口令>]
                              [-o <输出文件>] [--providers ...] [--json]
      把 Magpie 里的 MonkeyCode 账号导出成 DSH 备份（BackupPayload v1）
      不给 --pass → 明文 dsh-codearts-backup-<时间>.json
      给了 --pass → DSH 加密壳 dsh-codearts-backup-<时间>.enc.json（PBKDF2-SHA256·310000 + AES-256-GCM）

  dsh-magpie-bridge verify <备份> [--pass <口令>] [--json]
      只做格式与一致性校验（不连网、不写盘）

通用：
  --pass -            从标准输入第一行读口令（也可以设环境变量 DSH_BACKUP_PASSPHRASE）
  -h, --help          显示本帮助        --version  显示版本

默认 Magpie 配置目录：$XDG_CONFIG_HOME/magpie 或 ~/.config/magpie（里面是 plugin-auth.json）
`

// ── 参数解析 ────────────────────────────────────────────────────────────────

const FLAGS = new Set(['dry-run', 'json', 'help', 'version'])

function camel(name) {
  return name.replace(/-([a-z])/g, (_, c) => c.toUpperCase())
}

export function parseArgv(argv) {
  const opts = {}
  const positional = []
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--') { positional.push(...argv.slice(i + 1)); break }
    if (arg === '-h') { opts.help = true; continue }
    if (arg === '--version' || arg === '-v' || arg === '-V') { opts.version = true; continue }
    if (arg === '-o') {
      const v = argv[++i]
      if (v === undefined) throw new UserError('-o 后面要跟输出文件路径')
      opts.out = v
      continue
    }
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=')
      const rawName = eq >= 0 ? arg.slice(2, eq) : arg.slice(2)
      if (FLAGS.has(rawName)) {
        if (eq >= 0) throw new UserError(`--${rawName} 不接受参数值`)
        opts[camel(rawName)] = true
        continue
      }
      let value
      if (eq >= 0) value = arg.slice(eq + 1)
      else {
        value = argv[++i]
        if (value === undefined) throw new UserError(`--${rawName} 后面要跟一个值`)
      }
      opts[camel(rawName)] = value
      continue
    }
    if (arg.startsWith('-') && arg.length > 1) throw new UserError(`不认识的选项：${arg}（用 --help 看用法）`)
    positional.push(arg)
  }
  return { opts, positional }
}

// ── 小工具 ──────────────────────────────────────────────────────────────────

function csv(value) {
  if (typeof value !== 'string') return []
  return value.split(/[,，]/).map((s) => s.trim()).filter(Boolean)
}

function stampOf(ms) {
  const d = new Date(ms)
  const p = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`
}

function readStdinLine() {
  try {
    const text = fs.readFileSync(0, 'utf8')
    return text.split(/\r?\n/)[0] ?? ''
  } catch {
    return ''
  }
}

function makesSenseAsPass(value) {
  if (value === undefined) return undefined
  if (value === '-') return readStdinLine()
  return String(value)
}

async function promptLine(question, io) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: io.stdin ?? process.stdin, output: io.stderrStream ?? process.stderr })
    rl.question(question, (answer) => {
      rl.close()
      resolve(answer)
    })
  })
}

/** 读取并解析备份文件（自动识别明文 / 加密；加密且没口令时在 TTY 下问一次）。 */
async function loadBackup(file, opts, io) {
  if (typeof file !== 'string' || file.length === 0) throw new UserError('缺少备份文件路径（用 --help 看用法）')
  let text
  try {
    text = fs.readFileSync(file, 'utf8')
  } catch (error) {
    if (error?.code === 'ENOENT') throw new UserError(`找不到备份文件：${file}`)
    throw new UserError(`读不了备份文件 ${file}：${error instanceof Error ? error.message : String(error)}`)
  }
  let parsedForShape
  try { parsedForShape = JSON.parse(text) } catch { parsedForShape = undefined }
  const encrypted = isEncryptedBackup(parsedForShape)
  let pass = makesSenseAsPass(opts.pass)
  if (pass === undefined) pass = io.env.DSH_BACKUP_PASSPHRASE
  if (encrypted && (typeof pass !== 'string' || pass.length === 0) && io.isTTY) {
    const answer = await promptLine('这个备份是加密的，请输入口令：', io)
    pass = answer
  }
  try {
    const result = await parseBackupText(text, pass)
    return { ...result, container: encrypted ? parsedForShape : undefined }
  } catch (error) {
    if (error instanceof PassphraseRequiredError) throw new UserError(error.message)
    throw new UserError(error instanceof Error ? error.message : String(error))
  }
}

/** 取某条 DSH 账号的凭据（解析失败返回 {error}）。 */
function credentialOfAccount(payload, entry) {
  const ref = typeof entry.credentialRef === 'string' ? entry.credentialRef : ''
  const raw = ref.length > 0 && payload.credentials ? payload.credentials[ref] : undefined
  if (typeof raw !== 'string' || raw.trim().length === 0) return { ref, error: `备份里缺少凭据（${ref || '无 credentialRef'}）` }
  let parsed
  try { parsed = JSON.parse(raw) } catch { return { ref, error: `凭据 ${ref} 不是合法 JSON` } }
  const credential = normalizeCredential(parsed)
  if (!credential) return { ref, error: `凭据 ${ref} 里没有 access_token` }
  return { ref, credential }
}

function maskCredentialSummary(credential) {
  return {
    keyMask: maskKey(credential.access_token),
    hasSigningSecret: typeof credential.signing_secret === 'string' && credential.signing_secret.length > 0,
    hasSessionCookie: typeof credential.session_cookie === 'string' && credential.session_cookie.length > 0,
    hasUserId: typeof credential.user_id === 'string' && credential.user_id.length > 0,
  }
}

// ── inspect ─────────────────────────────────────────────────────────────────

async function cmdInspect(positional, opts, io) {
  const { payload, encrypted, container } = await loadBackup(positional[0], opts, io)
  const accounts = payload.accounts.filter((a) => a && typeof a === 'object' && !Array.isArray(a))
  const byProvider = new Map()
  for (const entry of accounts) {
    const p = typeof entry.provider === 'string' ? entry.provider : '(无)'
    byProvider.set(p, (byProvider.get(p) ?? 0) + 1)
  }
  const mcAccounts = []
  for (const entry of accounts) {
    const product = PRODUCT_BY_DSH.get(entry.provider)
    if (!product) continue
    const got = credentialOfAccount(payload, entry)
    mcAccounts.push({
      provider: entry.provider,
      providerLabel: product.label,
      id: typeof entry.id === 'string' ? entry.id : '',
      nickname: typeof entry.nickname === 'string' ? entry.nickname : '',
      enabled: entry.enabled !== false,
      credentialRef: typeof entry.credentialRef === 'string' ? entry.credentialRef : '',
      ...(got.credential ? maskCredentialSummary(got.credential) : { keyMask: '', hasSigningSecret: false, hasSessionCookie: false, hasUserId: false }),
      ...(got.error ? { error: got.error } : {}),
    })
  }
  const others = [...byProvider.entries()].filter(([p]) => !PRODUCT_BY_DSH.has(p)).map(([provider, count]) => ({ provider, count }))

  if (opts.json) {
    io.stdout(`${JSON.stringify({
      ok: true,
      file: positional[0],
      encrypted,
      format: payload.format,
      version: payload.version,
      exportedAt: payload.exportedAt,
      totalAccounts: accounts.length,
      byProvider: Object.fromEntries(byProvider),
      monkeycode: mcAccounts,
      others,
    }, null, 2)}\n`)
    return 0
  }

  const out = []
  out.push(`DSH 备份：${positional[0]}`)
  out.push(`  形态：${encrypted ? `加密（PBKDF2-SHA256 · ${iterationCountOf(container).toLocaleString('en-US')} 次 + AES-256-GCM）` : '明文 JSON'}`)
  out.push(`  格式：${payload.format} v${payload.version} · 导出时间 ${payload.exportedAt}`)
  const counts = [`monkeycode × ${byProvider.get('monkeycode') ?? 0}`, `monkeycodeintl × ${byProvider.get('monkeycodeintl') ?? 0}`]
  for (const o of others) counts.push(`${o.provider} × ${o.count}（不处理）`)
  out.push(`  账号：共 ${accounts.length} 条（${counts.join('，')}）`)
  out.push('')
  out.push('MonkeyCode 账号：')
  if (mcAccounts.length === 0) out.push('  （空）')
  for (const a of mcAccounts) {
    out.push(`  ${a.enabled ? '●' : '○'} ${a.nickname || '(无昵称)'}（${a.id || '无 id'}）`)
    const bits = [
      a.providerLabel,
      a.error ? `✗ ${a.error}` : `Key ${a.keyMask}`,
      a.error ? '' : `signing_secret ${a.hasSigningSecret ? '✓' : '✗'}`,
      a.error ? '' : `session_cookie ${a.hasSessionCookie ? '✓' : '✗'}`,
      a.enabled ? '' : '已停用',
    ].filter(Boolean)
    out.push(`      ${bits.join(' · ')}`)
  }
  io.stdout(`${out.join('\n')}\n`)
  return 0
}

// ── import-dsh ──────────────────────────────────────────────────────────────

async function cmdImport(positional, opts, io) {
  const { payload } = await loadBackup(positional[0], opts, io)
  const products = parseProvidersFilter(opts.providers)
  const ids = csv(opts.ids)
  const dryRun = Boolean(opts.dryRun)

  let auth
  if (opts.to !== undefined) {
    if (String(opts.to).trim() === '') throw new UserError('--to 不能为空')
    auth = resolveAuthPath(String(opts.to))
  } else {
    auth = resolveAuthPath(undefined, { env: io.env, mustExist: true })
  }

  let plan
  let changed = false
  if (dryRun) {
    let all = {}
    try {
      all = readAuthFile(auth.file).all
    } catch (error) {
      throw new UserError(error instanceof Error ? error.message : String(error))
    }
    plan = planImport(all, payload, { products, ids })
  } else {
    let captured
    try {
      const res = updateAuthFile(auth.file, (all) => {
        const p = planImport(all, payload, { products, ids })
        captured = p
        return { changed: p.changed, next: p.next, result: p }
      })
      plan = res.result
      changed = res.changed
    } catch (error) {
      if (error instanceof UserError) throw error
      throw new UserError(error instanceof Error ? error.message : String(error))
    }
    if (!plan) plan = captured
  }

  if (opts.json) {
    io.stdout(`${JSON.stringify({
      ok: true,
      dryRun,
      backup: positional[0],
      authFile: auth.file,
      changed: dryRun ? plan.changed : changed,
      added: plan.added,
      updated: plan.updated,
      skipped: plan.skipped,
      filtered: plan.filtered,
    }, null, 2)}\n`)
    return 0
  }

  const out = []
  out.push(`${dryRun ? '（预演，不写盘）' : ''}DSH 备份 → Magpie：${auth.file}`)
  for (const a of plan.added) out.push(`  + 新增 ${a.label}（${a.id || '无 id'}）→ ${a.key}`)
  for (const u of plan.updated) out.push(`  ~ 补充 ${u.label}（${u.id || '无 id'}）→ ${u.key}（补了：${u.fields.join('、')}）`)
  for (const s of plan.skipped) out.push(`  - 跳过 ${s.label}${s.id ? `（${s.id}）` : ''}：${s.reason}`)
  if (plan.filtered > 0) out.push(`  · 另有 ${plan.filtered} 条不在 --ids 范围内`)
  out.push('')
  const parts = [`新增 ${plan.added.length}`, `补充 ${plan.updated.length}`, `跳过 ${plan.skipped.length}`]
  out.push(`合计：${parts.join(' · ')}${dryRun ? '' : (changed ? '（已写入）' : '（文件无变化）')}`)
  if (!dryRun && !changed) out.push('  Magpie 里的账号已经是这份备份的样子，不需要改。')
  io.stdout(`${out.join('\n')}\n`)
  return 0
}

// ── export-dsh ──────────────────────────────────────────────────────────────

async function cmdExport(positional, opts, io) {
  if (positional.length > 0) throw new UserError(`export-dsh 不需要位置参数（多了：${positional.join(' ')}）`)
  const products = parseProvidersFilter(opts.providers)
  const auth = resolveAuthPath(opts.from, { env: io.env })
  let read
  try {
    read = readAuthFile(auth.file)
  } catch (error) {
    throw new UserError(error instanceof Error ? error.message : String(error))
  }
  if (!read.exists) {
    throw new UserError(`找不到 ${auth.file}：还没有 Magpie 插件登录记录。先用 Magpie 登录 MonkeyCode 账号，或用 --from 指定配置目录。`)
  }

  const now = Date.now()
  const { payload, exported, skipped, warnings } = buildDshBackupPayload(read.all, { products, now })
  assertBackupPayload(payload)

  const pass = makesSenseAsPass(opts.pass)
  let encrypted = false
  let text
  if (pass !== undefined) {
    if (pass.length === 0) throw new UserError('--pass 的口令不能为空')
    const container = await encryptBackup(payload, pass)
    text = `${JSON.stringify(container, null, 2)}\n`
    encrypted = true
  } else {
    text = `${JSON.stringify(payload, null, 2)}\n`
  }

  const defaultName = `dsh-codearts-backup-${stampOf(now)}.${encrypted ? 'enc.' : ''}json`
  let outFile
  if (typeof opts.out === 'string' && opts.out.length > 0) {
    const abs = path.resolve(io.cwd ?? process.cwd(), opts.out)
    let isDir = false
    try { isDir = fs.statSync(abs).isDirectory() } catch { isDir = /[\\/]$/.test(opts.out) }
    outFile = isDir ? path.join(abs, defaultName) : abs
  } else {
    outFile = path.resolve(io.cwd ?? process.cwd(), defaultName)
  }
  try {
    writeSecretFile(outFile, text)
  } catch (error) {
    throw new UserError(`写不了 ${outFile}：${error instanceof Error ? error.message : String(error)}`)
  }

  if (opts.json) {
    io.stdout(`${JSON.stringify({
      ok: true,
      authFile: auth.file,
      out: outFile,
      encrypted,
      exported: exported.map((e) => ({ key: e.key, id: e.id, nickname: e.nickname, provider: e.provider, credentialRef: e.ref, ...maskCredentialSummary(e.credential) })),
      skipped,
      warnings,
    }, null, 2)}\n`)
    return 0
  }

  const out = []
  out.push(`Magpie → DSH 备份：${auth.file}`)
  for (const e of exported) out.push(`  + ${e.nickname}（${e.id}）· ${e.provider} · Key ${maskKey(e.credential.access_token)} · ${e.ref}`)
  for (const s of skipped) out.push(`  - 跳过 ${s.key}：${s.reason}`)
  for (const w of warnings) out.push(`  ! ${w}`)
  out.push('')
  if (exported.length === 0) out.push('! 没有导出任何 MonkeyCode 账号（文件仍是合法的空备份）')
  out.push(`已写入：${outFile}${encrypted ? '（加密：PBKDF2-SHA256·310000 + AES-256-GCM，要记住口令）' : '（明文，注意保管）'}`)
  out.push(`账号 ${exported.length} 个${skipped.length ? `，跳过 ${skipped.length} 个` : ''}。在 DSH 的「导入备份」里选这个文件即可。`)
  io.stdout(`${out.join('\n')}\n`)
  return 0
}

// ── verify ──────────────────────────────────────────────────────────────────

function accountRefPattern(product) {
  return new RegExp(`^${refPrefixOf(product)}([0-9A-Za-z_]{6,}|[0-9A-Za-z]*_[0-9A-Fa-f]{8})$`)
}

function verifyPayload(payload) {
  const errors = []
  const warnings = []
  const accounts = payload.accounts
  const seenIds = new Set()
  const usedRefs = new Set()
  let mcCount = 0

  accounts.forEach((entry, index) => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      errors.push(`accounts[${index}] 不是对象`)
      return
    }
    const tag = typeof entry.id === 'string' && entry.id ? entry.id : `accounts[${index}]`
    if (typeof entry.id !== 'string' || entry.id.length === 0) errors.push(`${tag}：缺 id`)
    else if (seenIds.has(entry.id)) errors.push(`${tag}：id 重复`)
    else seenIds.add(entry.id)
    if (typeof entry.provider !== 'string' || entry.provider.length === 0) errors.push(`${tag}：缺 provider`)
    if (typeof entry.credentialRef !== 'string' || entry.credentialRef.length === 0) errors.push(`${tag}：缺 credentialRef`)
    if (typeof entry.nickname !== 'string') warnings.push(`${tag}：nickname 不是字符串（DSH 会退回用 id 当昵称）`)
    if (typeof entry.enabled !== 'boolean') warnings.push(`${tag}：enabled 不是布尔值（DSH 按 true 处理）`)

    const product = PRODUCT_BY_DSH.get(entry.provider)
    if (product) {
      mcCount++
      if (typeof entry.credentialRef === 'string') {
        if (!accountRefPattern(product).test(entry.credentialRef)) {
          errors.push(`${tag}：credentialRef 不符合 DSH 规则（应为 ${refPrefixOf(product)}<尾段>）：${entry.credentialRef}`)
        }
        if (usedRefs.has(entry.credentialRef)) errors.push(`${tag}：credentialRef 重复：${entry.credentialRef}`)
        usedRefs.add(entry.credentialRef)
      }
      if (typeof entry.id === 'string' && !entry.id.startsWith(`${product.id}-`)) {
        warnings.push(`${tag}：id 不以 ${product.id}- 开头（DSH 仍会接受）`)
      }
    }
    const ref = typeof entry.credentialRef === 'string' ? entry.credentialRef : ''
    if (ref.length > 0) {
      const raw = payload.credentials[ref]
      if (typeof raw !== 'string' || raw.trim().length === 0) {
        errors.push(`${tag}：credentials 里没有 ${ref}`)
      } else if (product) {
        let credential
        try { credential = normalizeCredential(JSON.parse(raw)) } catch { credential = undefined }
        if (!credential) errors.push(`${tag}：凭据 ${ref} 不是合法 JSON 或缺 access_token`)
        else if (typeof credential.signing_secret !== 'string' || credential.signing_secret.length === 0) {
          warnings.push(`${tag}：凭据缺 signing_secret（DSH 里网关请求会 403）`)
        }
      }
    }
  })

  const referenced = new Set(accounts.map((a) => a && a.credentialRef).filter((x) => typeof x === 'string'))
  const orphans = Object.keys(payload.credentials).filter((ref) => !referenced.has(ref))
  if (orphans.length > 0) warnings.push(`credentials 里有 ${orphans.length} 条没有被任何账号引用（如 ${orphans[0]}）`)

  return { errors, warnings, mcCount, total: accounts.length }
}

async function cmdVerify(positional, opts, io) {
  const { payload, encrypted } = await loadBackup(positional[0], opts, io)
  const { errors, warnings, mcCount, total } = verifyPayload(payload)
  const ok = errors.length === 0
  if (opts.json) {
    io.stdout(`${JSON.stringify({ ok, file: positional[0], encrypted, totalAccounts: total, monkeycodeAccounts: mcCount, errors, warnings }, null, 2)}\n`)
    return ok ? 0 : 1
  }
  const out = []
  out.push(`${ok ? '✓' : '✗'} ${positional[0]}`)
  out.push(`  ${payload.format} v${payload.version} · ${encrypted ? '加密' : '明文'} · 账号 ${total} 条（其中 MonkeyCode ${mcCount} 条）`)
  for (const e of errors) out.push(`  ✗ ${e}`)
  for (const w of warnings) out.push(`  ! ${w}`)
  out.push(ok ? (warnings.length ? '格式与一致性校验通过（有警告）' : '格式与一致性校验通过') : `校验失败：${errors.length} 个错误`)
  io.stdout(`${out.join('\n')}\n`)
  return ok ? 0 : 1
}

// ── 入口 ────────────────────────────────────────────────────────────────────

/**
 * @param {string[]} argv 不含 node / 脚本名
 * @param {Partial<{env: object, cwd: string, stdout: (s: string)=>void, stderr: (s: string)=>void, isTTY: boolean, stdinStream: any, stderrStream: any}>} [io]
 * @returns {Promise<number>} 退出码
 */
export async function runCli(argv, io = {}) {
  const context = {
    env: io.env ?? process.env,
    cwd: io.cwd ?? process.cwd(),
    stdout: io.stdout ?? ((s) => process.stdout.write(s)),
    stderr: io.stderr ?? ((s) => process.stderr.write(s)),
    isTTY: io.isTTY ?? Boolean(process.stdin.isTTY),
    stdinStream: io.stdinStream ?? process.stdin,
    stderrStream: io.stderrStream ?? process.stderr,
  }
  const jsonWanted = argv.includes('--json')
  let command = ''
  try {
    const { opts, positional } = parseArgv(argv)
    if (opts.version) {
      context.stdout(`${VERSION}\n`)
      return 0
    }
    if (opts.help || positional.length === 0) {
      context.stdout(HELP)
      return opts.help ? 0 : 1
    }
    command = positional[0]
    const rest = positional.slice(1)
    switch (command) {
      case 'inspect': return await cmdInspect(rest, opts, context)
      case 'import-dsh':
      case 'import': return await cmdImport(rest, opts, context)
      case 'export-dsh':
      case 'export': return await cmdExport(rest, opts, context)
      case 'verify': return await cmdVerify(rest, opts, context)
      default:
        throw new UserError(`不认识的子命令：${command}（可用：inspect / import-dsh / export-dsh / verify）`)
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    if (jsonWanted) {
      context.stdout(`${JSON.stringify({ ok: false, command, error: message }, null, 2)}\n`)
    } else {
      context.stderr(`✗ ${message}\n`)
    }
    return 1
  }
}

export { UserError }

/** bin 里用：拿到脚本同级的 package.json 版本不读了，直接用 VERSION。 */
export const CLI_FILE = fileURLToPath(import.meta.url)
