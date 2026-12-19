// MonkeyCode 的 magpie 插件工厂：一个站点 → 一个 provider 插件。
//
// 一个包、两个具名导出（两个 provider）：
//   MonkeyCodeDshAuthPlugin     → monkeycode-dsh       (国内站 monkeycode-ai.com)
//   MonkeyCodeDshAuthPluginIntl → monkeycode-dsh-intl  (国际站 monkeycode-ai.net)
//
// 和社区 magpie-monkeycode（provider id 为 monkeycode / monkeycodeintl）并存不冲突；
// 本插件额外兼容 DSH（dsh-providers-hub）的导入 / 导出备份：
//   · auth.import：直接导入 DSH 的明文账号备份（dsh-codearts-auth/backup），
//     账号的 nickname / user_id / session_cookie 原样保留；
//   · 凭据存成与 DSH MonkeycodeCredential 同名的字段（access_token / signing_secret /
//     session_cookie / nickname / user_id），dsh-magpie-bridge 工具可无 loss 双向转换。

import { FALLBACK_MAX_OUTPUT } from './sites.mjs'
import {
  credentialOf,
  cookieOf,
  isUsableCredential,
  normalizeCredential,
  signingPrompt,
  gatewaySignature,
  parseBodyQuietly,
  FALLBACK_SYSTEM,
} from './signing.mjs'
import { UA } from './platform.mjs'
import { buildUsage, claimCheckin, exchangeSessionForKey, fetchProfile } from './usage.mjs'
import { signInResultsFromImportTexts } from './dsh-backup.mjs'

const SDK = '@ai-sdk/anthropic'
const ANTHROPIC_VERSION = '2023-06-01'

/**
 * 把一条凭据打包成 magpie 的「登录成功」结果。
 *
 * magpie 的 save() 只认两种形状：
 *   { refresh, access, expires, ...extra } → 存成 {type:'oauth', ...}（extra 里的 accountId / uid 一并保留）
 *   { key, metadata }                      → 存成 {type:'api', key, metadata}
 * 这里用 oauth 形态（社区插件同款）：整份凭据 JSON 进 access / refresh，expires: 0 = 永不过期，
 * accountId（显示名）与 uid（去重身份）放在顶层，magpie 的账号去重与 sign-ins 同步都靠它们。
 */
export function signInResult(credential, { accountId, uid } = {}) {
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

/** magpie 的模型目录对象（9 条 DSH 快照；id 无 `/`，上游真 id 放 apiId）。 */
export function modelCatalog(site) {
  const out = {}
  for (const model of site.models) {
    const apiId = model.apiId ?? model.id
    out[model.id] = {
      id: model.id,
      name: model.name,
      ...(apiId === model.id ? {} : { apiId }),
      api: { id: apiId, url: site.gatewayBaseUrl, npm: SDK },
      status: 'active',
      cost: { input: 0, output: 0, cache: { read: 0, write: 0 } },
      limit: { context: model.contextWindow ?? 0, output: model.maxTokens ?? FALLBACK_MAX_OUTPUT },
      modalities: { input: ['text'], output: ['text'] },
      capabilities: {
        temperature: true,
        // 平台没有下发「每个模型支持哪些思考档位」的元数据 —— 不编造。
        reasoning: false,
        toolcall: true,
        attachment: false,
        input: { text: true, image: false, audio: false, video: false, pdf: false },
        output: { text: true, image: false, audio: false, video: false, pdf: false },
        interleaved: false,
      },
      release_date: '',
      variants: {},
    }
  }
  return out
}

/** 从 body 文本里取 JSON 对象；解析失败返回 undefined。 */
function parseBodyText(text) {
  try {
    const value = JSON.parse(text)
    return value && typeof value === 'object' ? value : undefined
  } catch {
    return undefined
  }
}

/**
 * 构造请求用的 fetch：
 * - 把 magpie 的模型 id 换回上游真实 id（monkeycode-basic-deepseek-flash → monkeycode-basic/deepseek-flash）；
 * - 缺 system 时补一句 FALLBACK_SYSTEM（网关拒绝空 prompt 的请求）；
 * - 用最终序列化后的 body 计算 X-OhMyAgent-Signature；
 * - 强制网页同款 UA，删掉 SDK 的 authorization / x-api-key / content-length 等。
 */
export function createSignedFetch(site, getAuth, fetchImpl = fetch) {
  const apiIds = new Map(site.models.map((m) => [m.id, m.apiId ?? m.id]))
  return async function signedFetch(input, init) {
    const stored = await getAuth()
    const credential = credentialOf(stored)
    if (!isUsableCredential(credential)) {
      throw new Error(`${site.displayName}: 未登录或凭据不完整（缺 access_token / signing_secret）`)
    }

    const request = input instanceof Request ? input : null
    const url = typeof input === 'string'
      ? input
      : input instanceof URL
        ? input.toString()
        : request?.url ?? ''

    const headers = new Headers(init?.headers ?? request?.headers ?? {})
    for (const name of ['authorization', 'x-api-key', 'content-length', 'host', 'user-agent']) headers.delete(name)

    let body = init?.body
    if (body === undefined && request) body = await request.clone().text()
    let text
    if (typeof body === 'string') text = body
    else if (body instanceof Uint8Array) text = new TextDecoder().decode(body)
    else if (typeof Blob !== 'undefined' && body instanceof Blob) text = await body.text()
    else if (body === null) text = undefined

    if (text !== undefined) {
      const parsed = parseBodyText(text)
      if (parsed) {
        let changed = false
        const id = typeof parsed.model === 'string' ? parsed.model : ''
        const mapped = apiIds.get(id)
        if (mapped !== undefined && mapped !== id && mapped.length > 0) {
          parsed.model = mapped
          changed = true
        }
        if (signingPrompt(parsed).length === 0) {
          parsed.system = FALLBACK_SYSTEM
          changed = true
        }
        if (changed) {
          text = JSON.stringify(parsed)
          body = text
        }
      }
    }

    headers.set('user-agent', UA)
    headers.set('content-type', 'application/json')
    headers.set('anthropic-version', ANTHROPIC_VERSION)
    headers.set('x-api-key', credential.access_token)
    if (!headers.has('accept')) headers.set('accept', 'text/event-stream')
    const prompt = text === undefined ? '' : signingPrompt(parseBodyQuietly(text))
    headers.set('X-OhMyAgent-Signature', gatewaySignature(credential.signing_secret, prompt))

    return fetchImpl(url, {
      method: init?.method ?? request?.method ?? 'POST',
      headers,
      body,
      signal: init?.signal ?? request?.signal ?? AbortSignal.timeout(300_000),
    })
  }
}

/** 造一个站点的 magpie 插件函数。 */
export function makePlugin(site) {
  return async (_ctx = {}, _options = {}) => {
    return {
      // ── 声明 provider ───────────────────────────────────────────────
      config: async (config) => {
        config.provider ??= {}
        config.provider[site.id] ??= {}
        const provider = config.provider[site.id]
        provider.name ??= site.displayName
        provider.npm ??= SDK
        provider.api ??= site.gatewayBaseUrl
        provider.models = modelCatalog(site)
      },

      // 会话跟踪头（magpie 专属钩子；网关有则更好，没有也不影响）。
      'chat.headers': async (input, output) => {
        const id = input?.model?.providerID ?? input?.provider?.info?.id
        if (id !== site.id || !input?.sessionID) return
        output.headers['x-monkeycode-session'] = String(input.sessionID).slice(0, 128)
      },

      // ── 每账号的模型目录 ─────────────────────────────────────────────
      provider: {
        id: site.id,
        async models() {
          return modelCatalog(site)
        },
      },

      // ── 登录 / 请求接管 / 额度 / 签到 / 导入 ──────────────────────────
      auth: {
        provider: site.id,
        icon: site.icon,
        maxConcurrency: 4,

        methods: [
          // ① 手动填 API Key + Signing Secret
          {
            type: 'api',
            label: `${site.displayName}：填 API Key + Signing Secret`,
            prompts: [
              {
                type: 'password',
                key: 'access_token',
                message: 'API Key（oma_ 开头）',
                placeholder: 'oma_…',
              },
              {
                type: 'password',
                key: 'signing_secret',
                message: 'Signing Secret（网关签名密钥，缺它每个请求都会 403）',
                placeholder: '…',
              },
            ],
            async authorize(inputs = {}) {
              const access_token = typeof inputs.access_token === 'string' ? inputs.access_token.trim() : ''
              const signing_secret = typeof inputs.signing_secret === 'string' ? inputs.signing_secret.trim() : ''
              if (access_token.length === 0) return { type: 'failed', error: 'API Key 不能为空' }
              if (signing_secret.length === 0) return { type: 'failed', error: 'Signing Secret 不能为空（缺它每个请求都会被 403）' }
              return signInResult({ access_token, signing_secret })
            },
          },

          // ② 粘贴完整凭据 JSON（DSH 备份里的凭据原文 / 浏览器抓包）
          {
            type: 'api',
            label: `${site.displayName}：粘贴完整凭据 JSON（DSH 备份里那一份）`,
            prompts: [
              {
                type: 'password',
                key: 'credential',
                message: '凭据 JSON：{"access_token":"oma_…","signing_secret":"…","session_cookie":"…"}（session_cookie 可省）',
                placeholder: '{"access_token":"oma_…","signing_secret":"…"}',
              },
            ],
            async authorize(inputs = {}) {
              const credential = normalizeCredential(inputs.credential)
              if (!credential || typeof credential.access_token !== 'string' || typeof credential.signing_secret !== 'string') {
                return { type: 'failed', error: '认不出这份凭据：需要 JSON，且至少含 access_token 与 signing_secret' }
              }
              // 带了 cookie 又没昵称：顺手把平台昵称 / user_id 补上（失败不影响登录）。
              if (credential.session_cookie && !credential.nickname) {
                try {
                  const profile = await fetchProfile(credential.session_cookie, site)
                  if (profile?.nickname && !credential.nickname) credential.nickname = profile.nickname
                  if (profile?.userId && !credential.user_id) credential.user_id = profile.userId
                } catch { /* 辅助读数，失败忽略 */ }
              }
              return signInResult(credential, {
                accountId: credential.nickname || credential.user_id || '',
                uid: credential.user_id || '',
              })
            },
          },

          // ③ 用平台会话 Cookie 换一对网关凭据（最省事：只贴一个 cookie）
          {
            type: 'api',
            label: `${site.displayName}：用平台会话 Cookie 换 Key`,
            prompts: [
              {
                type: 'password',
                key: 'session_cookie',
                message: '网页登录后的 Cookie（monkeycode_ai_session=… 或只贴值）',
                placeholder: 'monkeycode_ai_session=…',
              },
            ],
            async authorize(inputs = {}) {
              const raw = typeof inputs.session_cookie === 'string' ? inputs.session_cookie.trim() : ''
              const cookie = cookieOf({ session_cookie: raw }, site.sessionCookie)
              if (!cookie) return { type: 'failed', error: 'Cookie 不能为空' }
              const issued = await exchangeSessionForKey(cookie, site)
              if (!issued.ok) return { type: 'failed', error: `换取网关凭据失败：${issued.error}` }
              let profile
              try {
                profile = await fetchProfile(cookie, site)
              } catch { profile = undefined }
              const credential = {
                access_token: issued.apiKey,
                signing_secret: issued.signingSecret,
                session_cookie: cookie,
                ...(profile?.nickname ? { nickname: profile.nickname } : {}),
                ...(profile?.userId ? { user_id: profile.userId } : {}),
              }
              return signInResult(credential, {
                accountId: credential.nickname || credential.user_id || '',
                uid: credential.user_id || '',
              })
            },
          },
        ],

        /** 静态长期凭据，没有 refresh 端点：如实返回 undefined（不伪造续期成功）。 */
        async refresh() {
          return undefined
        },

        // ── 请求接管 ─────────────────────────────────────────────────
        async loader(getAuth) {
          const auth = await getAuth()
          const credential = credentialOf(auth)
          if (!credential) {
            const raw = auth?.type === 'api' ? auth?.key : auth?.access
            if (typeof raw === 'string' && raw.trim().length > 0) {
              throw new Error(`${site.displayName}: 这个账号的凭据解析失败。请重新登录（填 API Key + Signing Secret，或粘贴完整凭据 JSON）。`)
            }
            return {}
          }
          if (!isUsableCredential(credential)) {
            throw new Error(`${site.displayName}: 凭据缺少 signing_secret（网关签名密钥），每个请求都会被 403。请用「粘贴完整凭据 JSON」或在账号里重新登录补全。`)
          }
          return {
            // Anthropic 协议：magpie 会向 <baseURL>/messages 发请求。
            baseURL: site.gatewayBaseUrl,
            // 鉴权头由下面的 fetch 在拿到最终 body 后自己算（x-api-key + 签名头）。
            apiKey: '',
            fetch: createSignedFetch(site, getAuth),
          }
        },

        // ── 额度 / 积分 / 订阅 ─────────────────────────────────────────
        async usage(getAuth) {
          const auth = await getAuth()
          const credential = credentialOf(auth)
          if (!credential) return { error: '未登录', windows: [] }
          try {
            return await buildUsage(site, credential)
          } catch (error) {
            return { error: error instanceof Error ? error.message : String(error), windows: [] }
          }
        },

        // ── 签到 ───────────────────────────────────────────────────────
        async checkin(getAuth) {
          const auth = await getAuth()
          const credential = credentialOf(auth)
          if (!credential) return { outcome: 'failed', message: '未登录' }
          if (cookieOf(credential, site.sessionCookie) === undefined) {
            return { outcome: 'ineligible', message: '签到只认网页登录态（session_cookie）：用「用平台会话 Cookie 换 Key」添加账号，或在凭据 JSON 里带上 session_cookie' }
          }
          const result = await claimCheckin(credential, site)
          if (result.kind === 'already-claimed') return { outcome: 'done', message: result.message ?? '今天已经签到过了' }
          if (result.kind === 'captcha') return { outcome: 'captcha', message: result.message ?? '需要完成验证题，请到官方页面手动签到' }
          if (result.kind === 'claimed') {
            return {
              outcome: 'claimed',
              ...(result.credit ? { credit: result.credit } : {}),
              message: result.message ?? (result.credit ? `签到成功 +${result.credit} 积分` : '签到成功'),
            }
          }
          return { outcome: 'failed', message: result.message ?? '签到失败' }
        },

        // ── 从文件导入账号（DSH 备份 / 单条凭据 JSON）────────────────────
        importFrom: 'DSH 账号备份（dsh-codearts-auth/backup 明文 JSON）',
        async import(texts) {
          return signInResultsFromImportTexts(texts, site)
        },
      },
    }
  }
}
