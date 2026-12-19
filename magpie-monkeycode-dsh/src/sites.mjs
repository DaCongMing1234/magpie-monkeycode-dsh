// MonkeyCode 国内站 / 国际站 —— magpie 插件的站点常量与模型快照。
//
// 协议与模型快照来自 iJetLi/dsh-providers-hub（src/monkeycode-product.ts）：
// - 两站是同一程序的两套部署，协议同构、账号池不互通；
// - 推理走 Anthropic Messages：<gatewayBaseUrl>/messages；
// - 鉴权是 x-api-key: oma_… + X-OhMyAgent-Signature: v1=hex(HMAC-SHA256(signing_secret, prompt))；
// - 额度 / 积分 / 签到只认网页 Cookie（monkeycode_ai_session），不认 API Key。

/** deepseek 系账号级上下文硬上限（tokens，服务端 400 原文实测）。 */
export const DEEPSEEK_CONTEXT = 1_048_576

/** deepseek 系单次输出上限（tokens）。 */
export const DEEPSEEK_MAX_OUTPUT = 128_000

/** 未声明输出上限的模型（glm-5）在 magpie 的 limit 里用的兜底值。 */
export const FALLBACK_MAX_OUTPUT = 64_000

/**
 * DSH 的 9 条模型快照。
 *
 * 每条：magpie 用 id（**不含 `/`**：magpie 会把 `<a>/<b>` 读成「供应商 a 的模型 b」，
 * 所以上游带档位前缀的 `monkeycode-basic/deepseek-flash` 要压成连字符形式），
 * 上游真实 id 放 apiId（发请求前在 loader 的 fetch 里换回来）。
 *
 * - 带 `monkeycode-basic-` / `monkeycode-pro-` / `monkeycode-ultra-` 前缀 ⇒ 走每日额度，
 *   前缀即订阅档位；basic 账号调 pro / ultra 会 403。
 * - 不带前缀 ⇒ 直接扣积分。
 */
const MODELS = [
  { id: 'monkeycode-basic-deepseek-flash', apiId: 'monkeycode-basic/deepseek-flash', name: 'DeepSeek Flash（basic 额度）', contextWindow: DEEPSEEK_CONTEXT, maxTokens: DEEPSEEK_MAX_OUTPUT },
  { id: 'monkeycode-basic-deepseek-v4-flash', apiId: 'monkeycode-basic/deepseek-v4-flash', name: 'DeepSeek V4 Flash（basic 额度）', contextWindow: DEEPSEEK_CONTEXT, maxTokens: DEEPSEEK_MAX_OUTPUT },
  { id: 'monkeycode-pro-deepseek-flash', apiId: 'monkeycode-pro/deepseek-flash', name: 'DeepSeek Flash（pro 额度）', contextWindow: DEEPSEEK_CONTEXT, maxTokens: DEEPSEEK_MAX_OUTPUT },
  { id: 'monkeycode-pro-deepseek-v4-pro', apiId: 'monkeycode-pro/deepseek-v4-pro', name: 'DeepSeek V4 Pro（pro 额度）', contextWindow: DEEPSEEK_CONTEXT, maxTokens: DEEPSEEK_MAX_OUTPUT },
  { id: 'monkeycode-ultra-deepseek-v4-pro', apiId: 'monkeycode-ultra/deepseek-v4-pro', name: 'DeepSeek V4 Pro（ultra 额度）', contextWindow: DEEPSEEK_CONTEXT, maxTokens: DEEPSEEK_MAX_OUTPUT },
  { id: 'deepseek-flash', apiId: 'deepseek-flash', name: 'DeepSeek Flash（按积分计费）', contextWindow: DEEPSEEK_CONTEXT, maxTokens: DEEPSEEK_MAX_OUTPUT },
  { id: 'deepseek-v4-flash', apiId: 'deepseek-v4-flash', name: 'DeepSeek V4 Flash（按积分计费）', contextWindow: DEEPSEEK_CONTEXT, maxTokens: DEEPSEEK_MAX_OUTPUT },
  { id: 'deepseek-v4-pro', apiId: 'deepseek-v4-pro', name: 'DeepSeek V4 Pro（按积分计费）', contextWindow: DEEPSEEK_CONTEXT, maxTokens: DEEPSEEK_MAX_OUTPUT },
  // glm-5 的上下文 / 输出窗口没有实测证据：不谎报，context 记 0（magpie 的「未知」）。
  { id: 'glm-5', apiId: 'glm-5', name: 'GLM-5（按积分计费）', contextWindow: 0, maxTokens: FALLBACK_MAX_OUTPUT },
]

/** 插件图标（简单 SVG：深色底金色 M + 青色圆点）。 */
export const ICON = 'data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxMjggMTI4Ij48cmVjdCB3aWR0aD0iMTI4IiBoZWlnaHQ9IjEyOCIgcng9IjI4IiBmaWxsPSIjMWUxYjRiIi8+PHBhdGggZD0iTTI0IDkyVjM2aDE0bDI2IDMyIDI2LTMyaDE0djU2SDkwVjYwTDY0IDkwIDM4IDYwdjMyeiIgZmlsbD0iI2ZiYmYyNCIvPjxjaXJjbGUgY3g9IjEwNCIgY3k9IjI0IiByPSIxMCIgZmlsbD0iIzIyZDNlZSIvPjwvc3ZnPg=='

export const SITES = Object.freeze({
  monkeycode: Object.freeze({
    /** magpie 的 provider id（带 -dsh 后缀，避免和社区 magpie-monkeycode 的 `monkeycode` 冲突）。 */
    id: 'monkeycode-dsh',
    /** DSH 备份里的 provider id（`accounts[].provider`）。 */
    dshProvider: 'monkeycode',
    /** DSH 凭据 ref 前缀（`MONKEYCODE_ACCOUNT_*`）。 */
    refPrefix: 'MONKEYCODE_ACCOUNT_',
    displayName: 'MonkeyCode · DSH',
    icon: ICON,
    gatewayBaseUrl: 'https://proxy.monkeycode-ai.com/v1',
    platformBaseUrl: 'https://monkeycode-ai.com',
    sessionCookie: 'monkeycode_ai_session',
    models: MODELS,
  }),
  monkeycodeintl: Object.freeze({
    id: 'monkeycode-dsh-intl',
    dshProvider: 'monkeycodeintl',
    refPrefix: 'MONKEYCODEINTL_ACCOUNT_',
    displayName: 'MonkeyCode 国际站 · DSH',
    icon: ICON,
    gatewayBaseUrl: 'https://proxy.monkeycode-ai.net/v1',
    platformBaseUrl: 'https://monkeycode-ai.net',
    sessionCookie: 'monkeycode_ai_session',
    models: MODELS,
  }),
})

/** 全部站点（按注册顺序）。 */
export const SITE_LIST = Object.freeze(Object.values(SITES))

/** magpie id → 上游真实模型 id 的映射表。 */
export const MODEL_API_IDS = new Map(MODELS.map((m) => [m.id, m.apiId]))
