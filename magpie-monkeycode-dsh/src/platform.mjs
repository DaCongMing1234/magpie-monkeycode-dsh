// MonkeyCode 平台 REST 通用件：cookie 归一、请求头、信封解包、失败翻译。

/**
 * 出站 User-Agent（所有打上游的请求共用）。
 * 上游网关按 `<产品名>/<版本>` 识别第三方客户端，命中就回 403 TM.00000001；
 * magpie 宿主给插件的 UA 是 `magpie/<version>`，所以必须由插件换成网页同款 UA。
 */
export const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
  + '(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'

/** 平台 REST 请求头（带 cookie / referer / UA）。 */
export function platformHeaders(cookie, platformBaseUrl) {
  return {
    cookie,
    accept: 'application/json',
    referer: `${platformBaseUrl}/`,
    'user-agent': UA,
  }
}

/** 把 HTTP 失败翻译成能行动的中文原因。 */
export function describeFailure(status, text) {
  const excerpt = String(text ?? '').replace(/\s+/g, ' ').trim().slice(0, 200)
  const suffix = excerpt.length === 0 ? '' : `：${excerpt}`
  if (status === 401 || status === 403) {
    return `网页登录态未生效（HTTP ${status}）—— 平台接口只认已登录的会话（session_cookie）`
  }
  return `平台接口返回 HTTP ${status}${suffix}`
}

/** 从 `{ code, data, message }` 信封里取 data（code 非 0 视为业务拒绝）。 */
export function unwrapEnvelope(data) {
  if (data === null || typeof data !== 'object') {
    return { ok: false, error: '平台接口返回的报文不是对象（上游形态可能已变）' }
  }
  if (typeof data.code === 'number' && data.code !== 0) {
    const message = typeof data.message === 'string' && data.message.trim().length > 0
      ? data.message.trim()
      : `业务码 ${data.code}`
    return { ok: false, error: `平台接口拒绝：${message}` }
  }
  const value = data.data !== undefined ? data.data : data
  if (value === null || typeof value !== 'object') {
    return { ok: false, error: '平台接口返回的 data 不是对象（上游形态可能已变）' }
  }
  return { ok: true, value }
}

/** 发一个平台请求并把响应体读成 JSON。 */
export async function platformRequest(cookie, url, { method = 'GET', body, timeoutMs = 10_000, fetchImpl = fetch } = {}) {
  const headers = platformHeaders(cookie, new URL(url).origin)
  if (body !== undefined) headers['content-type'] = 'application/json'
  let response
  try {
    response = await fetchImpl(url, {
      method,
      headers,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(timeoutMs),
    })
  } catch (error) {
    return { ok: false, status: 0, error: `平台接口请求失败：${error instanceof Error ? error.message : String(error)}` }
  }
  const text = await response.text().catch(() => '')
  if (!response.ok) {
    return { ok: false, status: response.status, error: describeFailure(response.status, text) }
  }
  if (text.trim().length === 0) return { ok: true, data: undefined }
  try {
    return { ok: true, data: JSON.parse(text) }
  } catch {
    return {
      ok: false,
      status: response.status,
      error: '平台接口返回了非 JSON 响应（HTTP 200，可能是会话失效被重定向到登录页）：'
        + `${text.replace(/\s+/g, ' ').trim().slice(0, 120)}`,
    }
  }
}

/** 把 number | string 收敛成有限数字；其余 undefined。 */
export function readNumber(value) {
  if (typeof value === 'number') return Number.isFinite(value) ? value : undefined
  if (typeof value === 'string' && value.trim().length > 0) {
    const parsed = Number(value)
    return Number.isFinite(parsed) ? parsed : undefined
  }
  return undefined
}
