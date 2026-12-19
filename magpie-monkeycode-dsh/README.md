# magpie-monkeycode-dsh

MonkeyCode（国内站 / 国际站）的 Magpie 插件，按 [iJetLi/dsh-providers-hub](https://github.com/iJetLi/dsh-providers-hub) 的 MonkeyCode 协议实现：

- 两个 provider：`monkeycode-dsh`（国内站 monkeycode-ai.com）、`monkeycode-dsh-intl`（国际站 monkeycode-ai.net）
- 推理走 Anthropic Messages 网关，自动带 `x-api-key` + `X-OhMyAgent-Signature: v1=hex(HMAC-SHA256(signing_secret, prompt))`，并用网页同款 Chrome UA
- 9 个 DSH 模型快照（basic / pro / ultra 额度模型 + 按积分计费的 deepseek / glm-5）
- 额度 / 积分 / 每日额度窗口 / 签到（需要 `session_cookie`；没有也能正常对话）
- **兼容 DSH 备份**：可直接导入 DSH 的明文账号备份（`dsh-codearts-auth/backup`），凭据字段名与 DSH `MonkeycodeCredential` 一致；配套 [dsh-magpie-bridge](../dsh-magpie-bridge) 小工具做双向转换

provider id 刻意带 `-dsh` 后缀，和社区包 `magpie-monkeycode`（`monkeycode` / `monkeycodeintl`）可以同时装，各自管各自的账号。

## 安装

需要 Magpie 核心 0.1.67xx 及以上（Web/桌面端最新版、手机端 1.6.0 均可）。

```bash
# 命令行（把 <目录> 换成解压后的 magpie-monkeycode-dsh 绝对路径）
magpie plugin add /path/to/magpie-monkeycode-dsh
magpie providers            # 应看到：MonkeyCode · DSH (monkeycode-dsh) / MonkeyCode 国际站 · DSH (monkeycode-dsh-intl)
```

也可以在 Magpie 的插件页选「本机目录」或把整个目录打成 `.tgz`（`npm pack`）上传。装好后重启/刷新网关，`~/.config/magpie/plugin-auth.json` 会自动生效。

## 登录（三种方式，都是 `api` 类型，账号存进 `plugin-auth.json`）

在 Magpie 界面给 `monkeycode-dsh`（或 `monkeycode-dsh-intl`）添加账号时会看到三个方法：

1. **填 API Key + Signing Secret** —— 分别粘贴 `oma_…` 和签名密钥（两个都是密码输入框）
2. **粘贴完整凭据 JSON（DSH 备份里那一份）** —— 直接贴 `{"access_token":"oma_…","signing_secret":"…","session_cookie":"…"}`，`session_cookie` 可省
3. **用平台会话 Cookie 换 Key** —— 只贴网页登录后的 `monkeycode_ai_session=…` Cookie，插件调 `/api/v1/users/ohmyagent/api-keys` 换出 `api_key + signing_secret`，再拉一次昵称 / user_id

命令行等价写法（先输方法序号 1/2/3，再按提示粘贴）：

```bash
magpie plugin login monkeycode-dsh        # 方法 1 → 输入 1、oma_…、signing_secret
magpie accounts monkeycode-dsh            # 查看账号与用量
```

凭据是静态长期密钥，不续期、不 rotating，**会被 Magpie 的「登录信息」同步原样带到另一台设备**（见下文）。

## 从 DSH 备份导入（明文）

DSH 的**明文**备份（`dsh-codearts-backup-*.json`，`format: "dsh-codearts-auth/backup"`）可以直接喂给插件：

- 界面：账号页「从文件导入账号」选备份文件；
- 命令行：

```bash
magpie accounts import monkeycode-dsh      /path/to/dsh-codearts-backup-xxx.json --yes
magpie accounts import monkeycode-dsh-intl /path/to/dsh-codearts-backup-xxx.json --yes
```

插件只认 `provider` 为 `monkeycode`（导进 `monkeycode-dsh`）或 `monkeycodeintl`（导进 `monkeycode-dsh-intl`）的条目；`nickname`、`user_id`、`session_cookie` 一并保留，写进 `plugin-auth.json` 的 `accountId` / `uid` 让 Magpie 的账号去重、用量查询和签到都能直接用。

> 带口令的 `.enc.json` 加密备份、以及反向「Magpie → DSH 备份」导出，用配套小工具 **`dsh-magpie-bridge`**（见 `../dsh-magpie-bridge/README.md`）：
> `dsh-magpie-bridge import-dsh <备份> --pass <口令>` / `dsh-magpie-bridge export-dsh --pass <口令>`。

## 模型

| Magpie 里的模型 id | 上游 id | 说明 |
|---|---|---|
| `monkeycode-basic-deepseek-flash` | `monkeycode-basic/deepseek-flash` | basic 每日额度 |
| `monkeycode-basic-deepseek-v4-flash` | `monkeycode-basic/deepseek-v4-flash` | basic 每日额度 |
| `monkeycode-pro-deepseek-flash` | `monkeycode-pro/deepseek-flash` | pro 每日额度 |
| `monkeycode-pro-deepseek-v4-pro` | `monkeycode-pro/deepseek-v4-pro` | pro 每日额度 |
| `monkeycode-ultra-deepseek-v4-pro` | `monkeycode-ultra/deepseek-v4-pro` | ultra 每日额度 |
| `deepseek-flash` | `deepseek-flash` | 按积分计费 |
| `deepseek-v4-flash` | `deepseek-v4-flash` | 按积分计费 |
| `deepseek-v4-pro` | `deepseek-v4-pro` | 按积分计费 |
| `glm-5` | `glm-5` | 按积分计费 |

发请求前 loader 会把 Magpie 的模型 id 换回上游真实 id 再签 HMAC。basic 账号调 pro / ultra 会被网关 403（与 DSH 一致）。

## 额度 / 积分 / 签到

只认网页登录态（`session_cookie`），不认 API Key：

- 带 cookie 的账号：`usage` 返回积分余额、每日额度窗口（`daily_token_balance / daily_token_limit`）和订阅档位；
- 没 cookie：对话不受影响，用量处显示一行提示「未配置网页会话（session_cookie）」；
- cookie 过期：提示 HTTP 401，重新用方式 3 登录即可；
- 签到：带 cookie 时自动做 PoW 验证并签到；需要人机验证时返回提示让你去官方页面手动签到。

## 订阅不同步怎么办（Magpie 设置）

Magpie 同步默认**不带**登录凭据。想让 Claude、ChatGPT 订阅账号、插件登录（包括本插件）随同步走：

1. 电脑和手机都升级到支持该开关的版本（手机 1.6.0 及以后，电脑更新到最新）；
2. 两端都打开：**设置 → 同步与备份 → 同步设置 → 同步内容 → 高级 → 勾选「登录信息：订阅账号和插件的登录」→ 保存 → 立即同步**。桌面配置等价于 `~/.config/magpie/sync.json` 里 `"signIns": true`；
3. 同一个订阅在两台设备上都可能续期，refresh token 轮换后落后的那台可能被登出。不想被踢的订阅 id 填进「不同步的订阅」（`sync.json` 的 `signInsExcept`，如 `claude,codex`）；本插件是静态 Key，不受影响。

备选：不想让手机登录订阅，可在电脑上开局域网共享，手机加一个「远程 magpie」供应商指向电脑；或电脑 `magpie backup --sign-ins` 导出后手机导入。

## 开发 / 测试

```bash
cd magpie-monkeycode-dsh
node --test tests/*.test.mjs     # 36 个用例：签名向量、prompt 四种形态、备份导入、usage 映射、插件形状
```

Node ≥ 22（或 Bun）。运行时只依赖 `node:crypto` 和全局 `fetch`，不装任何第三方包；`@ai-sdk/anthropic` 由 Magpie 自己提供。

文件：`index.mjs`（两个插件导出）、`src/sites.mjs`（站点/模型常量）、`src/signing.mjs`（签名与 prompt 抽取）、`src/platform.mjs`（网页 UA 与小工具）、`src/usage.mjs`（额度与签到）、`src/dsh-backup.mjs`（DSH 明文备份解析）、`src/runtime.mjs`（插件钩子）。
