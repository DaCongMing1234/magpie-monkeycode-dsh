# dsh-magpie-bridge

DSH（dsh-providers-hub / Jet Hub）账号备份 ↔ Magpie 的 MonkeyCode 账号（`plugin-auth.json`）双向转换小工具。

- 零第三方依赖，单入口 Node ≥ 22 ESM CLI（Windows 带 `bin\dsh-magpie-bridge.cmd` 包装）
- 只处理 **MonkeyCode 国内站 / 国际站**：DSH `monkeycode` ↔ Magpie `monkeycode-dsh`，DSH `monkeycodeintl` ↔ Magpie `monkeycode-dsh-intl`
- 自动识别 **明文备份** 和 **DSH 加密备份**（`backup.encrypted`：PBKDF2-SHA256 310,000 次 + AES-256-GCM，算法与 DSH 前端 `backup-crypto.js` 一致）
- 任何输出 / 日志都**不打印完整密钥**（只显示 `oma_…` 末 4 位；`--json` 里也是遮罩）
- 写 `plugin-auth.json` 时与 Magpie host 同款：`plugin-auth.json.lock` 文件锁（10 秒陈旧锁规则）+ `plugin-auth.json.bak` 备份 + 临时文件 fsync 后原子改名；**只动 MonkeyCode 的条目，其他插件的条目原样保留**

## 配套插件

这份工具和 `magpie-monkeycode-dsh` 插件配套使用（见 `../magpie-monkeycode-dsh/README.md`）：

- 插件负责在 Magpie 里登录 / 发请求（签名）/ 查额度 / 签到，并且能直接导入 **明文** DSH 备份；
- 本工具补齐加密备份、Magpie → DSH 反向导出、`--ids` 挑选账号、`--dry-run` 预演、格式校验。

## 用法

Windows 可以把 `bin\dsh-magpie-bridge.cmd` 直接当命令用；其他系统：

```bash
node /path/to/dsh-magpie-bridge/bin/dsh-magpie-bridge.mjs <子命令> ...
# 或 npm link / 加到 PATH 后直接：dsh-magpie-bridge <子命令> ...
```

默认 Magpie 配置目录：`$XDG_CONFIG_HOME/magpie` 或 `~/.config/magpie`（里面是 `plugin-auth.json`）。`--to` / `--from` 可以指到配置目录，也可以直接指到 `plugin-auth.json` 文件。

### 1. `inspect` —— 看备份里有什么

```bash
dsh-magpie-bridge inspect dsh-codearts-backup-20261219-120000.json
dsh-magpie-bridge inspect dsh-codearts-backup-20261219-120000.enc.json --pass 你的口令
dsh-magpie-bridge inspect backup.json --json
```

列出各 provider 的账号数；MonkeyCode 账号显示昵称、账号 id、`oma_…` 末 4 位、有没有 `signing_secret` / `session_cookie`。**不打印任何完整密钥或 cookie**。

### 2. `import-dsh` —— DSH 备份 → Magpie

```bash
# 先预演（不写盘）
dsh-magpie-bridge import-dsh 备份.json --dry-run
# 加密备份
dsh-magpie-bridge import-dsh 备份.enc.json --pass 你的口令
# 只导某几个账号 / 只导国际站
dsh-magpie-bridge import-dsh 备份.json --ids monkeycode-zzz99999,monkeycode-aaa11111
dsh-magpie-bridge import-dsh 备份.json --providers monkeycodeintl
# 写到指定 Magpie 配置目录
dsh-magpie-bridge import-dsh 备份.json --to ~/.config/magpie
```

做的事情：

- 把 DSH 账号写成 Magpie `plugin-auth.json` 条目，形状与插件登录时完全一致：
  `{ "type": "oauth", "refresh": "<凭据 JSON>", "access": "<凭据 JSON>", "expires": 0, "accountId": "<昵称>", "uid": "<user_id 或 DSH 账号 id>" }`
  凭据 JSON 里的字段名与 DSH `MonkeycodeCredential` 同名：`access_token`、`signing_secret`、`session_cookie?`、`nickname?`、`user_id?`
- 账号 key：该 provider 还没有账号就用 `monkeycode-dsh` / `monkeycode-dsh-intl`；已有同 provider 的其他账号就落到 `monkeycode-dsh#<6位随机>`（同 Magpie 规则）
- **按 `access_token` 去重**：同一把 Key 已在 Magpie 里 → 不新建，只补缺失字段（比如之前没存 `session_cookie`，现在备份里有就补上；**已有字段不会被覆盖**）；再次导入同一份备份文件字节不变
- 缺 `access_token` 或 `signing_secret` 的条目、重复条目跳过并在结果里说明原因；其他 provider（cline、codebuddy…）的账号不处理
- 写完即生效：Magpie host 会按文件 mtime/size 重新读 `plugin-auth.json`；如果界面没刷新，重启一下 Magpie / 刷新网关页

### 3. `export-dsh` —— Magpie → DSH 备份

```bash
# 明文备份 dsh-codearts-backup-<时间>.json
dsh-magpie-bridge export-dsh
# 加密备份 dsh-codearts-backup-<时间>.enc.json
dsh-magpie-bridge export-dsh --pass 你的口令
# 指定输出文件 / 目录 / 来源
dsh-magpie-bridge export-dsh --from ~/.config/magpie --pass 口令 -o D:\backup\
```

- 读取 `plugin-auth.json` 里 `monkeycode-dsh` / `monkeycode-dsh-intl` 以及它们的 `#slot` 账号（也认手动写成 `{type:'api', key, metadata:{signing_secret}}` 的形态）
- 生成 DSH `BackupPayload` v1：`{ format:'dsh-codearts-auth/backup', version:1, exportedAt, credentials:{[ref]:'<凭据 JSON 原文>'}, accounts:[...], disabledModels:{}, permanentLocks:{}, loomyPermanentLocked:false }`
- 账号 id / 凭据 ref 与 DSH 自己登录时同一套派生规则（`monkeycodeSlotNamesOf`）：
  - `id = <monkeycode|monkeycodeintl>-<access_token 末 8 位小写>`
  - `ref = MONKEYCODE_ACCOUNT_<尾段大写>`（尾段含 `-` 等非法字符时追加 `_<sha256(key) 前 8 位大写>`；两把 Key 尾 8 位撞车时第二把也加这个后缀）
- 凭据 JSON 原文字段：`access_token`、`signing_secret`、`session_cookie?`、`nickname?`、`user_id?`（缺的字段不写）；`accounts[].nickname` 取 Magpie 里的显示名（`accountId`）；`refreshable:false`
- 输出文件权限 0600（Windows 上依赖目录权限），写前自检（`assertBackupPayload`）

> ⚠️ **在 DSH 里导入时选「合并 / 只追加」模式**：本工具只导出 MonkeyCode 账号，`disabledModels` / `permanentLocks` 是空的。如果选「整体替换（replace）」，DSH 会用它覆盖整个账号池和模型黑名单，其他 provider 的账号会被清掉。「合并（merge）」只追加新账号，不动现有账号、黑名单和锁定表。

### 4. `verify` —— 只校验，不写盘不连网

```bash
dsh-magpie-bridge verify 备份.json
dsh-magpie-bridge verify 备份.enc.json --pass 你的口令
```

按 DSH 的导入规则检查：`format` / `version` / `exportedAt` / `credentials` / `accounts` / `disabledModels` / 可选 `permanentLocks`；再查每条账号的 `id` 是否重复、MonkeyCode 的 `credentialRef` 是否符合 DSH 的 `ACCOUNT_REF_RE`、引用到的凭据是否存在且是含 `access_token` 的合法 JSON；缺 `signing_secret` 给警告。有错误退出码 1。

### 口令怎么给

- `--pass 口令`：直接写在命令行（会进 shell 历史，公共电脑注意）
- `--pass -`：从标准输入第一行读（管道 / 脚本）
- 环境变量 `DSH_BACKUP_PASSPHRASE`：读备份时生效（`--pass` 优先）
- 加密备份没给口令时：交互终端会问一次；非交互直接报错退出 1（不写盘）
- 解密失败（口令不对 / 文件被改过）直接报错退出 1，不会动 `plugin-auth.json`

## 和「Magpie 订阅不同步」的关系

Magpie 的同步默认**不带**登录信息。在两端打开 **设置 → 同步与备份 → 同步设置 → 同步内容 → 高级 → 勾选「登录信息：订阅账号和插件的登录」→ 保存 → 立即同步** 后，`plugin-auth.json` 里的 MonkeyCode 账号（静态 API Key，不是 rotating）会随同步文件加密带走，另一台设备不用重新导。

不想等同步 / 只想手动搬，就 `export-dsh` 或直接复制 `plugin-auth.json` 里 `monkeycode-dsh*` 的条目。

## 开发 / 测试

```bash
cd dsh-magpie-bridge
node --test tests/*.test.mjs     # 42 个用例：明文/加密容器（含 node:crypto 独立算的固定向量）、字段映射、槽位派生、去重与补字段、文件锁/.bak/原子写、CLI 全链路
```

Node ≥ 22（用到 WebCrypto、`structuredClone`）。`bin/dsh-magpie-bridge.mjs` 是薄壳，逻辑在 `src/`：

| 文件 | 职责 |
|---|---|
| `src/dsh-backup.mjs` | 备份格式校验 + PBKDF2/AES-GCM 加解密（与 DSH `backup-crypto.js` 同算法） |
| `src/map.mjs` | DSH ↔ Magpie 字段映射、`slotNamesOf`、`planImport`、`buildDshBackupPayload`（纯函数） |
| `src/magpie-auth.mjs` | `plugin-auth.json` 路径解析、锁、`.bak`、原子写 |
| `src/cli.mjs` | 子命令实现与输出 |
| `bin/` | 入口脚本 + Windows `.cmd` |

## 已知范围

- 只做 MonkeyCode 两个站（国内 `monkeycode` / 国际 `monkeycodeintl`）；其余 DSH provider 不转换、不触碰
- 导出不包含 DSH 的模型黑名单 / 永久积分锁定表（写空值，配合 DSH「合并」模式导入）
- DSH 账号的 `createdAt` 不保留，导出时用导出时刻（DSH 只用于展示）
- DSH 备份版本只支持 `version: 1`（与当前 DSH 相同）
