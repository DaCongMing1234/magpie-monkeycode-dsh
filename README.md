# MonkeyCode × Magpie：插件 + DSH 备份互通小工具（v0.1.0）

## 包里有什么

| 目录 | 是什么 |
|---|---|
| `magpie-monkeycode-dsh/` | Magpie 插件：MonkeyCode 国内站（`monkeycode-dsh`）+ 国际站（`monkeycode-dsh-intl`），网关 HMAC 签名、9 个模型、额度/积分/订阅、签到；可直接导入 DSH **明文**账号备份 |
| `dsh-magpie-bridge/` | 零依赖 Node ≥22 命令行小工具：DSH 备份（明文 / 加密）↔ Magpie `plugin-auth.json` 双向转换，带 `--dry-run`、`--ids`、`--providers`、`verify` |

细节看各自目录里的 `README.md`。

## 插件：安装与登录

```bash
magpie plugin add /path/to/magpie-monkeycode-dsh
magpie providers        # 出现 MonkeyCode · DSH / MonkeyCode 国际站 · DSH
```

在 Magpie 界面给 provider 添加账号时有三个方法：
1. 填 API Key（`oma_…`）+ Signing Secret
2. 粘贴完整凭据 JSON（DSH 备份里那一份，`session_cookie` 可省）
3. 用平台会话 Cookie 换 Key（只贴 `monkeycode_ai_session=…`）

也可以直接把 DSH **明文**备份喂给插件：

```bash
magpie accounts import monkeycode-dsh      dsh-codearts-backup-xxx.json --yes
magpie accounts import monkeycode-dsh-intl dsh-codearts-backup-xxx.json --yes
```

## 小工具：dsh-magpie-bridge

```bash
# 看备份内容（密钥只显示末 4 位；加密备份加 --pass）
node dsh-magpie-bridge/bin/dsh-magpie-bridge.mjs inspect 备份.json [--pass 口令]

# DSH → Magpie（加密/明文都行；先 --dry-run 预演）
node dsh-magpie-bridge/bin/dsh-magpie-bridge.mjs import-dsh 备份.json [--pass 口令] [--to <Magpie 配置目录>] [--ids id,id] [--dry-run]

# Magpie → DSH 备份（不给 --pass 是明文 .json，给了是 DSH 加密壳 .enc.json）
node dsh-magpie-bridge/bin/dsh-magpie-bridge.mjs export-dsh [--from <Magpie 配置目录>] [--pass 口令] [-o 输出文件]

# 只校验
node dsh-magpie-bridge/bin/dsh-magpie-bridge.mjs verify 备份.json [--pass 口令]
```

Windows 可直接用 `dsh-magpie-bridge\bin\dsh-magpie-bridge.cmd`。
默认 Magpie 配置目录：`$XDG_CONFIG_HOME/magpie` 或 `~/.config/magpie`（文件是 `plugin-auth.json`）。
**在 DSH 里导入本工具导出的备份时，请选「合并 / 只追加」模式**：导出只包含 MonkeyCode 账号，选「整体替换」会清掉 DSH 里其他 provider 的账号。

## 订阅不同步怎么搞

原因：Magpie 同步默认**不带**登录凭据（内置订阅的 `logins.json` + 插件登录 `plugin-auth.json` 都不带）。0.1.6714 / 手机 1.6.0 起源码里已经有开关：

1. 电脑和手机都升级到支持该开关的版本（手机 1.6.0 及以后，电脑更新到最新版）；
2. 两端都打开：**设置 → 同步与备份 → 同步设置 → 同步内容 → 高级 → 勾选「登录信息：订阅账号和插件的登录」→ 保存 → 立即同步**（`sync.json` 里是 `"signIns": true`）；
3. 同一个订阅两台设备都续期时，refresh token 轮换可能把落后那台踢登出：不想被踢的订阅 id 填到「不同步的订阅」（`sync.json` 的 `signInsExcept`，如 `claude,codex`）。MonkeyCode 插件是静态 API Key，不受影响，打开后也会一起同步。

备选：电脑开局域网共享，手机加「远程 magpie」供应商；或电脑 `magpie backup --sign-ins` 导出后手机导入。

## 测试

```bash
cd magpie-monkeycode-dsh && node --test tests/*.test.mjs   # 36 个用例
cd dsh-magpie-bridge    && node --test tests/*.test.mjs   # 42 个用例
```
