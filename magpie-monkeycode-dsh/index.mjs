// MonkeyCode（国内站 / 国际站）的 magpie 插件 —— 兼容 DSH（dsh-providers-hub）账号备份。
//
// magpie 把入口里的每个具名函数导出当成一个插件实例：
//   MonkeyCodeDshAuthPlugin     → monkeycode-dsh       （国内站 monkeycode-ai.com）
//   MonkeyCodeDshAuthPluginIntl → monkeycode-dsh-intl  （国际站 monkeycode-ai.net）
//
// 两个 provider id 都带 `-dsh` 后缀，刻意避开社区 magpie-monkeycode 的
// `monkeycode` / `monkeycodeintl`，两个插件可以同时安装、各自管一套账号。

import { SITES } from './src/sites.mjs'
import { makePlugin } from './src/runtime.mjs'

export const MonkeyCodeDshAuthPlugin = makePlugin(SITES.monkeycode)
export const MonkeyCodeDshAuthPluginIntl = makePlugin(SITES.monkeycodeintl)

export const _internal = Object.freeze({
  sites: SITES,
  providers: Object.freeze([SITES.monkeycode.id, SITES.monkeycodeintl.id]),
  dshProviders: Object.freeze([SITES.monkeycode.dshProvider, SITES.monkeycodeintl.dshProvider]),
})
