#!/usr/bin/env node
// dsh-magpie-bridge 入口（薄壳）：真正的实现都在 ../src/。
import { runCli } from '../src/cli.mjs'

process.exitCode = await runCli(process.argv.slice(2))
