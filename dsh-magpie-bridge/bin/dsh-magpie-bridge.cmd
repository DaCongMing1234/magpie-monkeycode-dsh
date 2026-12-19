@echo off
chcp 65001 >nul
node "%~dp0dsh-magpie-bridge.mjs" %*
