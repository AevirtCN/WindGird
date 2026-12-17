#Requires -RunAsAdministrator
# 卸载 WindGird Guard：先发授权票据让它自己退出，再从 SCM 删除
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$exe  = Join-Path $root 'Service\bin\Release\net8.0-windows\win-x64\WindGird.Service.exe'

if (-not (Test-Path $exe)) { throw "找不到服务程序：$exe（先执行 tools\install-service.ps1）" }

Write-Host '>>> 写入授权票据并卸载 ...' -ForegroundColor Cyan
& $exe uninstall
& $exe status