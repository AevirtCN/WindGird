#Requires -RunAsAdministrator
# 安装 WindGird Guard：编译服务工程 → 注册为 LocalSystem 自动启动服务
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$proj = Join-Path $root 'Service\WindGird.Service.csproj'
$exe  = Join-Path $root 'Service\bin\Release\net8.0-windows\win-x64\WindGird.Service.exe'
$dotnet = 'C:\Program Files\dotnet\dotnet.exe'
if (-not (Test-Path $dotnet)) { $dotnet = 'dotnet' }

Write-Host '>>> 编译 WindGird.Service ...' -ForegroundColor Cyan
& $dotnet build $proj -c Release -v q
if ($LASTEXITCODE -ne 0) { throw '服务工程编译失败' }

Write-Host '>>> 注册服务 ...' -ForegroundColor Cyan
& $exe install
& $exe status

Write-Host ''
Write-Host '完成。注意：该服务不接受 STOP 控制，sc stop 会返回 1052，这是设计行为。' -ForegroundColor Yellow
Write-Host '授权停止请执行 WindGird.Service.exe ticket（或 tools\uninstall-service.ps1）。'