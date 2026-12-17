# 一次性构建全部产物：UI（Debug）、CLI（Release）、守护服务（Release）
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$dotnet = 'C:\Program Files\dotnet\dotnet.exe'
if (-not (Test-Path $dotnet)) { $dotnet = 'dotnet' }

Push-Location $root
try {
    Write-Host '>>> WindGird.UI (Debug)' -ForegroundColor Cyan
    & $dotnet build .\WindGird.UI.csproj -c Debug -v q
    if ($LASTEXITCODE -ne 0) { throw 'UI 编译失败' }

    Write-Host '>>> WindGird.Cli (Release)' -ForegroundColor Cyan
    & $dotnet build .\Cli\WindGird.Cli.csproj -c Release -v q
    if ($LASTEXITCODE -ne 0) { throw 'CLI 编译失败' }

    Write-Host '>>> WindGird.Service (Release)' -ForegroundColor Cyan
    & $dotnet build .\Service\WindGird.Service.csproj -c Release -v q
    if ($LASTEXITCODE -ne 0) { throw '服务编译失败' }

    Write-Host ''
    Write-Host '全部构建完成：' -ForegroundColor Green
    Write-Host '  UI      bin\Debug\net8.0-windows10.0.19041.0\win-x64\WindGird.exe'
    Write-Host '  CLI     Cli\bin\Release\net8.0\win-x64\WindGird.Cli.exe'
    Write-Host '  Service Service\bin\Release\net8.0-windows\win-x64\WindGird.Service.exe'
}
finally {
    Pop-Location
}