#requires -Version 7.0
<#
    编译并测试签名 WindGirdKernel.sys（WDM 内核驱动）。

    前置：
      - Visual Studio 2022 + Windows 11 WDK（PlatformToolset=WindowsKernelModeDriver10.0）
      - 已运行 tools\make-dev-cert.ps1（或本脚本自动调用）
    产物：
      Driver\build\x64\Release\WindGirdKernel.sys（已嵌入测试签名）

    用法：
      pwsh -File tools\build-driver.ps1
#>
param(
    [switch]$SkipCert,
    [switch]$SkipSign
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$proj = Join-Path $root 'Driver\WindGirdKernel.vcxproj'
$pfxPath = Join-Path $root 'signing\dev\WindGirdDev.pfx'
$cerPath = Join-Path $root 'signing\dev\WindGirdDev.cer'
$passPath = Join-Path $root 'signing\dev\cert-pass.txt'

if (-not (Test-Path $proj)) { throw "找不到驱动工程：$proj" }

if (-not $SkipCert -and -not (Test-Path $pfxPath)) {
    & (Join-Path $PSScriptRoot 'make-dev-cert.ps1')
    if ($LASTEXITCODE -ne 0) { throw '生成测试签名证书失败' }
}

# ---- 定位 MSBuild（vswhere 在所有 VS2022 安装上都存在）----
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) {
    throw '找不到 vswhere.exe：请安装 Visual Studio 2022（含“使用 C++ 的桌面开发”和 WDK）。'
}

$msbuild = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild -find 'MSBuild\**\Bin\MSBuild.exe' | Select-Object -First 1
if (-not $msbuild) {
    throw '找不到 MSBuild.exe：请安装 Visual Studio 2022 并勾选“使用 C++ 的桌面开发”。'
}

# 选择本机已安装的 Windows SDK 版本（含 um\Windows.h 的目录），避免 MSB8036。
# 注意：不能拿 WDK 的 km 头文件版本当 WindowsTargetPlatformVersion——老 WDK 可能只有 km 没有对应 SDK。
$msbuildArgs = @($proj, '/p:Configuration=Release', '/p:Platform=x64', '/m', '/v:m', '/nologo')
$kitsInclude = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\Include'
if (Test-Path $kitsInclude) {
    $sdkVer = Get-ChildItem $kitsInclude -Directory -ErrorAction SilentlyContinue |
        Where-Object { (Test-Path (Join-Path $_.FullName 'um\Windows.h')) -and (Test-Path (Join-Path $_.FullName 'shared\ntdef.h')) } |
        Sort-Object { [version]($_.Name -replace '[^0-9.]','') } -Descending | Select-Object -First 1
    if ($sdkVer) {
        Write-Host ("[driver] 使用 Windows SDK 版本：{0}" -f $sdkVer.Name) -ForegroundColor DarkGray
        $msbuildArgs += "/p:WindowsTargetPlatformVersion=$($sdkVer.Name)"
    }
}

Write-Host '[driver] 编译 WindGirdKernel.sys ...' -ForegroundColor Cyan
& $msbuild @msbuildArgs
if ($LASTEXITCODE -ne 0) {
    throw "驱动编译失败（$LASTEXITCODE）。请确认已安装 Windows 11 WDK（WindowsKernelModeDriver10.0 工具集）与 Windows SDK 10.0.26100。"
}

$sys = Join-Path $root 'Driver\build\x64\Release\WindGirdKernel.sys'
if (-not (Test-Path $sys)) {
    # 兼容 WDK 默认输出目录差异
    $found = Get-ChildItem (Join-Path $root 'Driver') -Recurse -Filter 'WindGirdKernel.sys' -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($found) { $sys = $found.FullName }
}
if (-not (Test-Path $sys)) { throw '编译完成但没有找到 WindGirdKernel.sys。' }

Write-Host ("[driver] 构建产物：{0}（{1:N0} 字节）" -f $sys, (Get-Item $sys).Length) -ForegroundColor DarkGray

if ($SkipSign) {
    Write-Host '[driver] 已跳过签名（-SkipSign）。' -ForegroundColor Yellow
    return
}

# ---- 定位 signtool ----
$kitsBin = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
if (-not (Test-Path $kitsBin)) { throw '找不到 Windows SDK（C:\Program Files (x86)\Windows Kits\10\bin）。' }
$signtool = Get-ChildItem $kitsBin -Directory -ErrorAction SilentlyContinue |
    Sort-Object Name -Descending |
    ForEach-Object { Join-Path $_.FullName 'x64\signtool.exe' } |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $signtool) { throw '找不到 signtool.exe。' }

if (-not (Test-Path $pfxPath) -or -not (Test-Path $passPath)) {
    throw '缺少测试签名证书或密码文件（signing\\dev\\WindGirdDev.pfx / cert-pass.txt）。'
}

$pfxPass = (Get-Content -Raw -Path $passPath).Trim()

Write-Host '[driver] 使用测试证书签名驱动（signtool /fd sha256）...' -ForegroundColor Cyan
& $signtool sign /fd sha256 /f $pfxPath /p $pfxPass /d 'WindGird Kernel Monitor (Development)' `
    /du 'https://github.com/AevirtCN/WindGird' $sys
if ($LASTEXITCODE -ne 0) { throw "signtool 签名失败（$LASTEXITCODE）" }

Write-Host '[driver] 校验签名 ...' -ForegroundColor Cyan
# 把公钥导入当前用户商店，方便本机签名验证（内核加载时 Windows 看的是 LocalMachine 商店，由安装程序导入）
try {
    Import-Certificate -CertStoreLocation 'Cert:\CurrentUser\Root' -FilePath $cerPath -ErrorAction SilentlyContinue | Out-Null
    Import-Certificate -CertStoreLocation 'Cert:\CurrentUser\TrustedPublisher' -FilePath $cerPath -ErrorAction SilentlyContinue | Out-Null
}
catch {
    # 非交互/受限环境导入失败不影响后续 signtool verify（可能返回不受信任，仅警告）
}

& $signtool verify /v /pa $sys
if ($LASTEXITCODE -ne 0) {
    Write-Warning 'signtool verify /pa 未通过（通常是构建机当前用户商店尚未信任测试证书）；文件已被嵌入签名。'
}

$sig = Get-AuthenticodeSignature -FilePath $sys
Write-Host ("[driver] 完成：{0}" -f $sys) -ForegroundColor Green
Write-Host ("         签名状态：{0}，签名者：{1}" -f $sig.Status, ($sig.SignerCertificate.Subject)) -ForegroundColor DarkGray