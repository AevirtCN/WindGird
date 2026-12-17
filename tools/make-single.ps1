# 一键生成 WindGird Plus 单文件安装器（一个 exe，双击即装）
#
# 产物：dist\single\WindGirdPlusSetup.exe
# 结构：引导器(WinForms 自绘进度窗) + 内嵌 7-Zip + 内嵌单层载荷
#       载荷里是 app\（主程序）cert\（根证书）installer\（安装向导本体，不含载荷）
#
# 为什么要用 -Archive：
#   载荷原始内容约 345MB，本机 8GB 内存（可用常年只有 0.6GB）压不动 LZMA2 大字典，会 OOM。
#   所以压缩交给云主机做，本机只负责把压好的 7z 嵌进 exe。
#
# 完整流程：
#   1) dotnet publish Installer\WindGird.Setup.csproj -c Release -r win-x64 --self-contained true `
#        -p:WindowsAppSDKSelfContained=true -o dist\setup-nopayload      # 安装器本体（约 0.7MB）
#   2) powershell -File tools\build-merged.ps1                          # 组装 dist\merged
#   3) 把 dist\merged 传到云主机压缩（BCJ2 + LZMA2:d=192m + solid），取回 merged.7z
#   4) powershell -File tools\make-single.ps1 -Archive <merged.7z>      # 本脚本
#
# 用法：
#   powershell -ExecutionPolicy Bypass -File tools\make-single.ps1 -Archive C:\path\merged.7z

param(
    [switch]$SkipBuild,
    [string]$Archive = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
$sevenZip = 'C:\Program Files\7-Zip\7z.exe'
$dotnet = 'C:\Program Files\dotnet\dotnet.exe'

if (-not (Test-Path $sevenZip)) { throw "找不到 7-Zip：$sevenZip" }
if (-not (Test-Path $dotnet)) { throw "找不到 dotnet：$dotnet" }

$payload = Join-Path $dist 'setup-payload.7z'

# 1) 取载荷：优先用外部传入的（云主机压好的），否则用现成的
if ($Archive) {
    if (-not (Test-Path $Archive)) { throw "找不到压缩包：$Archive" }
    Write-Host '[1/3] 采用外部载荷' -ForegroundColor Cyan
    Copy-Item $Archive $payload -Force
}
else {
    Write-Host '[1/3] 复用 dist\setup-payload.7z' -ForegroundColor Cyan
}

if (-not (Test-Path $payload)) {
    throw "缺少载荷：$payload`n先跑 tools\build-merged.ps1 把 dist\merged 传到云主机压成 7z，再用 -Archive 传进来。"
}

$payloadMb = (Get-Item $payload).Length / 1MB
Write-Host ("      载荷 {0:F2} MB" -f $payloadMb) -ForegroundColor DarkGray

# 2) 体检：载荷里必须是单层结构，且安装器本体不该再带尾部载荷
Write-Host '[2/3] 校验载荷结构' -ForegroundColor Cyan
$listing = & $sevenZip l $payload
foreach ($need in @('app\WindGird.exe', 'cert\WindGird.cer', 'installer\WindGirdSetup.exe')) {
    if (-not ($listing | Select-String -SimpleMatch $need)) {
        throw "载荷里缺少 $need —— 这不是单层载荷，请用 build-merged.ps1 重新组装。"
    }
}
$inner = ($listing | Select-String -Pattern 'installer\\WindGirdSetup\.exe\s*$').Line
if ($inner -match '\s(\d+)\s+\S+$' -and [int64]$Matches[1] -gt 5MB) {
    throw "载荷里的安装器仍带着尾部载荷（{0:N0} 字节）—— 会白背 49MB 死重。" -f [int64]$Matches[1]
}

# 3) 编译引导器：载荷作为嵌入资源编进 exe，输出单文件
Write-Host '[3/3] 生成单文件 exe...' -ForegroundColor Cyan
$boot = Join-Path $root 'Installer\Boot'
$out = Join-Path $dist 'single'
if (Test-Path $out) { Remove-Item $out -Recurse -Force }

Push-Location $boot
try {
    & $dotnet publish -c Release -o $out
    if ($LASTEXITCODE -ne 0) { throw 'dotnet publish 失败' }
}
finally {
    Pop-Location
}

$exe = Join-Path $out 'WindGirdPlusSetup.exe'
$count = (Get-ChildItem $out -File).Count
$size = [math]::Round((Get-Item $exe).Length / 1MB, 2)

Write-Host ''
Write-Host "完成：$exe" -ForegroundColor Green
Write-Host "      体积 $size MB，目录内文件数 $count（必须为 1）"

if ($count -ne 1) {
    Write-Warning '输出目录不止一个文件，单文件打包可能没生效'
}