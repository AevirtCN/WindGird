#requires -Version 7.0
<#
    一键构建 “WindGird For Development” 单文件安装包（内核驱动 + 测试签名版）

    与普通版 build-merged.ps1 / make-single.ps1 的区别：
      - 载荷里多了 driver\WindGirdKernel.sys、cert\WindGirdDev.cer 和 dev-edition.txt 标记；
      - 安装向导检测到标记后展示红色风险警告 + 确认复选框，安装时执行：
            bcdedit /set testsigning on
            sc create WindGirdKernel type= kernel start= system ...
      - 导入测试签名证书到 本地计算机\受信任根 + 受信任发布者；
      - 产出：dist-dev\single\WindGirdForDevelopmentSetup.exe

    前置：
      - Windows + Visual Studio 2022（C++ 桌面开发）+ Windows 11 WDK + Windows SDK 10.0.26100
      - .NET 8 SDK、7-Zip（默认 C:\Program Files\7-Zip\7z.exe）
      - training\checkpoints\ 下 6 个 ONNX 模型（主程序打包需要）
      - signing\WindGird.cer（主程序签名证书公钥，普通版已有）

    用法：
        pwsh -File tools\build-dev.ps1
        pwsh -File tools\build-dev.ps1 -SkipAppPublish   # 复用 dist-dev\payload\app
#>
param(
    [switch]$SkipAppPublish,
    [switch]$SkipDriverBuild,
    [switch]$SkipCompress
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist-dev'
$payloadApp = Join-Path $dist 'payload-app'
$payloadDir = Join-Path $dist 'payload'
$installerOut = Join-Path $dist 'installer'
$archive = Join-Path $dist 'setup-payload.7z'
$bootEfi = Join-Path $root 'Boot\target\x86_64-unknown-uefi\release\WindGirdBoot.efi'
$dotnet = 'C:\Program Files\dotnet\dotnet.exe'
$sevenZip = 'C:\Program Files\7-Zip\7z.exe'

function Step($text) { Write-Host "`n=== $text ===" -ForegroundColor Cyan }
function Info($text) { Write-Host "    $text" -ForegroundColor Gray }

if (-not (Test-Path $dotnet)) { throw "找不到 dotnet：$dotnet" }
if (-not (Test-Path $sevenZip)) { throw "找不到 7-Zip：$sevenZip" }

New-Item -ItemType Directory -Force -Path $dist | Out-Null

# ---------------------------------------------------------------- 0. 引导器
Step '0/7 构建 WindGird Boot Guard（UEFI x64）'
if (-not (Test-Path $bootEfi)) {
    $cargo = Get-Command cargo -ErrorAction SilentlyContinue
    if (-not $cargo) { throw '缺少 cargo（Rust），无法构建 WindGirdBoot.efi；请安装 Rust 或先手动构建 Boot。' }
    & $cargo build --release --target x86_64-unknown-uefi --manifest-path (Join-Path $root 'Boot\Cargo.toml')
    if ($LASTEXITCODE -ne 0) { throw 'WindGirdBoot.efi 构建失败' }
}
if (-not (Test-Path $bootEfi)) { throw "缺少 $bootEfi" }

# ---------------------------------------------------------------- 0. 资源
Step '0/7 准备安装器资源'
$setupAssets = Join-Path $root 'Installer\Assets'
New-Item -ItemType Directory -Force -Path $setupAssets | Out-Null
Copy-Item (Join-Path $root 'Assets\WindGird.ico') $setupAssets -Force
Copy-Item (Join-Path $root 'Assets\WindGird-64.png') $setupAssets -Force
Copy-Item (Join-Path $root 'Assets\WindGird-256.png') $setupAssets -Force
Copy-Item $sevenZip $setupAssets -Force
Copy-Item (Join-Path (Split-Path $sevenZip) '7z.dll') $setupAssets -Force

# ---------------------------------------------------------------- 1. 测试签名证书 + 驱动
if (-not $SkipDriverBuild) {
    Step '1/7 生成测试签名证书并编译/签名内核驱动'
    & (Join-Path $PSScriptRoot 'make-dev-cert.ps1')
    if ($LASTEXITCODE -ne 0) { throw '生成测试签名证书失败' }

    & (Join-Path $PSScriptRoot 'build-driver.ps1') -SkipCert
    if ($LASTEXITCODE -ne 0) { throw '驱动构建失败' }
}
else {
    Step '1/7 跳过驱动构建（复用已有 Driver\build\x64\Release\WindGirdKernel.sys）'
}

$sys = Join-Path $root 'Driver\build\x64\Release\WindGirdKernel.sys'
if (-not (Test-Path $sys)) {
    $found = Get-ChildItem (Join-Path $root 'Driver') -Recurse -Filter 'WindGirdKernel.sys' -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($found) { $sys = $found.FullName }
}
if (-not (Test-Path $sys)) { throw '缺少 WindGirdKernel.sys，先跑 tools\build-driver.ps1。' }

$devCer = Join-Path $root 'signing\dev\WindGirdDev.cer'
if (-not (Test-Path $devCer)) { throw '缺少 signing\dev\WindGirdDev.cer，先跑 tools\make-dev-cert.ps1。' }
$appCer = Join-Path $root 'signing\WindGird.cer'
if (-not (Test-Path $appCer)) { throw '缺少 signing\WindGird.cer（主程序根证书公钥）。' }

# ---------------------------------------------------------------- 2. 发布主程序
if (-not $SkipAppPublish) {
    Step '2/7 发布主程序（自带 .NET 运行时 + Windows App SDK）'
    if (Test-Path $payloadApp) { Remove-Item $payloadApp -Recurse -Force }

    & $dotnet publish (Join-Path $root 'WindGird.UI.csproj') `
        -c Release -r win-x64 --self-contained true `
        -p:WindowsAppSDKSelfContained=true -p:PublishReadyToRun=false `
        -o $payloadApp -v q
    if ($LASTEXITCODE -ne 0) { throw "主程序发布失败（$LASTEXITCODE）" }
}
else {
    Step '2/7 跳过主程序发布（复用 dist-dev\payload-app）'
}

if (-not (Test-Path (Join-Path $payloadApp 'WindGird.exe'))) {
    throw 'dist-dev\payload-app 里没有 WindGird.exe，先完整构建一次。'
}

# ---------------------------------------------------------------- 3. 发布安装器本体（不含载荷）
Step '3/7 发布安装向导本体'
if (Test-Path $installerOut) { Remove-Item $installerOut -Recurse -Force }
& $dotnet publish (Join-Path $root 'Installer\WindGird.Setup.csproj') `
    -c Release -r win-x64 --self-contained true `
    -p:WindowsAppSDKSelfContained=true -p:PublishReadyToRun=false `
    -o $installerOut -v q
if ($LASTEXITCODE -ne 0) { throw "安装程序发布失败（$LASTEXITCODE）" }

$setupExe = Join-Path $installerOut 'WindGirdSetup.exe'
if (-not (Test-Path $setupExe)) { throw '没有生成 WindGirdSetup.exe' }
if ((Get-Item $setupExe).Length -gt 5MB) {
    throw '安装向导本体超过 5MB，输出目录不正确（不应包含载荷）。'
}

# ---------------------------------------------------------------- 4. 组装载荷
Step '4/7 组装开发版载荷（app + cert + driver + installer + 标记）'
if (Test-Path $payloadDir) { Remove-Item $payloadDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path (Join-Path $payloadDir 'app') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $payloadDir 'cert') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $payloadDir 'driver') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $payloadDir 'installer') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $payloadDir 'boot') | Out-Null

Copy-Item (Join-Path $payloadApp '*') (Join-Path $payloadDir 'app') -Recurse -Force
Copy-Item $appCer (Join-Path $payloadDir 'cert\WindGird.cer') -Force
Copy-Item $devCer (Join-Path $payloadDir 'cert\WindGirdDev.cer') -Force
Copy-Item $sys (Join-Path $payloadDir 'driver\WindGirdKernel.sys') -Force
Copy-Item (Join-Path $installerOut '*') (Join-Path $payloadDir 'installer') -Recurse -Force -Exclude 'config.txt'
Copy-Item $bootEfi (Join-Path $payloadDir 'boot\WindGirdBoot.efi') -Force
@(
    'edition=development'
    'name=WindGird For Development'
    'driver=driver\WindGirdKernel.sys'
    'test-signing-cert=cert\WindGirdDev.cer'
    'warning=testsigning 开启时部分游戏与反作弊程序无法正常运行'
) | Set-Content -Path (Join-Path $payloadDir 'dev-edition.txt') -Encoding ascii

$files = (Get-ChildItem $payloadDir -Recurse -File).Count
Info ("载荷共 {0} 个文件（压缩前）" -f $files)

# ---------------------------------------------------------------- 5. 极限压缩
if (-not $SkipCompress) {
    Step '5/7 7z 极限压缩（LZMA2 192MB 字典 + BCJ2）'
    if (Test-Path $archive) { Remove-Item $archive -Force }
    & $sevenZip a -t7z -m0=BCJ2 -m1=LZMA2:d=192m -m2=LZMA2:d=64m -m3=LZMA2:d=64m `
        -mb0:1 -mb0s1:2 -mb0s2:3 -ms=on -mmt=1 -mx=9 $archive (Join-Path $payloadDir '*') -r
    if ($LASTEXITCODE -ne 0) {
        Write-Host '    BCJ2 链不被支持，退回纯 LZMA2 极限' -ForegroundColor Yellow
        & $sevenZip a -t7z -mx=9 -m0=lzma2:d=192m -ms=on $archive (Join-Path $payloadDir '*') -r
        if ($LASTEXITCODE -ne 0) { throw "压缩失败（$LASTEXITCODE）" }
    }

    Info ("setup-payload.7z：{0:0.0} MB" -f ((Get-Item $archive).Length / 1MB))
}
else {
    Step '5/7 跳过压缩（复用 dist-dev\setup-payload.7z）'
}

if (-not (Test-Path $archive)) { throw '缺少 dist-dev\setup-payload.7z（不要同时使用 -SkipCompress 且没有旧压缩包）。' }

# ---------------------------------------------------------------- 6. 发布 Boot（嵌入载荷，DEV_EDITION）
Step '6/7 生成单文件安装包 WindGirdForDevelopmentSetup.exe'
$singleOut = Join-Path $dist 'single'
if (Test-Path $singleOut) { Remove-Item $singleOut -Recurse -Force }

Push-Location (Join-Path $root 'Installer\Boot')
try {
    & $dotnet publish -c Release -p:DevEdition=true -o $singleOut -v q
    if ($LASTEXITCODE -ne 0) { throw "Boot 发布失败（$LASTEXITCODE）" }
}
finally {
    Pop-Location
}

$finalExe = Join-Path $singleOut 'WindGirdForDevelopmentSetup.exe'
if (-not (Test-Path $finalExe)) { throw "没有生成 $finalExe" }

# ---------------------------------------------------------------- 7. 自检
Step '7/7 自检：载荷标记与驱动/证书完整性（不需要管理员）'
& $setupExe --verify --payload-dir $payloadDir
if ($LASTEXITCODE -ne 0) { throw "安装向导自检失败（$LASTEXITCODE）" }
& $finalExe --verify
if ($LASTEXITCODE -ne 0) { throw "单文件安装包自检失败（$LASTEXITCODE）" }

$size = [math]::Round((Get-Item $finalExe).Length / 1MB, 2)
$count = (Get-ChildItem $singleOut -File).Count
Write-Host ''
Write-Host "完成：$finalExe" -ForegroundColor Green
Write-Host "      体积 $size MB，目录内文件数 $count（必须为 1）"
Write-Host '警告：这是开发测试版本，会开启 testsigning，请只在测试机上安装。' -ForegroundColor Yellow
Write-Host '静默安装必须追加：--accept-dev-risk（BitLocker 开启时还要加 --accept-bitlocker-risk）' -ForegroundColor Yellow