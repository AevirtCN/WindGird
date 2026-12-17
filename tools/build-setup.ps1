#requires -Version 7.0
<#
    WindGird Plus 安装包构建脚本
    ----------------------------
    1) 把 WindGird.UI 发布成自带运行时的完整目录（目标机不需要装 .NET / Windows App SDK）
    2) 连证书一起打进 dist\payload，用 7z 极限压缩（LZMA2 96MB 字典 + BCJ2 可执行文件预滤波）
    3) 发布安装程序本体，再把 payload.7z 追加到 WindGirdSetup.exe 尾巴上，写 16 字节尾部标记
    4) 调 WindGirdSetup.exe --verify 自检解包链路

    用法：
        pwsh -File tools\build-setup.ps1
        pwsh -File tools\build-setup.ps1 -SkipAppPublish     # 复用上次发布的 app
#>
param(
    [switch]$SkipAppPublish,
    [switch]$SkipCompress
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
$payloadApp = Join-Path $dist 'payload-app'
$payloadDir = Join-Path $dist 'payload'
$archive = Join-Path $dist 'payload.7z'
$setupOut = Join-Path $dist 'setup'
$dotnet = 'C:\Program Files\dotnet\dotnet.exe'
$sevenZip = 'C:\Program Files\7-Zip\7z.exe'

function Step($text) { Write-Host "`n=== $text ===" -ForegroundColor Cyan }
function Info($text) { Write-Host "    $text" -ForegroundColor Gray }

if (-not (Test-Path $dotnet)) { throw "找不到 dotnet：$dotnet" }
if (-not (Test-Path $sevenZip)) { throw "找不到 7-Zip：$sevenZip" }

New-Item -ItemType Directory -Force -Path $dist | Out-Null

# ---------------------------------------------------------------- 0. 安装程序自己的资源
Step '0/6 准备安装程序资源'
$setupAssets = Join-Path $root 'Installer\Assets'
New-Item -ItemType Directory -Force -Path $setupAssets | Out-Null

Copy-Item (Join-Path $root 'Assets\WindGird.ico') $setupAssets -Force
Copy-Item (Join-Path $root 'Assets\WindGird-64.png') $setupAssets -Force
Copy-Item (Join-Path $root 'Assets\WindGird-256.png') $setupAssets -Force
Copy-Item 'C:\Program Files\7-Zip\7z.exe' $setupAssets -Force
Copy-Item 'C:\Program Files\7-Zip\7z.dll' $setupAssets -Force
Info "资源已就位：$setupAssets"

# ---------------------------------------------------------------- 1. 发布主程序
if (-not $SkipAppPublish) {
    Step '1/6 发布主程序（自带 .NET 运行时 + Windows App SDK）'
    if (Test-Path $payloadApp) { Remove-Item $payloadApp -Recurse -Force }

    & $dotnet publish (Join-Path $root 'WindGird.UI.csproj') `
        -c Release -r win-x64 --self-contained true `
        -p:WindowsAppSDKSelfContained=true -p:PublishReadyToRun=false `
        -o $payloadApp -v q
    if ($LASTEXITCODE -ne 0) { throw "主程序发布失败（$LASTEXITCODE）" }
}
else {
    Step '1/6 跳过主程序发布（复用 dist\payload-app）'
}

if (-not (Test-Path (Join-Path $payloadApp 'WindGird.exe'))) {
    throw "dist\payload-app 里没有 WindGird.exe，先跑一次完整构建。"
}

$appSize = (Get-ChildItem $payloadApp -Recurse -File | Measure-Object Length -Sum).Sum
Info ("主程序目录：{0:0.0} MB / {1} 个文件" -f ($appSize / 1MB), (Get-ChildItem $payloadApp -Recurse -File).Count)

# ---------------------------------------------------------------- 2. 组装待压缩目录
Step '2/6 组装载荷目录（程序 + 根证书）'
if (Test-Path $payloadDir) { Remove-Item $payloadDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path (Join-Path $payloadDir 'app') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $payloadDir 'cert') | Out-Null

Copy-Item (Join-Path $payloadApp '*') (Join-Path $payloadDir 'app') -Recurse -Force
Copy-Item (Join-Path $root 'signing\WindGird.cer') (Join-Path $payloadDir 'cert\WindGird.cer') -Force
Info '载荷目录：payload\app + payload\cert'

# ---------------------------------------------------------------- 3. 极限压缩
if (-not $SkipCompress) {
    Step '3/6 7z 极限压缩（LZMA2 96MB 字典 + BCJ2）'
    if (Test-Path $archive) { Remove-Item $archive -Force }

    # 7z 的“EXE 极限”链：BCJ2 预滤波 → 三路 LZMA2
    & $sevenZip a -t7z -mx=9 `
        -m0=BCJ2 -m1=LZMA2:d=96m -m2=LZMA2:d=64m -m3=LZMA2:d=64m `
        -mb0:1 -mb0s1:2 -mb0s2:3 -ms=on -mmt=on `
        $archive (Join-Path $payloadDir '*') -r
    if ($LASTEXITCODE -ne 0) {
        Write-Host '    BCJ2 链不被支持，退回纯 LZMA2 极限' -ForegroundColor Yellow
        & $sevenZip a -t7z -mx=9 -m0=lzma2:d=96m -ms=on -mmt=on $archive (Join-Path $payloadDir '*') -r
        if ($LASTEXITCODE -ne 0) { throw "压缩失败（$LASTEXITCODE）" }
    }

    $ratio = (Get-Item $archive).Length / $appSize * 100
    Info ("payload.7z：{0:0.0} MB（原始 {1:0.0} MB，压缩率 {2:0.0}%）" -f ((Get-Item $archive).Length / 1MB), ($appSize / 1MB), $ratio)
}
else {
    Step '3/6 跳过压缩（复用 dist\payload.7z）'
}

# ---------------------------------------------------------------- 4. 发布安装程序
Step '4/6 发布安装程序'
if (Test-Path $setupOut) { Remove-Item $setupOut -Recurse -Force }

& $dotnet publish (Join-Path $root 'Installer\WindGird.Setup.csproj') `
    -c Release -r win-x64 --self-contained true `
    -p:WindowsAppSDKSelfContained=true -p:PublishReadyToRun=false `
    -o $setupOut -v q
if ($LASTEXITCODE -ne 0) { throw "安装程序发布失败（$LASTEXITCODE）" }

# ---------------------------------------------------------------- 5. 把载荷追加到 exe 尾部
Step '5/6 把 payload.7z 追加进 WindGirdSetup.exe'
$setupExe = Join-Path $setupOut 'WindGirdSetup.exe'
if (-not (Test-Path $setupExe)) { throw "没有生成 WindGirdSetup.exe" }

$payloadLength = (Get-Item $archive).Length
$stream = [System.IO.File]::Open($setupExe, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write)
try {
    $source = [System.IO.File]::OpenRead($archive)
    try { $source.CopyTo($stream) } finally { $source.Dispose() }

    $magic = [System.Text.Encoding]::ASCII.GetBytes('WGSETUP1')
    $stream.Write($magic, 0, $magic.Length)
    $stream.Write([System.BitConverter]::GetBytes([int64]$payloadLength), 0, 8)
    $stream.Flush()
}
finally {
    $stream.Dispose()
}

$finalSize = (Get-Item $setupExe).Length
Info ("WindGirdSetup.exe：{0:0.0} MB（含内嵌载荷 {1:0.0} MB）" -f ($finalSize / 1MB), ($payloadLength / 1MB))

# ---------------------------------------------------------------- 6. 自检
Step '6/6 自检解包链路'
& $setupExe --verify
if ($LASTEXITCODE -ne 0) { throw "安装包自检失败（$LASTEXITCODE），看 %TEMP%\WindGirdSetup-cli.log" }

Write-Host "`n构建完成：$setupOut" -ForegroundColor Green
Write-Host "双击 $setupExe 即可安装；静默安装：WindGirdSetup.exe --silent --dir <路径>" -ForegroundColor Green
